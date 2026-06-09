"""
BLE advertising sniffer + deep-scan tool.

Walk into a room with several BLE devices, run:

    python ble-sniffer.py

The script scans for 60 seconds, then connects to each device and reads everything
that can be read without bonding. Output goes to the console AND to last-scan.txt
(plain text, no colours) - convenient for sending to someone else.

What is collected per device:

  Advertising side (passive observation):
    - All distinct ADV_IND / SCAN_RSP / ADV_NCON payload variants (raw bytes + parsed)
    - Every AD structure dissected with Bluetooth SIG standard labels
    - Address type, plus Random-address subtype (Static / RPA / NRPA)
    - Connectability flag
    - Advertising interval statistics (min/median/max in ms)
    - Packet counts per type
    - RSSI min/max/last
    - First and last seen timestamps

  Post-pair side (deep GATT scan):
    - Device Information Service (0x180A): Manufacturer, Model, Serial,
      HW/FW/SW Revision, System ID, PnP ID, IEEE Cert
    - Generic Access (0x1800): Device Name, Appearance, Peripheral Privacy Flag,
      Reconnection Address, Preferred Connection Parameters
    - Battery Service (0x180F): Battery Level
    - Every other service: full enumeration of services, characteristics, their
      properties (Read/Write/Notify/Indicate) and read values

Requirements:
    Windows 10/11 with a working BLE adapter.
    Python 3.9+.
    winsdk package: pip install winsdk
"""

from __future__ import annotations

import asyncio
import re
import statistics
import sys
from dataclasses import dataclass, field
from datetime import datetime

try:
    from winsdk.windows.devices.bluetooth import (
        BluetoothCacheMode,
        BluetoothLEDevice,
    )
    from winsdk.windows.devices.bluetooth.advertisement import (
        BluetoothLEAdvertisementReceivedEventArgs,
        BluetoothLEAdvertisementType,
        BluetoothLEAdvertisementWatcher,
        BluetoothLEScanningMode,
    )
    from winsdk.windows.devices.bluetooth.genericattributeprofile import (
        GattCharacteristicProperties,
        GattCommunicationStatus,
    )
    from winsdk.windows.storage.streams import DataReader
except ImportError:
    print("ERROR: winsdk package not installed.")
    print("Install it with:    pip install winsdk")
    sys.exit(1)


# ANSI colours (work in Windows Terminal and modern PowerShell consoles)
YELLOW  = "\033[33m"
GRAY    = "\033[90m"
GREEN   = "\033[32m"
CYAN    = "\033[36m"
MAGENTA = "\033[35m"
BOLD    = "\033[1m"
RESET   = "\033[0m"

# Hardcoded scan parameters (deliberate: this script is meant to be a one-button tool)
SCAN_SECONDS = 60
OUTPUT_TXT_PATH = "last-scan.txt"

# Strip ANSI escape sequences from a string so the plain-text file is human-readable.
_ANSI_RE = re.compile(r'\x1b\[[0-9;]*m')

# Lines we capture (without ANSI) for last-scan.txt. The live status line that updates
# in place is deliberately NOT captured - we only want the final report and the
# surrounding header/footer.
_REPORT_BUFFER: list[str] = []


def strip_ansi(text: str) -> str:
    return _ANSI_RE.sub('', text)


def pr(text: str = "") -> None:
    """Print a line to stdout (with colour) and capture a plain copy for last-scan.txt."""
    print(text)
    _REPORT_BUFFER.append(strip_ansi(text))


def save_report(path: str) -> None:
    with open(path, "w", encoding="utf-8") as f:
        f.write("\n".join(_REPORT_BUFFER) + "\n")


# --- AD structure type catalog --------------------------------------------------------------
AD_TYPE_NAMES: dict[int, str] = {
    0x01: "Flags",
    0x02: "Incomplete 16-bit Service UUIDs",
    0x03: "Complete 16-bit Service UUIDs",
    0x04: "Incomplete 32-bit Service UUIDs",
    0x05: "Complete 32-bit Service UUIDs",
    0x06: "Incomplete 128-bit Service UUIDs",
    0x07: "Complete 128-bit Service UUIDs",
    0x08: "Shortened Local Name",
    0x09: "Complete Local Name",
    0x0A: "TX Power Level",
    0x0D: "Class of Device",
    0x12: "Peripheral Connection Interval Range",
    0x14: "16-bit Service Solicitation UUIDs",
    0x15: "128-bit Service Solicitation UUIDs",
    0x16: "Service Data (16-bit UUID)",
    0x17: "Public Target Address",
    0x18: "Random Target Address",
    0x19: "Appearance",
    0x1A: "Advertising Interval",
    0x1B: "LE Bluetooth Device Address",
    0x1C: "LE Role",
    0x20: "Service Data (32-bit UUID)",
    0x21: "Service Data (128-bit UUID)",
    0x24: "URI",
    0xFF: "Manufacturer Specific Data",
}

# Known 16-bit UUIDs - Bluetooth SIG standard services and characteristics only.
# Reference: https://www.bluetooth.com/specifications/assigned-numbers/
KNOWN_16BIT_UUIDS: dict[int, str] = {
    0x1800: "Generic Access",
    0x1801: "Generic Attribute",
    0x180A: "Device Information",
    0x180D: "Heart Rate",
    0x180F: "Battery Service",
    0x1826: "Fitness Machine (FTMS)",
    0x2A00: "Device Name",
    0x2A01: "Appearance",
    0x2A02: "Peripheral Privacy Flag",
    0x2A03: "Reconnection Address",
    0x2A04: "Preferred Connection Parameters",
    0x2A05: "Service Changed",
    0x2A19: "Battery Level",
    0x2A23: "System ID",
    0x2A24: "Model Number String",
    0x2A25: "Serial Number String",
    0x2A26: "Firmware Revision String",
    0x2A27: "Hardware Revision String",
    0x2A28: "Software Revision String",
    0x2A29: "Manufacturer Name String",
    0x2A2A: "IEEE 11073-20601 Regulatory Cert",
    0x2A37: "Heart Rate Measurement",
    0x2A38: "Body Sensor Location",
    0x2A50: "PnP ID",
    0x2ACC: "Fitness Machine Feature",
    0x2ACD: "Treadmill Data",
    0x2ACE: "Cross Trainer Data",
    0x2AD3: "Training Status",
    0x2AD4: "Supported Speed Range",
    0x2AD5: "Supported Inclination Range",
    0x2AD9: "Fitness Machine Control Point",
    0x2ADA: "Fitness Machine Status",
}

# 128-bit UUIDs are by definition vendor-specific. The script reports them verbatim.
KNOWN_128BIT_UUIDS: dict[str, str] = {}

# Manufacturer Specific Data company IDs - first two bytes of the 0xFF section.
# Reference: https://www.bluetooth.com/specifications/assigned-numbers/company-identifiers/
KNOWN_COMPANY_IDS: dict[int, str] = {
    0x0006: "Microsoft",
    0x0059: "Nordic Semiconductor",
    0x004C: "Apple",
}

# Device Information Service characteristics we explicitly look up
DIS_CHARACTERISTICS = [
    (0x2A29, "manufacturer_name", "Manufacturer Name", "utf8"),
    (0x2A24, "model_number",      "Model Number",      "utf8"),
    (0x2A25, "serial_number",     "Serial Number",     "utf8"),
    (0x2A27, "hardware_revision", "Hardware Revision", "utf8"),
    (0x2A26, "firmware_revision", "Firmware Revision", "utf8"),
    (0x2A28, "software_revision", "Software Revision", "utf8"),
    (0x2A23, "system_id",         "System ID",         "hex"),
    (0x2A50, "pnp_id",            "PnP ID",            "hex"),
    (0x2A2A, "ieee_cert",         "IEEE Reg Cert",     "hex"),
]

# Generic Access characteristics
GA_CHARACTERISTICS = [
    (0x2A00, "device_name",                "Device Name",                  "utf8"),
    (0x2A01, "appearance",                 "Appearance",                   "uint16"),
    (0x2A02, "peripheral_privacy_flag",    "Peripheral Privacy Flag",      "uint8"),
    (0x2A03, "reconnection_address",       "Reconnection Address",         "hex"),
    (0x2A04, "preferred_conn_params",      "Preferred Connection Params",  "hex"),
]


# --- Helpers ---------------------------------------------------------------------------------
def _enable_ansi() -> None:
    if sys.platform != "win32":
        return
    import ctypes
    kernel32 = ctypes.windll.kernel32
    handle = kernel32.GetStdHandle(-11)
    mode = ctypes.c_uint32()
    if kernel32.GetConsoleMode(handle, ctypes.byref(mode)):
        kernel32.SetConsoleMode(handle, mode.value | 0x0004)


def format_address(addr: int) -> str:
    hexstr = f"{addr:012X}"
    return ":".join(hexstr[i:i + 2] for i in range(0, 12, 2))


def address_type_short(addr_type) -> str:
    try:
        return addr_type.name
    except Exception:
        return str(addr_type)


def random_address_subtype(addr: int, addr_type_name: str) -> str:
    """For Random addresses, the top 2 bits of the MSB of the 6-byte address encode subtype."""
    if addr_type_name.upper() != "RANDOM":
        return ""
    # MSB of the address (top byte of the 48-bit MAC)
    msb = (addr >> 40) & 0xFF
    top_two = (msb >> 6) & 0x03
    if top_two == 0b11:
        return "Static Random (stable across reboots)"
    if top_two == 0b01:
        return "Resolvable Private Address (rotates ~15 min - not usable for ID)"
    if top_two == 0b00:
        return "Non-Resolvable Private Address (random)"
    return "Reserved random subtype"


def section_bytes(section) -> bytes:
    reader = DataReader.from_buffer(section.data)
    buf = bytearray(section.data.length)
    reader.read_bytes(buf)
    return bytes(buf)


def hex_bytes(data: bytes) -> str:
    return " ".join(f"{b:02X}" for b in data)


def parse_flags(value: int) -> str:
    bits = []
    if value & 0x01: bits.append("LE Limited Discoverable")
    if value & 0x02: bits.append("LE General Discoverable")
    if value & 0x04: bits.append("BR/EDR Not Supported")
    if value & 0x08: bits.append("Simultaneous LE+BR/EDR Controller")
    if value & 0x10: bits.append("Simultaneous LE+BR/EDR Host")
    return ", ".join(bits) if bits else "(none)"


def parse_128bit_uuid_le(le_bytes: bytes) -> str:
    if len(le_bytes) != 16:
        return le_bytes.hex()
    be = le_bytes[::-1]
    return f"{be[0:4].hex()}-{be[4:6].hex()}-{be[6:8].hex()}-{be[8:10].hex()}-{be[10:16].hex()}"


def describe_ad_section(data_type: int, data: bytes) -> str:
    type_name = AD_TYPE_NAMES.get(data_type, f"Unknown 0x{data_type:02X}")
    prefix = f"{type_name} (0x{data_type:02X})"

    if data_type == 0x01 and data:
        return f"{prefix}: 0x{data[0]:02X} = {parse_flags(data[0])}"
    if data_type in (0x02, 0x03):
        items = []
        for i in range(0, len(data) - 1, 2):
            v = data[i] | (data[i + 1] << 8)
            label = KNOWN_16BIT_UUIDS.get(v, "")
            items.append(f"0x{v:04X}" + (f" [{label}]" if label else ""))
        return f"{prefix}: {', '.join(items) if items else '(empty)'}"
    if data_type in (0x04, 0x05):
        items = []
        for i in range(0, len(data) - 3, 4):
            v = int.from_bytes(data[i:i + 4], "little")
            items.append(f"0x{v:08X}")
        return f"{prefix}: {', '.join(items) if items else '(empty)'}"
    if data_type in (0x06, 0x07):
        items = []
        for i in range(0, len(data) - 15, 16):
            uuid_str = parse_128bit_uuid_le(data[i:i + 16])
            label = KNOWN_128BIT_UUIDS.get(uuid_str, "")
            items.append(uuid_str + (f" [{label}]" if label else ""))
        return f"{prefix}: {', '.join(items) if items else '(empty)'}"
    if data_type in (0x08, 0x09):
        return f"{prefix}: '{data.decode('utf-8', errors='replace')}'"
    if data_type == 0x0A and data:
        tx = data[0] - 256 if data[0] >= 128 else data[0]
        return f"{prefix}: {tx} dBm"
    if data_type == 0x12 and len(data) >= 4:
        min_int = (data[0] | (data[1] << 8)) * 1.25
        max_int = (data[2] | (data[3] << 8)) * 1.25
        return f"{prefix}: min={min_int} ms, max={max_int} ms"
    if data_type == 0x19 and len(data) >= 2:
        appearance = data[0] | (data[1] << 8)
        return f"{prefix}: 0x{appearance:04X}"
    if data_type == 0x16 and len(data) >= 2:
        uuid_val = data[0] | (data[1] << 8)
        label = KNOWN_16BIT_UUIDS.get(uuid_val, "")
        payload = data[2:]
        suffix = f" [{label}]" if label else ""
        return f"{prefix}: UUID=0x{uuid_val:04X}{suffix}, Data={hex_bytes(payload) if payload else '(empty)'}"
    if data_type == 0x21 and len(data) >= 16:
        uuid_str = parse_128bit_uuid_le(data[:16])
        label = KNOWN_128BIT_UUIDS.get(uuid_str, "")
        payload = data[16:]
        suffix = f" [{label}]" if label else ""
        return f"{prefix}: UUID={uuid_str}{suffix}, Data={hex_bytes(payload) if payload else '(empty)'}"
    if data_type == 0xFF and len(data) >= 2:
        cid = data[0] | (data[1] << 8)
        cid_label = KNOWN_COMPANY_IDS.get(cid, "")
        payload = data[2:]
        suffix = f" [{cid_label}]" if cid_label else ""
        return f"{prefix}: CompanyID=0x{cid:04X}{suffix}, Data={hex_bytes(payload) if payload else '(empty)'}"
    return f"{prefix}: {hex_bytes(data) if data else '(empty)'}"


def adv_type_short(adv_type) -> str:
    mapping = {
        BluetoothLEAdvertisementType.SCAN_RESPONSE:              "SCAN_RSP",
        BluetoothLEAdvertisementType.CONNECTABLE_UNDIRECTED:     "ADV_IND ",
        BluetoothLEAdvertisementType.CONNECTABLE_DIRECTED:       "ADV_DIR ",
        BluetoothLEAdvertisementType.SCANNABLE_UNDIRECTED:       "ADV_SCAN",
        BluetoothLEAdvertisementType.NON_CONNECTABLE_UNDIRECTED: "ADV_NCON",
    }
    return mapping.get(adv_type, str(adv_type))


def is_connectable_type(adv_type) -> bool:
    return adv_type in (
        BluetoothLEAdvertisementType.CONNECTABLE_UNDIRECTED,
        BluetoothLEAdvertisementType.CONNECTABLE_DIRECTED,
    )


def char_properties_list(props_value: int) -> list[str]:
    """Translate GattCharacteristicProperties bitmask to a name list."""
    mapping = [
        (GattCharacteristicProperties.BROADCAST,                    "Broadcast"),
        (GattCharacteristicProperties.READ,                         "Read"),
        (GattCharacteristicProperties.WRITE_WITHOUT_RESPONSE,       "WriteNoResp"),
        (GattCharacteristicProperties.WRITE,                        "Write"),
        (GattCharacteristicProperties.NOTIFY,                       "Notify"),
        (GattCharacteristicProperties.INDICATE,                     "Indicate"),
        (GattCharacteristicProperties.AUTHENTICATED_SIGNED_WRITES,  "SignedWrite"),
        (GattCharacteristicProperties.EXTENDED_PROPERTIES,          "Extended"),
    ]
    names = []
    for bit, name in mapping:
        try:
            if int(props_value) & int(bit):
                names.append(name)
        except Exception:
            pass
    return names


# --- Data classes ----------------------------------------------------------------------------
@dataclass
class PayloadVariant:
    adv_type_name: str
    raw_hex: str
    sections: list[tuple[int, bytes]] = field(default_factory=list)
    total_bytes: int = 0
    count: int = 0
    first_seen: datetime | None = None
    last_seen: datetime | None = None


@dataclass
class CharacteristicInfo:
    uuid: str
    short_uuid: int | None
    label: str
    properties: list[str]
    descriptor_uuids: list[str]
    read_error: str = ""
    read_value_hex: str = ""
    read_value_utf8: str = ""


@dataclass
class ServiceInfo:
    uuid: str
    short_uuid: int | None
    label: str
    characteristics: list[CharacteristicInfo] = field(default_factory=list)


@dataclass
class DeviceInfo:
    address: str
    address_int: int
    address_type_name: str
    random_subtype: str
    names: set[str] = field(default_factory=set)
    rssi_min: int = 999
    rssi_max: int = -999
    rssi_last: int = 0
    first_seen: datetime | None = None
    last_seen: datetime | None = None
    connectable: bool = False
    variants: dict[str, PayloadVariant] = field(default_factory=dict)  # raw_hex -> variant
    last_seen_per_type: dict[str, datetime] = field(default_factory=dict)
    intervals_per_type_ms: dict[str, list[float]] = field(default_factory=dict)

    # Post-pair info
    deep_scan_attempted: bool = False
    deep_scan_status: str = ""
    services: list[ServiceInfo] = field(default_factory=list)


# --- Sniffer ---------------------------------------------------------------------------------
class Sniffer:
    def __init__(self, filter_substring: str) -> None:
        self.filter = filter_substring
        self.total = 0
        self.matched = 0
        self.name_cache: dict[int, str] = {}
        self.devices: dict[int, DeviceInfo] = {}

    def on_received(
        self,
        _sender: BluetoothLEAdvertisementWatcher,
        args: BluetoothLEAdvertisementReceivedEventArgs,
    ) -> None:
        self.total += 1

        name = args.advertisement.local_name or ""
        mac_key = args.bluetooth_address

        if name:
            self.name_cache[mac_key] = name
        else:
            name = self.name_cache.get(mac_key, "")

        if self.filter and self.filter.lower() not in name.lower():
            return

        self.matched += 1

        addr = format_address(mac_key)
        addr_type_name = address_type_short(args.bluetooth_address_type)
        sub = random_address_subtype(mac_key, addr_type_name)
        rssi = args.raw_signal_strength_in_d_bm
        now = datetime.now()
        type_short = adv_type_short(args.advertisement_type)

        sections: list[tuple[int, bytes]] = []
        hex_parts: list[str] = []
        total_bytes = 0
        for section in args.advertisement.data_sections:
            data = section_bytes(section)
            sections.append((section.data_type, data))
            hex_parts.append(f"{len(data) + 1:02X}")
            hex_parts.append(f"{section.data_type:02X}")
            hex_parts.extend(f"{b:02X}" for b in data)
            total_bytes += 2 + len(data)
        raw_hex = " ".join(hex_parts)

        info = self.devices.get(mac_key)
        if info is None:
            info = DeviceInfo(
                address=addr,
                address_int=mac_key,
                address_type_name=addr_type_name,
                random_subtype=sub,
            )
            info.first_seen = now
            self.devices[mac_key] = info
        info.last_seen = now
        info.rssi_last = rssi
        info.rssi_min = min(info.rssi_min, rssi)
        info.rssi_max = max(info.rssi_max, rssi)
        if name:
            info.names.add(name)
        if is_connectable_type(args.advertisement_type):
            info.connectable = True

        # Track advertising intervals per advertisement type
        prev = info.last_seen_per_type.get(type_short)
        if prev is not None:
            delta_ms = (now - prev).total_seconds() * 1000.0
            if 1.0 <= delta_ms <= 30000.0:
                info.intervals_per_type_ms.setdefault(type_short, []).append(delta_ms)
        info.last_seen_per_type[type_short] = now

        # Track distinct payload variants per (advertisement type + raw bytes)
        key = f"{type_short}|{raw_hex}"
        variant = info.variants.get(key)
        if variant is None:
            variant = PayloadVariant(
                adv_type_name=type_short,
                raw_hex=raw_hex,
                sections=sections,
                total_bytes=total_bytes,
                first_seen=now,
            )
            info.variants[key] = variant
        variant.count += 1
        variant.last_seen = now


# --- Post-pair deep scan ---------------------------------------------------------------------
async def _read_characteristic_value(char) -> tuple[bytes, str]:
    """Returns (raw_bytes, error_string)."""
    try:
        result = await char.read_value_async(BluetoothCacheMode.UNCACHED)
        if result.status != GattCommunicationStatus.SUCCESS:
            return b"", f"read status {result.status.name}"
        reader = DataReader.from_buffer(result.value)
        buf = bytearray(result.value.length)
        reader.read_bytes(buf)
        return bytes(buf), ""
    except Exception as e:
        return b"", f"exception: {type(e).__name__}: {e}"


def _short_uuid_from_string(uuid_str: str) -> int | None:
    """Recognise standard 16-bit Bluetooth UUIDs embedded in the 128-bit base UUID."""
    base = "-0000-1000-8000-00805f9b34fb"
    if uuid_str.lower().endswith(base):
        prefix = uuid_str[:8]
        try:
            return int(prefix, 16) & 0xFFFF
        except ValueError:
            return None
    return None


async def deep_scan_one(info: DeviceInfo, timeout_seconds: float = 10.0) -> None:
    info.deep_scan_attempted = True
    if not info.connectable:
        info.deep_scan_status = "skipped (device is not connectable)"
        return

    try:
        device = await asyncio.wait_for(
            BluetoothLEDevice.from_bluetooth_address_async(info.address_int),
            timeout=timeout_seconds,
        )
    except asyncio.TimeoutError:
        info.deep_scan_status = "connect timeout"
        return
    except Exception as e:
        info.deep_scan_status = f"connect exception: {type(e).__name__}: {e}"
        return

    if device is None:
        info.deep_scan_status = "BluetoothLEDevice.from_bluetooth_address_async returned None"
        return

    try:
        services_result = await asyncio.wait_for(
            device.get_gatt_services_async(BluetoothCacheMode.UNCACHED),
            timeout=timeout_seconds,
        )
    except asyncio.TimeoutError:
        info.deep_scan_status = "get_gatt_services timeout"
        device.close()
        return
    except Exception as e:
        info.deep_scan_status = f"get_gatt_services exception: {type(e).__name__}: {e}"
        device.close()
        return

    if services_result.status != GattCommunicationStatus.SUCCESS:
        info.deep_scan_status = f"get_gatt_services status {services_result.status.name}"
        device.close()
        return

    info.deep_scan_status = "ok"

    for svc in services_result.services:
        uuid_str = str(svc.uuid).lower()
        short_uuid = _short_uuid_from_string(uuid_str)
        label = ""
        if short_uuid is not None:
            label = KNOWN_16BIT_UUIDS.get(short_uuid, "")
        if not label:
            label = KNOWN_128BIT_UUIDS.get(uuid_str, "")

        svc_info = ServiceInfo(uuid=uuid_str, short_uuid=short_uuid, label=label)

        try:
            chars_result = await asyncio.wait_for(
                svc.get_characteristics_async(BluetoothCacheMode.UNCACHED),
                timeout=timeout_seconds,
            )
        except Exception as e:
            svc_info.label = (svc_info.label + f" [chars error: {e}]").strip()
            info.services.append(svc_info)
            continue

        if chars_result.status != GattCommunicationStatus.SUCCESS:
            svc_info.label = (svc_info.label + f" [chars status: {chars_result.status.name}]").strip()
            info.services.append(svc_info)
            continue

        for ch in chars_result.characteristics:
            ch_uuid_str = str(ch.uuid).lower()
            ch_short = _short_uuid_from_string(ch_uuid_str)
            ch_label = ""
            if ch_short is not None:
                ch_label = KNOWN_16BIT_UUIDS.get(ch_short, "")
            if not ch_label:
                ch_label = KNOWN_128BIT_UUIDS.get(ch_uuid_str, "")
            props = char_properties_list(ch.characteristic_properties)

            # Descriptors
            desc_uuids: list[str] = []
            try:
                desc_result = await asyncio.wait_for(
                    ch.get_descriptors_async(BluetoothCacheMode.UNCACHED),
                    timeout=timeout_seconds,
                )
                if desc_result.status == GattCommunicationStatus.SUCCESS:
                    for d in desc_result.descriptors:
                        desc_uuids.append(str(d.uuid).lower())
            except Exception:
                pass

            char_info = CharacteristicInfo(
                uuid=ch_uuid_str,
                short_uuid=ch_short,
                label=ch_label,
                properties=props,
                descriptor_uuids=desc_uuids,
            )

            # Try to read if Read is supported
            if "Read" in props:
                try:
                    raw, err = await asyncio.wait_for(_read_characteristic_value(ch), timeout=timeout_seconds)
                except asyncio.TimeoutError:
                    raw, err = b"", "read timeout"
                if err:
                    char_info.read_error = err
                else:
                    char_info.read_value_hex = hex_bytes(raw)
                    try:
                        char_info.read_value_utf8 = raw.decode("utf-8")
                    except Exception:
                        char_info.read_value_utf8 = ""

            svc_info.characteristics.append(char_info)

        info.services.append(svc_info)

    device.close()


async def deep_scan_all(sniffer: Sniffer) -> None:
    """Sequentially probe every device. Sequential because the BLE radio handles one at a time."""
    devices_to_scan = list(sniffer.devices.values())
    total = len(devices_to_scan)
    for idx, info in enumerate(devices_to_scan, start=1):
        label = " / ".join(sorted(info.names)) if info.names else "(no name)"
        msg = f"\r  Deep scan {idx}/{total}: {info.address}  {label[:30]:<30}  "
        print(msg, end="", flush=True)
        await deep_scan_one(info)
    print("\r" + " " * 100 + "\r", end="", flush=True)


# --- Reporting -------------------------------------------------------------------------------
def device_sort_key(info: DeviceInfo) -> tuple:
    """Sort devices: named devices first, then by total packet count descending."""
    total = sum(v.count for v in info.variants.values())
    return (
        0 if info.names else 1,
        -total,
        info.address,
    )


def fmt_intervals(intervals: list[float]) -> str:
    if not intervals:
        return "(insufficient data)"
    return f"min={min(intervals):.0f} ms, median={statistics.median(intervals):.0f} ms, max={max(intervals):.0f} ms, n={len(intervals)}"


def print_device_block(info: DeviceInfo) -> None:
    name = " / ".join(sorted(info.names)) if info.names else "(no name in advertising)"
    line = "=" * 78
    pr(f"{GREEN}{line}{RESET}")
    pr(f"{GREEN}  {BOLD}{name}{RESET}{GREEN}  -  {info.address}{RESET}")
    pr(f"{GREEN}{line}{RESET}")
    # --- Top metadata
    addr_extra = f" - {info.random_subtype}" if info.random_subtype else ""
    pr(f"  Address Type       : {info.address_type_name}{addr_extra}")
    pr(f"  Connectable        : {'yes' if info.connectable else 'no (beacon-only, cannot be paired)'}")
    pr(f"  RSSI               : last={info.rssi_last}, min={info.rssi_min}, max={info.rssi_max} dBm")
    if info.first_seen and info.last_seen:
        dur = (info.last_seen - info.first_seen).total_seconds()
        pr(f"  Seen over          : {dur:.1f} s ({info.first_seen.strftime('%H:%M:%S')} - {info.last_seen.strftime('%H:%M:%S')})")
    total_packets = sum(v.count for v in info.variants.values())
    per_type_counts: dict[str, int] = {}
    for v in info.variants.values():
        per_type_counts[v.adv_type_name] = per_type_counts.get(v.adv_type_name, 0) + v.count
    counts_str = ", ".join(f"{k.strip()}={c}" for k, c in sorted(per_type_counts.items()))
    pr(f"  Packet counts      : {total_packets} total ({counts_str})")
    pr(f"  Distinct variants  : {len(info.variants)}")
    if info.intervals_per_type_ms:
        for t, lst in sorted(info.intervals_per_type_ms.items()):
            pr(f"  Adv interval [{t.strip()}]  : {fmt_intervals(lst)}")

    # --- Advertising variants
    pr()
    pr(f"  {BOLD}Advertising payload variants{RESET}")
    advertised_variants = sorted(info.variants.values(), key=lambda v: (v.adv_type_name, -v.count))
    for i, v in enumerate(advertised_variants, start=1):
        is_scan_rsp = v.adv_type_name.startswith("SCAN_RSP")
        colour = GRAY if is_scan_rsp else YELLOW
        note = "passive scanners do NOT see this" if is_scan_rsp else "received by passive scanners"
        pr(f"    {colour}#{i}  {v.adv_type_name}  ({v.total_bytes} bytes, observed {v.count}x)  - {note}{RESET}")
        pr(f"    {colour}    Raw   : {v.raw_hex}{RESET}")
        for dtype, data in v.sections:
            pr(f"    {colour}    - {describe_ad_section(dtype, data)}{RESET}")

    # --- Post-pair info
    if info.deep_scan_attempted:
        pr()
        if info.deep_scan_status == "ok":
            pr(f"  {CYAN}{BOLD}Deep scan (post-pair GATT){RESET}")
        else:
            pr(f"  {CYAN}{BOLD}Deep scan (post-pair GATT) - {info.deep_scan_status}{RESET}")
        for svc in info.services:
            svc_label = f" [{svc.label}]" if svc.label else ""
            short = f" (0x{svc.short_uuid:04X})" if svc.short_uuid is not None else ""
            pr(f"    {CYAN}Service: {svc.uuid}{short}{svc_label}{RESET}")
            for ch in svc.characteristics:
                ch_label = f" [{ch.label}]" if ch.label else ""
                ch_short = f" (0x{ch.short_uuid:04X})" if ch.short_uuid is not None else ""
                props_str = "|".join(ch.properties) if ch.properties else "(none)"
                pr(f"    {CYAN}  Char: {ch.uuid}{ch_short}{ch_label}{RESET}")
                pr(f"    {CYAN}      Properties: {props_str}{RESET}")
                if ch.descriptor_uuids:
                    pr(f"    {CYAN}      Descriptors: {', '.join(ch.descriptor_uuids)}{RESET}")
                if ch.read_error:
                    pr(f"    {CYAN}      Read: <{ch.read_error}>{RESET}")
                elif ch.read_value_hex:
                    val_line = f"hex={ch.read_value_hex}"
                    # Try to render printable utf-8 (strip trailing NULs that vendors often append)
                    text = ch.read_value_utf8.rstrip('\x00').rstrip()
                    if text and all(0x20 <= ord(c) <= 0x7E or c in "\r\n\t" for c in text):
                        val_line += f"    utf8='{text}'"
                    pr(f"    {CYAN}      Read: {val_line}{RESET}")


def print_report(sniffer: Sniffer) -> None:
    if not sniffer.devices:
        return
    pr()
    pr(f"{GREEN}=============================================================={RESET}")
    pr(f"{GREEN}  Device report ({len(sniffer.devices)} unique addresses){RESET}")
    pr(f"{GREEN}=============================================================={RESET}")
    pr()
    for info in sorted(sniffer.devices.values(), key=device_sort_key):
        print_device_block(info)
        pr()


# --- Live status ----------------------------------------------------------------------------
async def status_loop(sniffer: Sniffer, total_seconds: int) -> None:
    start = datetime.now()
    while True:
        await asyncio.sleep(1)
        elapsed = int((datetime.now() - start).total_seconds())
        remaining = max(0, total_seconds - elapsed) if total_seconds > 0 else None
        rem_str = f", remaining {remaining}s" if remaining is not None else ""
        msg = (
            f"\r  Scanning...  elapsed {elapsed}s{rem_str}"
            f"  |  {sniffer.total} packets  |  {len(sniffer.devices)} devices     "
        )
        print(msg, end="", flush=True)


# --- Main ------------------------------------------------------------------------------------
async def main() -> int:
    _enable_ansi()

    watcher = BluetoothLEAdvertisementWatcher()
    watcher.scanning_mode = BluetoothLEScanningMode.ACTIVE

    sniffer = Sniffer(filter_substring="")
    watcher.add_received(sniffer.on_received)

    pr()
    pr(f"{GREEN}=============================================================={RESET}")
    pr(f"{GREEN}  BLE sniffer started{RESET}")
    pr(f"{GREEN}    Phase 1: passive sniffing for {SCAN_SECONDS} seconds{RESET}")
    pr(f"{GREEN}    Phase 2: GATT deep-scan of every device found{RESET}")
    pr(f"{GREEN}    Output : console + {OUTPUT_TXT_PATH}{RESET}")
    pr(f"{GREEN}=============================================================={RESET}")
    pr()

    watcher.start()
    status_task = asyncio.create_task(status_loop(sniffer, SCAN_SECONDS))

    try:
        await asyncio.sleep(SCAN_SECONDS)
    except KeyboardInterrupt:
        pass
    finally:
        status_task.cancel()
        try:
            await status_task
        except asyncio.CancelledError:
            pass
        watcher.stop()
        print("\r" + " " * 100 + "\r", end="", flush=True)

        if sniffer.devices:
            print(f"{MAGENTA}Starting post-pair deep scan of {len(sniffer.devices)} device(s)...{RESET}")
            await deep_scan_all(sniffer)
            print(f"{MAGENTA}Deep scan complete.{RESET}")

        print_report(sniffer)

        pr(f"{GREEN}Sniffer stopped.{RESET}")
        pr(f"{GREEN}  Total packets received: {sniffer.total}{RESET}")
        pr(f"{GREEN}  Unique devices: {len(sniffer.devices)}{RESET}")
        if sniffer.total == 0:
            pr()
            pr("No packets at all. Possible causes:")
            pr("  - Bluetooth adapter disabled or not present on this PC")
            pr("  - No BLE devices broadcasting in range")
            pr("  - Windows Bluetooth service stopped (services.msc, 'Bluetooth Support Service')")

        try:
            save_report(OUTPUT_TXT_PATH)
            print(f"{GREEN}Report written to {OUTPUT_TXT_PATH}{RESET}")
        except Exception as e:
            print(f"Failed to write {OUTPUT_TXT_PATH}: {e}")

    return 0


if __name__ == "__main__":
    sys.exit(asyncio.run(main()))
