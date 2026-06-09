# ble-deep-scan

A one-button BLE diagnostic tool for Windows. Run it, walk into a room with BLE
devices, and get a single plain-text report containing everything that can be
collected without bonding:

- All distinct advertising packets per device (raw bytes plus dissected AD
  structures with Bluetooth SIG labels)
- Address type and Random-address subtype (Static / RPA / NRPA)
- Connectability, RSSI min/max/last, advertising-interval statistics
- Full GATT enumeration after auto-pair attempt: every service, every
  characteristic with its properties (Read/Write/Notify/Indicate), descriptors,
  and the read value (hex + UTF-8 where applicable)

Output goes to the console (with colours) AND to `last-scan.txt` (plain text,
no ANSI codes) - convenient for sending to someone else.

## What this is good for

- Identifying unknown vendor BLE devices: get the advertised service UUIDs,
  manufacturer-specific data, and any post-pair-readable strings
  (Manufacturer, Model, Firmware, Serial) in one report
- Documenting a fleet of BLE devices at once
- Comparing what a passive-scanning host sees vs. what an active scanner
  (e.g. nRF Connect on Android) reports - the script separates `ADV_IND`
  from `SCAN_RSP` so the difference is explicit

## Difference from typical BLE scanners

Most BLE scanner apps (nRF Connect on Android, generic scanners, etc.)
either merge `ADV_IND` and `SCAN_RSP` into one "Raw data" blob, or only show
one of the two. `ble-deep-scan` keeps the two packet types separate per
device, which makes it possible to see exactly which AD structures live
where - useful when a target BLE host is a passive-scanner-only system that
never receives the scan response.

It also automatically follows up with a GATT-level deep scan of every device
found, reading every readable characteristic. Most scanners stop at
advertising.

## Requirements

- Windows 10 or 11 with a BLE-capable Bluetooth adapter
- Python 3.9 or newer
- Microsoft's official `winsdk` package

```powershell
pip install winsdk
```

## Usage

```powershell
python ble-deep-scan.py
```

That is the entire interface. No arguments. The script:

1. Scans for 60 seconds in active mode
2. Connects to every device found and reads everything readable via GATT
3. Prints a per-device report to the console
4. Writes the same report (without ANSI colours) to `last-scan.txt` in the
   current working directory

`Ctrl+C` during phase 1 ends the sniff early and skips straight to the
deep-scan + report phase.

## How it works

The script uses the Windows Runtime
[`BluetoothLEAdvertisementWatcher`](https://learn.microsoft.com/en-us/uwp/api/windows.devices.bluetooth.advertisement.bluetoothleadvertisementwatcher)
in active-scanning mode via the `winsdk` Python bindings. Active scanning
elicits scan responses; the script records each packet's
`BluetoothLEAdvertisementType` so `ADV_IND` and `SCAN_RSP` stay separate.

For the deep scan, it calls
[`BluetoothLEDevice.FromBluetoothAddressAsync`](https://learn.microsoft.com/en-us/uwp/api/windows.devices.bluetooth.bluetoothledevice.frombluetoothaddressasync)
and enumerates the GATT tree with `BluetoothCacheMode.Uncached`. Read values
are stripped of trailing NULs and rendered as UTF-8 when printable.

## PowerShell 7 note

The script targets the WinRT API surface, which is only available in
Windows PowerShell 5.1 (`powershell.exe`), not in PowerShell 7 (`pwsh.exe`).
You don't usually need to think about this - you run the script via the
Python interpreter, not via PowerShell, so the difference doesn't apply.
Only relevant if you ever want to port the logic to pure PowerShell.

## License

MIT. See `LICENSE`.
