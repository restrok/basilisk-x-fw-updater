# Firmware Directory

Proprietary Razer firmware binaries are **not** included in this repository.

Download the official **Razer Basilisk X HyperSpeed Firmware Updater** (`.exe`) from Razer Support, then extract the firmware payloads locally on Windows, macOS, or Linux:

```bash
basiliskx-fwu extract-exe "/path/to/Basilisk X HyperSpeed_FirmwareUpdater_v1.02.00_r2.exe"
```

This creates the following gitignored files inside `firmware/`:

- `manifest.json` — metadata, versions, and SHA-256 / CRC-32 checksums
- `dongle_nxp.hex` — USB 2.4 GHz dongle NXP MCU image
- `dongle_nordic.hex` — USB 2.4 GHz dongle Nordic RF image
- `Madison_Mouse.dat` — Nordic Secure DFU signed init packet
- `Madison_Mouse.bin` — Mouse BLE/RF application firmware image
