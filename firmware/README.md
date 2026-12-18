# Firmware Directory

Proprietary Razer firmware binaries are **not** redistributed in this repository due to copyright licensing.

Download the official **Razer Basilisk X HyperSpeed Firmware Updater (`v1.02.00_r2`, RZ01-03150)** from Razer Support:

- **Official Download Page:** [Razer Basilisk X HyperSpeed Firmware Updater | RZ01-03150](https://mysupport.razer.com/app/answers/detail/a_id/4553/~/razer-basilisk-x-hyperspeed-firmware-updater-%7C-rz01-03150)

Extract the firmware payloads locally on Windows, macOS, or Linux:

```bash
basiliskx-fwu extract-exe "/path/to/Basilisk X HyperSpeed_FirmwareUpdater_v1.02.00_r2.exe"
```

This generates the following gitignored files inside `firmware/`:

- `manifest.json` — metadata, versions, and SHA-256 / CRC-32 checksums
- `dongle_nxp.hex` — USB 2.4 GHz dongle NXP MCU image (`0320f16286c39c2126b1e63344af7d38320340c5b10fa9f9cdb210f3cb5cc498`)
- `dongle_nordic.hex` — USB 2.4 GHz dongle Nordic RF image (`34e23c1d9a9dc5ccb5345397d7a33fe8c67def453bc35aa2007762b03f4563c2`)
- `Madison_Mouse.dat` — Nordic Secure DFU signed init packet (`357ed1fb44e7715cd9bf68404540dfbd66904d66859d1c1b2874cebb4da6caba`)
- `Madison_Mouse.bin` — Mouse BLE/RF application firmware image (`464d5841032a6b0b5f141efe698028f412088e996f3e77f73176588628e90843`)

Expected installer SHA-256 (`Basilisk X HyperSpeed_FirmwareUpdater_v1.02.00_r2.exe`):

```text
0c797916048ca51d72581a39e15ef5ff53703b905e777d376a55e79ebad71405
```
