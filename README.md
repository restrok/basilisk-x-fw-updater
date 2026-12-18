# Basilisk X HyperSpeed Cross-Platform Firmware Updater & 2.4 GHz Diagnostics

[![CI](https://github.com/restrok/basilisk-x-fw-updater/actions/workflows/ci.yml/badge.svg)](https://github.com/restrok/basilisk-x-fw-updater/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Python 3.10+](https://img.shields.io/badge/python-3.10+-blue.svg)](https://www.python.org/)

An open-source, cross-platform Python 3 firmware updater and **2.4 GHz micro-stutter diagnostic toolkit** for the **Razer Basilisk X HyperSpeed** mouse and 2.4 GHz HyperSpeed USB dongle, working on **Windows, macOS, and Linux**.

> **Disclaimer:** This is an independent community project and is **not** affiliated with or endorsed by Razer Inc. **No proprietary Razer firmware binaries are distributed in this repository.** You extract the official signed firmware locally from Razer's own Windows updater `.exe` using `basiliskx-fwu extract-exe`. Use at your own risk.

---

## Why This Tool Exists

1. **Cross-platform support:** Razer's official updater (`Basilisk X HyperSpeed_FirmwareUpdater_v1.02.00_r2.exe`) only runs on Windows.
2. **Fixes Windows BLE DFU connection failures:** Razer's official utility frequently gets stuck asking users to manually pair `DfuBasilisk` in Windows Bluetooth Settings. This tool connects directly via **WinRT GATT** (on Windows, bypassing cached GATT tables and handling already-paired/connected mice) and **Bleak** (on macOS/Linux) to perform Nordic nRF5 Secure DFU seamlessly — with automatic packet pacing and per-4 KB object retries.
3. **2.4 GHz micro-cut / stutter diagnostics (`debug` & `config`):** Built-in live telemetry and host audit tools help pinpoint whether 2.4 GHz dropouts are caused by firmware mismatches (e.g., dongle on `1.02.00` vs mouse on `1.00.15`), low polling rate (`125 Hz`), USB 3.x hub RF interference, or USB Selective Suspend.

---

## Features

- **Local SFX Firmware Extractor (`extract-exe`):** Extracts `dongle_nxp.hex`, `dongle_nordic.hex`, `Madison_Mouse.dat`, `Madison_Mouse.bin`, and `manifest.json` directly from Razer's official `.exe` on Linux, macOS, or Windows without running the Windows binary.
- **2.4 GHz USB Dongle Updater (`update-dongle`):** Flashes both chips on the HyperSpeed dongle (`1532:0083`) over 90-byte Razer HID Feature Reports:
  - **NXP MCU** (reboots to bootloader `1532:110E`, erases, flashes 64-byte chunks, verifies byte-for-byte, and reboots).
  - **Nordic RF IC** (enters Razer Flash Bootloader `177.*`, streams Intel HEX lines with running CCITT-16 CRC verification, and exits).
- **BLE Mouse Updater (`update-mouse`):** Reads mouse firmware over Razer's custom BLE GATT service (`52401523-f97c-7f90-0e7f-6c6f4e36db1c`), triggers DFU bootloader mode (`DfuBasilisk`), and flashes `Madison_Mouse.dat` + `Madison_Mouse.bin` via **Nordic nRF5 Secure DFU** (`0000FE59`) with CRC-32 verification, resume support, and automatic chunk retries.
- **2.4 GHz Debug & Micro-Cut Monitor (`debug`):**
  - Reads live dongle/mouse telemetry over 2.4 GHz: NXP FW, Dongle Nordic FW, Mouse RF FW, polling rate, battery level, DPI, idle sleep timeout, and USB/RF round-trip latency.
  - Audits Windows USB topology (flags intermediate USB 3.x hubs that radiate 2.4 GHz noise), USB Selective Suspend, and device power-off settings.
  - Captures real-time raw mouse HID packets (Win32 Raw Input API, filtered strictly to `VID_1532&PID_0083`) with microsecond timestamps and correlates packet gaps against concurrent USB/RF dongle heartbeats to classify dropouts as **`USB_STALL`**, **`RF_LINK_DROP`**, or **`RF_PACKET_GAP`**.
- **Driverless Configuration (`config`) & Local Web UI (`web`):** Configure DPI, up to 5 onboard DPI stages, onboard button remapping (`0x02:0x0C` — e.g. side shortcuts or disabling a damaged DPI button), polling rate (`125` / `500` / `1000` Hz), idle sleep timeout (`60`–`900` s), and low-battery LED warning threshold without Razer Synapse. Includes a zero-dependency macOS `IOKit` fallback (`IOUSBDeviceInterface`) that works without Input Monitoring TCC permissions.

---

## Quick Start

### 1. Install

```bash
git clone https://github.com/restrok/basilisk-x-fw-updater.git
cd basilisk-x-fw-updater

python -m venv .venv
# Linux / macOS:
source .venv/bin/activate
# Windows PowerShell:
# .\.venv\Scripts\Activate.ps1

pip install -e .
```

### 2. Download & Extract Official Firmware Payloads

Download the official **Razer Basilisk X HyperSpeed Firmware Updater (`v1.02.00_r2`, RZ01-03150)** from Razer Support:

- **Official Razer Support Page:** [Razer Basilisk X HyperSpeed Firmware Updater | RZ01-03150](https://mysupport.razer.com/app/answers/detail/a_id/4553/~/razer-basilisk-x-hyperspeed-firmware-updater-%7C-rz01-03150)

Then extract the firmware payloads locally on Windows, macOS, or Linux:

```bash
basiliskx-fwu extract-exe "/path/to/Basilisk X HyperSpeed_FirmwareUpdater_v1.02.00_r2.exe"
basiliskx-fwu info
```

#### Verified Official Checksums (`v1.02.00_r2`)

If you obtain the installer from an archive/mirror (e.g., Wayback Machine), verify its SHA-256 hash before extracting or flashing:

| File | Size | SHA-256 |
| --- | --- | --- |
| `Basilisk X HyperSpeed_FirmwareUpdater_v1.02.00_r2.exe` | 13,977,424 B | `0c797916048ca51d72581a39e15ef5ff53703b905e777d376a55e79ebad71405` |
| `dongle_nxp.hex` (extracted) | 720 lines | `0320f16286c39c2126b1e63344af7d38320340c5b10fa9f9cdb210f3cb5cc498` |
| `dongle_nordic.hex` (extracted) | 1,750 lines | `34e23c1d9a9dc5ccb5345397d7a33fe8c67def453bc35aa2007762b03f4563c2` |
| `Madison_Mouse.dat` (extracted) | 137 B | `357ed1fb44e7715cd9bf68404540dfbd66904d66859d1c1b2874cebb4da6caba` |
| `Madison_Mouse.bin` (extracted) | 86,136 B | `464d5841032a6b0b5f141efe698028f412088e996f3e77f73176588628e90843` |

### 3. Check Current Firmware Versions

```bash
basiliskx-fwu check
```

Example output:
```text
=== Checking USB 2.4GHz HyperSpeed Dongle ===
  Dongle NXP FW    : 1.02.00 (target: 1.02.00, up_to_date=True)
  Dongle Nordic FW : 1.02.00 (target: 1.02.00, up_to_date=True)
  Mouse RF FW      : 1.00.15 (target: 1.02.00, up_to_date=False)
=== Checking BLE Mouse ===
  Device    : Basilisk X HyperSpeed [XX:XX:XX:XX:XX:XX] [paired, connected=True]
  Mouse FW  : 1.00.15 (target: 1.02.00, up_to_date=False)
```

### 4. Update the 2.4 GHz USB Dongle

```bash
# Dry run first
basiliskx-fwu update-dongle --dry-run

# Flash NXP + Nordic RF firmware
basiliskx-fwu update-dongle
```

### 5. Update the Mouse over BLE DFU

1. Ensure the mouse has a fresh/charged AA battery.
2. Switch the mouse bottom toggle to **`BT`** (Bluetooth).
3. Run:
   ```bash
   basiliskx-fwu update-mouse
   ```
4. Wait ~1–2 minutes until the transfer reaches `100%` and the mouse resets. **Do not power off the mouse while flashing.**

> **Hardware DFU Shortcut:** If the mouse is not paired over Bluetooth or cannot enter DFU via GATT, switch the mouse **OFF**, then **press and hold Left + Right + Middle (scroll wheel) buttons simultaneously** and slide the switch to **`BT`**. The mouse will immediately advertise `DfuBasilisk`, and `basiliskx-fwu update-mouse` will detect and flash it directly without OS pairing.

---

## 2.4 GHz Debug & Micro-Cut Diagnostics

### Instant Telemetry Snapshot & Host Audit

```bash
basiliskx-fwu debug --snapshot
```

### Live Micro-Cut & Jitter Capture (Windows)

Move the mouse continuously during the capture window to measure real polling rate, `p50`/`p95`/`p99`/`max` inter-packet intervals, and classify any micro-cuts:

```bash
basiliskx-fwu debug --duration 30 --json-log telemetry.json
```

### Configure Mouse & Launch Local Web UI Without Synapse

```bash
# Open lightweight graphical Web UI at http://127.0.0.1:8765/
basiliskx-fwu web

# Or configure directly from the CLI
basiliskx-fwu config --buttons
basiliskx-fwu config --dpi 900 --polling-rate 500 --idle-time 300
basiliskx-fwu config --stages 800 1400 2400 --active-stage 2
basiliskx-fwu config --bind 0x60 0x00  # disable top DPI button
```

---

## OS Permissions Setup

- **Linux (USB HID):** Add `/etc/udev/rules.d/99-razer-basiliskx.rules`:
  ```udev
  SUBSYSTEM=="hidraw", ATTRS{idVendor}=="1532", ATTRS{idProduct}=="0083", MODE="0660", TAG+="uaccess"
  SUBSYSTEM=="hidraw", ATTRS{idVendor}=="1532", ATTRS{idProduct}=="110e", MODE="0660", TAG+="uaccess"
  ```
  Reload with: `sudo udevadm control --reload-rules && sudo udevadm trigger`.
- **Linux (BLE):** Ensure `bluez` is running and your user has D-Bus Bluetooth permissions.
- **macOS:** Grant **Bluetooth** permissions (for BLE mouse updates) in *System Settings -> Privacy & Security*. For 2.4 GHz USB dongle commands (`config`, `web`, `debug --snapshot`), `basiliskx-fwu` automatically falls back to native `IOKit` if `hidapi` lacks **Input Monitoring** permission.
- **Windows:** No extra driver needed. Close Razer Synapse while flashing to avoid concurrent HID Feature Report access.

---

## Protocol Architecture

| Target | Transport | Details |
| --- | --- | --- |
| **Dongle NXP MCU** | USB HID (`1532:0083` -> `1532:110E`) | 90-byte Feature Reports (Report ID `0x00`, XOR checksum at byte 88); commands `0x00/0x93`, `0x00/0x04`, `0x10/0x01`, `0x10/0x02` (64 B chunks), `0x10/0x83`, `0x10/0x05`. |
| **Dongle Nordic RF** | USB HID (`1532:0083`) | Commands `0x00/0x93` (`args[4..6]`), `0x0A/0x00` (poll until `177.*`), `0x0A/0x80`, `0x0A/0x02` (Intel HEX ASCII lines + CCITT-16 CRC over 92 B padded lines), `0x3C` CRC verify, `0x0C/0x00`. |
| **Mouse nRF52 BLE/RF** | BLE GATT + Nordic Secure DFU | Razer custom service `52401523-f97c-7f90-0e7f-6c6f4e36db1c` for version check & `EnterBL`; Nordic DFU `0000FE59` (`DfuBasilisk`) for signed ECDSA-P256-SHA256 init packet + 86,136 B image in 20 B packets with CRC-32 per 4 KB object. |

---

## Testing & Verification

```bash
python -m unittest discover -s tests -v
```

All unit tests run offline against synthetic firmware fixtures and mocked HID/BLE backends. See [CONTRIBUTING.md](CONTRIBUTING.md) and [SECURITY.md](SECURITY.md) for guidelines and security policies.

## License

[MIT](LICENSE)
