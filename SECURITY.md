# Security Policy

## Supported Versions

Only the latest release on the `main` branch is actively maintained and receives security fixes.

## Reporting a Vulnerability

Please **do not** report security vulnerabilities through public GitHub issues.

Instead, use **GitHub Private Vulnerability Reporting** (under the repository's **Security -> Advisories** tab) to report issues confidentially. Include:

- A clear description of the issue and affected module(s).
- Steps to reproduce or a minimal proof of concept.
- Potential impact (e.g., unsafe HID/BLE framing, malformed SFX/ZIP parsing, privilege/udev issues, or accidental bricking vectors).

You will receive an acknowledgment within 72 hours and a coordinated disclosure plan once verified.

## Hardware & Firmware Security Model

- **No Proprietary Firmware Redistribution:** This repository does **not** ship Razer firmware images (`.hex`, `.bin`, `.dat`) or Windows updater binaries (`.exe`, `.dll`). Users extract payloads locally from Razer's official signed installer using `basiliskx-fwu extract-exe`.
- **Cryptographic Verification:** The Basilisk X HyperSpeed mouse bootloader implements Nordic nRF5 Secure DFU and enforces **ECDSA-P256-SHA256** signature validation via the init packet (`Madison_Mouse.dat`). Unsigned or modified mouse firmware images are rejected by the hardware bootloader.
- **Flash Safety:** Every flashing operation performs strict checksum/CRC validation (`CRC-16 CCITT` for Dongle Nordic RF, byte-for-byte flash readback verification for Dongle NXP MCU, and `CRC-32` per 4 KB object for Mouse BLE DFU). Always ensure a fresh/charged AA battery in the mouse and a stable USB port before flashing.
- **No Sensitive Telemetry:** Diagnostic reports (`--json-log`) stay strictly local on your machine. Remember to strip your mouse serial number before sharing logs publicly in issues or discussions.
