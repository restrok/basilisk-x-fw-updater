# Contributing

Thank you for your interest in contributing to **basilisk-x-fw-updater**!

## Strict Repository Rules

1. **Never commit proprietary firmware or Razer binaries** (`.exe`, `.dll`, `.hex`, `.bin`, `.dat`, `manifest.json`). CI automatically rejects commits containing these files.
2. **Never commit personal device identifiers** (real mouse serial numbers, Bluetooth MAC addresses, or local machine paths). Always use synthetic values in unit tests and examples.
3. **English only** for code, docstrings, comments, documentation, commit messages, and issues so the tool remains accessible to everyone.

## Development Setup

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

## Running Tests

The unit test suite runs completely offline using synthetic firmware fixtures and mocked HID/BLE backends:

```bash
python -m unittest discover -s tests -v
```

If you also want to run the optional verification test against an official Razer Windows updater `.exe` on your machine:

```bash
BASILISKX_OFFICIAL_EXE="/path/to/Basilisk X HyperSpeed_FirmwareUpdater_v1.02.00_r2.exe" \
  python -m unittest discover -s tests -v
```

## Submitting Pull Requests

- Keep changes focused and well-tested.
- Add unit tests for any new protocol command, parser, transport fix, or diagnostic check.
- Ensure all CI checks (cross-platform tests, linting, and static security scans) pass before requesting review.
