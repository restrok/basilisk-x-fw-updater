"""Tests for SFX Windows executable firmware extraction and CLI commands."""

import io
import json
import os
import struct
import tempfile
import unittest
import zipfile
from contextlib import redirect_stdout
from pathlib import Path
from typing import Any, Dict

from basiliskx_fwu.cli import main as cli_main
from basiliskx_fwu.sfx_extract import DOTNET_RESOURCE_MAGIC, extract_firmware_from_exe

REPO_ROOT = Path(__file__).resolve().parent.parent
FW_DIR = REPO_ROOT / "firmware"
OFFICIAL_EXE_ENV = os.environ.get("BASILISKX_OFFICIAL_EXE", "")


def _encode_7bit_int(val: int) -> bytes:
    out = bytearray()
    while True:
        b = val & 0x7F
        val >>= 7
        if val:
            out.append(b | 0x80)
        else:
            out.append(b)
            return bytes(out)


def _build_synthetic_dotnet_resources(entries: Dict[str, Any]) -> bytes:
    """Serialize a minimal valid .NET ``.resources`` stream for unit tests."""
    header = struct.pack("<III", DOTNET_RESOURCE_MAGIC, 1, 0)
    names_blob = bytearray()
    data_blob = bytearray()
    name_offsets = []

    for name, val in entries.items():
        name_offsets.append(len(names_blob))
        val_offset = len(data_blob)
        name_bytes = name.encode("utf-16le")
        names_blob.extend(_encode_7bit_int(len(name_bytes)))
        names_blob.extend(name_bytes)
        names_blob.extend(struct.pack("<I", val_offset))

        if isinstance(val, str):
            raw_s = val.encode("utf-8")
            data_blob.extend(_encode_7bit_int(1))
            data_blob.extend(_encode_7bit_int(len(raw_s)))
            data_blob.extend(raw_s)
        elif isinstance(val, int):
            data_blob.extend(_encode_7bit_int(8))
            data_blob.extend(struct.pack("<i", val))
        elif isinstance(val, bytes):
            data_blob.extend(_encode_7bit_int(0x20))
            data_blob.extend(struct.pack("<I", len(val)))
            data_blob.extend(val)
        else:
            raise TypeError(f"Unsupported test resource value type: {type(val)}")

    num_res = len(entries)
    body = bytearray()
    body.extend(struct.pack("<III", 2, num_res, 0))
    while (len(header) + len(body)) % 8 != 0:
        body.append(0)
    body.extend(b"\x00" * (4 * num_res))  # name hashes (unused by parser)
    body.extend(struct.pack(f"<{num_res}I", *name_offsets))
    data_section_offset = len(header) + len(body) + 4 + len(names_blob)
    body.extend(struct.pack("<I", data_section_offset))
    body.extend(names_blob)
    body.extend(data_blob)
    return header + bytes(body)


class SfxExtractAndCliTests(unittest.TestCase):
    def test_synthetic_sfx_extraction_and_cli_info(self) -> None:
        res_bytes = _build_synthetic_dotnet_resources(
            {
                "ProductName": "Basilisk X HyperSpeed",
                "DockVID": "1532",
                "DockPID": "0083",
                "DockBLVID": "1532",
                "DockBLPID": "110E",
                "DockBCDPID_BL": "0083",
                "DockDevType": 4,
                "DockReportType": 4,
                "DockFeatureReportLen": 91,
                "DockBLVer": "2.0",
                "DockNXPFWVer": "1.02.00",
                "DockFlashFWVer": "1.02.00",
                "UpdateNXP": "True",
                "UpdateFlash": "True",
                "DockFWLineNum": 2,
                "DockFWLine0": ":020000001122CB",
                "DockFWLine1": ":00000001FF",
                "DockFlashFWLineNum": 2,
                "DockFlashFWLine0": ":02000000334487",
                "DockFlashFWLine1": ":00000001FF",
                "MouseDfuNam": "DfuBasilisk",
                "MouseFWVer": "1.02.00",
                "InitPKTData": b"\xAA" * 137,
                "FWPKTData": b"\x55" * 1024,
                "DataPacketSize": 20,
                "PageSize": 4096,
            }
        )

        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            fake_exe = tmp_path / "fake_updater.exe"
            zbuf = io.BytesIO()
            with zipfile.ZipFile(zbuf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
                zf.writestr("DeviceUpdater.resources", res_bytes)
            # Prepend a fake MZ stub to exercise SFX overlay parsing
            fake_exe.write_bytes(b"MZ" + b"\x00" * 126 + zbuf.getvalue())

            out_dir = tmp_path / "fw"
            manifest = extract_firmware_from_exe(fake_exe, out_dir)
            self.assertEqual(manifest["product"], "Basilisk X HyperSpeed")
            self.assertEqual(manifest["dongle"]["nxp_hex_lines"], 2)
            self.assertEqual(manifest["dongle"]["nordic_hex_lines"], 2)
            self.assertEqual(manifest["mouse"]["dat_size"], 137)
            self.assertEqual(manifest["mouse"]["bin_size"], 1024)

            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = cli_main(["--firmware-dir", str(out_dir), "info"])
            self.assertEqual(rc, 0)
            out = buf.getvalue()
            self.assertIn("Basilisk X HyperSpeed", out)
            self.assertIn("1532:0083", out)
            self.assertIn("1532:110E", out)
            self.assertIn("1.02.00", out)

    @unittest.skipUnless(
        bool(OFFICIAL_EXE_ENV)
        and Path(OFFICIAL_EXE_ENV).is_file()
        and (FW_DIR / "manifest.json").is_file(),
        "Set BASILISKX_OFFICIAL_EXE to verify against an official local Razer .exe",
    )
    def test_extract_from_official_exe_matches_local_firmware(self) -> None:
        expected_manifest = json.loads((FW_DIR / "manifest.json").read_text(encoding="utf-8"))
        with tempfile.TemporaryDirectory() as tmp:
            out_dir = Path(tmp) / "fw"
            manifest = extract_firmware_from_exe(Path(OFFICIAL_EXE_ENV), out_dir)
            self.assertEqual(
                manifest["dongle"]["nxp_hex_sha256"],
                expected_manifest["dongle"]["nxp_hex_sha256"],
            )
            self.assertEqual(
                manifest["dongle"]["nordic_hex_sha256"],
                expected_manifest["dongle"]["nordic_hex_sha256"],
            )
            self.assertEqual(
                manifest["mouse"]["dat_sha256"],
                expected_manifest["mouse"]["dat_sha256"],
            )
            self.assertEqual(
                manifest["mouse"]["bin_sha256"],
                expected_manifest["mouse"]["bin_sha256"],
            )


if __name__ == "__main__":
    unittest.main()
