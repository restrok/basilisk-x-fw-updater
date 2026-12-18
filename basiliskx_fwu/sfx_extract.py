"""Cross-platform extractor for the official Razer Basilisk X HyperSpeed Windows SFX updater."""

from __future__ import annotations

import hashlib
import io
import json
import struct
import zipfile
import zlib
from pathlib import Path
from typing import Any, Dict, List

ZIP_LOCAL_HEADER_SIG = b"PK\x03\x04"
ZIP_EOCD_SIG = b"PK\x05\x06"
DOTNET_RESOURCE_MAGIC = 0xBEEFCACE


def _read_7bit_int(data: bytes, pos: int) -> tuple[int, int]:
    val = 0
    shift = 0
    while True:
        b = data[pos]
        pos += 1
        val |= (b & 0x7F) << shift
        if not (b & 0x80):
            return val, pos
        shift += 7


def parse_dotnet_resources(raw: bytes) -> Dict[str, Any]:
    """Decode a ``.resources`` stream serialized with ``System.Resources.ResourceWriter``."""
    magic, _res_mgr_ver, hdr_len = struct.unpack_from("<III", raw, 0)
    if magic != DOTNET_RESOURCE_MAGIC:
        raise ValueError(f"Not a .NET .resources stream (magic={magic:#x})")

    pos = 12 + hdr_len
    _ver, num_res, num_types = struct.unpack_from("<III", raw, pos)
    pos += 12
    for _ in range(num_types):
        slen, pos = _read_7bit_int(raw, pos)
        pos += slen
    pos = (pos + 7) & ~7
    pos += 4 * num_res  # name hashes
    name_offsets = struct.unpack_from(f"<{num_res}I", raw, pos)
    pos += 4 * num_res
    data_section_offset = struct.unpack_from("<I", raw, pos)[0]
    pos += 4
    name_section_offset = pos

    out: Dict[str, Any] = {}
    for i in range(num_res):
        npos = name_section_offset + name_offsets[i]
        nlen, npos = _read_7bit_int(raw, npos)
        name = raw[npos : npos + nlen].decode("utf-16le")
        val_offset = struct.unpack_from("<I", raw, npos + nlen)[0]
        off = data_section_offset + val_offset
        tcode, vpos = _read_7bit_int(raw, off)
        if tcode == 0:
            val: Any = None
        elif tcode == 1:
            slen, vpos = _read_7bit_int(raw, vpos)
            val = raw[vpos : vpos + slen].decode("utf-8", errors="replace")
        elif tcode == 2:
            val = bool(raw[vpos])
        elif tcode == 6:
            val = raw[vpos]
        elif tcode == 8:
            val = struct.unpack_from("<i", raw, vpos)[0]
        elif tcode == 9:
            val = struct.unpack_from("<I", raw, vpos)[0]
        elif tcode == 10:
            val = struct.unpack_from("<q", raw, vpos)[0]
        elif tcode == 11:
            val = struct.unpack_from("<Q", raw, vpos)[0]
        elif tcode == 12:
            val = struct.unpack_from("<f", raw, vpos)[0]
        elif tcode == 0x20:
            blen = struct.unpack_from("<I", raw, vpos)[0]
            val = raw[vpos + 4 : vpos + 4 + blen]
        else:
            val = raw[vpos : vpos + 32]
        out[name] = val
    return out


def extract_zip_from_sfx(exe_bytes: bytes) -> zipfile.ZipFile:
    """Locate and open the appended ZIP archive inside a Razer SFX executable."""
    # Find the last EOCD signature near the end of the EXE, or scan PK\x03\x04
    eocd = exe_bytes.rfind(ZIP_EOCD_SIG)
    if eocd != -1:
        # zipfile handles SFX overlays natively when given an in-memory buffer
        try:
            zf = zipfile.ZipFile(io.BytesIO(exe_bytes), "r")
            zf.namelist()
            return zf
        except zipfile.BadZipFile:
            pass

    start = exe_bytes.find(ZIP_LOCAL_HEADER_SIG)
    if start == -1:
        raise ValueError("Could not find embedded ZIP archive inside SFX executable")
    return zipfile.ZipFile(io.BytesIO(exe_bytes[start:]), "r")


def extract_firmware_from_exe(exe_path: Path, out_dir: Path) -> Dict[str, Any]:
    """Extract dongle Intel HEX images, BLE mouse payloads, and manifest from a Razer ``.exe``."""
    exe_bytes = exe_path.read_bytes()
    with extract_zip_from_sfx(exe_bytes) as zf:
        res_raw = zf.read("DeviceUpdater.resources")
        res = parse_dotnet_resources(res_raw)

        dat_bytes = bytes(res.get("InitPKTData") or zf.read("Madison_Mouse.dat"))
        bin_bytes = bytes(res.get("FWPKTData") or zf.read("Madison_Mouse.bin"))

    nxp_num = int(res["DockFWLineNum"])
    flash_num = int(res["DockFlashFWLineNum"])
    nxp_lines: List[str] = [str(res[f"DockFWLine{i}"]).rstrip("\r\n") for i in range(nxp_num)]
    flash_lines: List[str] = [str(res[f"DockFlashFWLine{i}"]).rstrip("\r\n") for i in range(flash_num)]

    out_dir.mkdir(parents=True, exist_ok=True)
    nxp_path = out_dir / "dongle_nxp.hex"
    nordic_path = out_dir / "dongle_nordic.hex"
    dat_path = out_dir / "Madison_Mouse.dat"
    bin_path = out_dir / "Madison_Mouse.bin"

    nxp_bytes = ("\n".join(nxp_lines) + "\n").encode("ascii")
    nordic_bytes = ("\n".join(flash_lines) + "\n").encode("ascii")

    nxp_path.write_bytes(nxp_bytes)
    nordic_path.write_bytes(nordic_bytes)
    dat_path.write_bytes(dat_bytes)
    bin_path.write_bytes(bin_bytes)

    manifest: Dict[str, Any] = {
        "product": res.get("ProductName", "Basilisk X HyperSpeed"),
        "dongle": {
            "vid": int(res["DockVID"], 16),
            "pid": int(res["DockPID"], 16),
            "bl_vid": int(res["DockBLVID"], 16),
            "bl_pid": int(res["DockBLPID"], 16),
            "bl_bcd_pid": int(res["DockBCDPID_BL"], 16),
            "dev_type": int(res["DockDevType"]),
            "report_type": int(res["DockReportType"]),
            "feature_report_len": int(res["DockFeatureReportLen"]),
            "bl_ver": float(res["DockBLVer"]),
            "nxp_version": str(res["DockNXPFWVer"]),
            "nordic_version": str(res.get("DockFlashFWVer", res["DockNXPFWVer"])),
            "update_nxp": str(res.get("UpdateNXP", "True")).lower() == "true",
            "update_nordic": str(res.get("UpdateFlash", "True")).lower() == "true",
            "nxp_hex_file": "dongle_nxp.hex",
            "nxp_hex_lines": nxp_num,
            "nxp_hex_sha256": hashlib.sha256(nxp_bytes).hexdigest(),
            "nordic_hex_file": "dongle_nordic.hex",
            "nordic_hex_lines": flash_num,
            "nordic_hex_sha256": hashlib.sha256(nordic_bytes).hexdigest(),
        },
        "mouse": {
            "dfu_name": str(res.get("MouseDfuNam", "DfuBasilisk")),
            "version": str(res.get("MouseFWVer", "1.02.00")),
            "dat_file": "Madison_Mouse.dat",
            "dat_size": len(dat_bytes),
            "dat_crc32": zlib.crc32(dat_bytes) & 0xFFFFFFFF,
            "dat_sha256": hashlib.sha256(dat_bytes).hexdigest(),
            "bin_file": "Madison_Mouse.bin",
            "bin_size": len(bin_bytes),
            "bin_crc32": zlib.crc32(bin_bytes) & 0xFFFFFFFF,
            "bin_sha256": hashlib.sha256(bin_bytes).hexdigest(),
            "data_packet_size": int(res.get("DataPacketSize", 20)),
            "page_size": int(res.get("PageSize", 4096)),
        },
    }
    (out_dir / "manifest.json").write_text(
        json.dumps(manifest, indent=2) + "\n", encoding="utf-8"
    )
    return manifest
