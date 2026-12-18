"""Pure protocol definitions, packet codecs, Intel HEX conversion, and CRCs.

Every constant, packet offset, and algorithm in this module mirrors the
reverse-engineered behavior of ``Basilisk X HyperSpeed_FirmwareUpdater_v1.02.00_r2.exe``,
``BasiliskXHyperSpeedCustomerFWU.exe``, and ``FWUpdaterDLL.dll``.
"""

from __future__ import annotations

import struct
import zlib
from collections.abc import Iterable
from dataclasses import dataclass

# ---------------------------------------------------------------------------
# USB HID Identifiers (2.4 GHz HyperSpeed Dongle)
# ---------------------------------------------------------------------------

RAZER_VID = 0x1532
DONGLE_NORMAL_PID = 0x0083
DONGLE_BL_PID = 0x110E
DONGLE_BL_BCD_PID = 0x0083

MOUSE_VID = 0x1532
MOUSE_PID = 0x0082

# Razer 90-byte HID Feature Report framing (91 bytes on wire with Report ID 0x00)
REPORT_ID = 0x00
RAZER_REPORT_LEN = 90
RAZER_HID_BUF_LEN = 91
RAZER_ARGS_OFFSET = 8
RAZER_MAX_ARGS_LEN = 80
RAZER_CRC_OFFSET = 88

# Response status byte (report[0])
STATUS_NEW = 0x00
STATUS_BUSY = 0x01
STATUS_SUCCESS = 0x02
STATUS_FAIL = 0x03
STATUS_TIMEOUT = 0x04
STATUS_NOT_SUPPORTED = 0x05

STATUS_NAMES = {
    STATUS_NEW: "NEW",
    STATUS_BUSY: "BUSY",
    STATUS_SUCCESS: "SUCCESS",
    STATUS_FAIL: "FAIL",
    STATUS_TIMEOUT: "TIMEOUT",
    STATUS_NOT_SUPPORTED: "NOT_SUPPORTED",
}

# Dongle NXP DFU constants
NXP_CHUNK_LEN = 64  # Common.PACKLEN
HEX_BIN_PAGE_ALIGN = 512

# Dongle Nordic Flash Bootloader constants
NORDIC_BL_VERSION_PREFIX = "177."
NORDIC_LINE_PAD_LEN = 92

# ---------------------------------------------------------------------------
# BLE GATT UUIDs & Nordic Secure DFU Constants (Basilisk X HyperSpeed Mouse)
# ---------------------------------------------------------------------------

# Razer custom BLE service & characteristics (Mouse normal mode)
RAZER_BLE_SERVICE_UUID = "52401523-f97c-7f90-0e7f-6c6f4e36db1c"
RAZER_BLE_WRITE_CHAR_UUID = "52401524-f97c-7f90-0e7f-6c6f4e36db1c"
RAZER_BLE_NOTIFY_CHAR_UUID = "52401525-f97c-7f90-0e7f-6c6f4e36db1c"

RAZER_BLE_CMD_GET_FW_VER = bytes([0x00, 0x00, 0x00, 0x00, 0x00, 0x81, 0x00, 0x00])
RAZER_BLE_CMD_ENTER_DFU_STEP1 = bytes([0x00, 0x02, 0x00, 0x00, 0x01, 0x02, 0x00, 0x00])
RAZER_BLE_CMD_ENTER_DFU_STEP2 = bytes([0x01, 0x00])

# Nordic nRF5 Secure DFU Service & Characteristics
DFU_SERVICE_UUID = "0000fe59-0000-1000-8000-00805f9b34fb"
DFU_CONTROL_CHAR_UUID = "8ec90001-f315-4f60-9fb8-838830daea50"
DFU_PACKET_CHAR_UUID = "8ec90002-f315-4f60-9fb8-838830daea50"
DFU_DEFAULT_ADV_NAME = "DfuBasilisk"
DFU_BLE_PACKET_MTU = 20

# Nordic Secure DFU Opcodes
DFU_OP_CREATE = 0x01
DFU_OP_SET_PRN = 0x02
DFU_OP_CALC_CHECKSUM = 0x03
DFU_OP_EXECUTE = 0x04
DFU_OP_SELECT = 0x06
DFU_OP_RESPONSE = 0x60

DFU_OBJ_COMMAND = 0x01
DFU_OBJ_DATA = 0x02

DFU_RES_SUCCESS = 0x01
DFU_RES_NAMES = {
    0x00: "INVALID_CODE",
    0x01: "SUCCESS",
    0x02: "OPCODE_NOT_SUPPORTED",
    0x03: "INVALID_PARAMETER",
    0x04: "INSUFFICIENT_RESOURCES",
    0x05: "INVALID_OBJECT",
    0x07: "UNSUPPORTED_TYPE",
    0x08: "OPERATION_NOT_PERMITTED",
    0x0A: "OPERATION_FAILED",
    0x0B: "EXTENDED_ERROR",
}


class ProtocolError(RuntimeError):
    """Raised when a device response violates protocol expectations."""


# ---------------------------------------------------------------------------
# Checksums & Version Helpers
# ---------------------------------------------------------------------------


def razer_report_crc(report90: bytes | bytearray) -> int:
    """Compute the 1-byte XOR checksum over bytes [2..87] of a 90-byte Razer report."""
    if len(report90) != RAZER_REPORT_LEN:
        raise ValueError(f"Expected 90-byte report, got {len(report90)}")
    crc = 0
    for b in report90[2:RAZER_CRC_OFFSET]:
        crc ^= b
    return crc & 0xFF


def crc16_razer(data: bytes, initial: int = 0xFFFF) -> tuple[int, bytes]:
    """Stateful-equivalent CCITT CRC-16 matching ``AtherisCustomerFWU.Common.CRC16``.

    Returns ``(crc_int, big_endian_2_bytes)``.
    """
    crc = initial & 0xFFFF
    for byte in data:
        crc = (((crc >> 8) & 0xFF) | ((crc << 8) & 0xFFFF)) & 0xFFFF
        crc = (crc ^ byte) & 0xFFFF
        crc = (crc ^ ((crc & 0xFF) >> 4)) & 0xFFFF
        crc = (crc ^ ((crc << 12) & 0xFFFF)) & 0xFFFF
        crc = (crc ^ (((crc & 0xFF) << 5) & 0xFFFF)) & 0xFFFF
    return crc, bytes([(crc >> 8) & 0xFF, crc & 0xFF])


def crc32_ieee(data: bytes) -> int:
    """Standard reflected CRC-32 matching ``AtherisCustomerFWU.Crc32``."""
    return zlib.crc32(data) & 0xFFFFFFFF


def parse_version_tuple(version_str: str) -> tuple[int, int, int]:
    """Parse ``major.minor.rev`` string into an integer tuple."""
    parts = [int(p) for p in version_str.strip().split(".")]
    while len(parts) < 3:
        parts.append(0)
    return (parts[0], parts[1], parts[2])


def compare_versions(current: str, target: str) -> int:
    """Return -1 if current < target, 0 if equal, 1 if current > target."""
    c = parse_version_tuple(current)
    t = parse_version_tuple(target)
    return (c > t) - (c < t)


# ---------------------------------------------------------------------------
# Razer 90-Byte Feature Report Builders & Parsers
# ---------------------------------------------------------------------------


def build_razer_report(
    command_class: int,
    command_id: int,
    data_size: int,
    args: bytes = b"",
    *,
    status: int = STATUS_NEW,
    transaction_id: int = 0x00,
    remaining_packets: int = 0x0000,
    protocol_type: int = 0x00,
) -> bytes:
    """Construct a 90-byte Razer HID feature report with XOR CRC at byte 88."""
    if len(args) > RAZER_MAX_ARGS_LEN:
        raise ValueError(f"args length {len(args)} exceeds max {RAZER_MAX_ARGS_LEN}")
    buf = bytearray(RAZER_REPORT_LEN)
    buf[0] = status & 0xFF
    buf[1] = transaction_id & 0xFF
    buf[2] = (remaining_packets >> 8) & 0xFF
    buf[3] = remaining_packets & 0xFF
    buf[4] = protocol_type & 0xFF
    buf[5] = data_size & 0xFF
    buf[6] = command_class & 0xFF
    buf[7] = command_id & 0xFF
    if args:
        buf[RAZER_ARGS_OFFSET : RAZER_ARGS_OFFSET + len(args)] = args
    buf[RAZER_CRC_OFFSET] = razer_report_crc(buf)
    buf[89] = 0x00
    return bytes(buf)


def unpack_hid_feature_response(raw: bytes) -> bytes:
    """Normalize a 90-byte or 91-byte (leading 0x00 Report ID) feature report."""
    if len(raw) == RAZER_HID_BUF_LEN and raw[0] == REPORT_ID:
        return bytes(raw[1:RAZER_HID_BUF_LEN])
    if len(raw) == RAZER_REPORT_LEN:
        return bytes(raw)
    if len(raw) > RAZER_HID_BUF_LEN and raw[0] == REPORT_ID:
        return bytes(raw[1 : 1 + RAZER_REPORT_LEN])
    raise ProtocolError(f"Unexpected HID feature report length: {len(raw)}")


def validate_razer_response(req90: bytes, resp90: bytes) -> bool:
    """Return True if ``resp90`` is a completed SUCCESS match for ``req90``.

    Raises ``ProtocolError`` on explicit device failure statuses (FAIL /
    TIMEOUT / NOT_SUPPORTED). Returns False if still BUSY or mismatched so the
    caller can keep polling.
    """
    if len(resp90) != RAZER_REPORT_LEN:
        return False
    if resp90[1] != req90[1] or resp90[6] != req90[6] or resp90[7] != req90[7]:
        return False
    status = resp90[0]
    if status == STATUS_SUCCESS:
        return True
    if status in (STATUS_NEW, STATUS_BUSY):
        return False
    raise ProtocolError(
        f"Razer command ({req90[6]:#04x}, {req90[7]:#04x}) failed with status "
        f"{STATUS_NAMES.get(status, hex(status))}"
    )


# Specific Dongle Command Builders / Parsers


def cmd_get_nxp_fw_version() -> bytes:
    """Query Dongle NXP + Nordic RF versions (dev_type == 4 returns both in args[0..2] and args[4..6])."""
    return build_razer_report(0x00, 0x93, 0x08)


def parse_nxp_fw_version(resp90: bytes) -> str:
    args = resp90[RAZER_ARGS_OFFSET:]
    return f"{args[0]}.{args[1]:02d}.{args[2]:02d}"


def cmd_get_nordic_fw_version() -> bytes:
    """Query Dongle Nordic RF version (dev_type == 4 uses 0x00,0x93; legacy uses 0x00,0x87)."""
    return build_razer_report(0x00, 0x93, 0x08)


def cmd_get_legacy_fw_version() -> bytes:
    """Query legacy/mouse wireless firmware version via (0x00, 0x87)."""
    return build_razer_report(0x00, 0x87, 0x08)


def parse_nordic_fw_version(resp90: bytes) -> str:
    args = resp90[RAZER_ARGS_OFFSET:]
    return f"{args[4]}.{args[5]:02d}.{args[6]:02d}"


def parse_wireless_mouse_fw_version(resp90: bytes) -> str:
    """Parse mouse/wireless firmware version from (0x00, 0x87) args[0..2]."""
    args = resp90[RAZER_ARGS_OFFSET:]
    return f"{args[0]}.{args[1]:02d}.{args[2]:02d}"


# Diagnostic & configuration HID commands (2.4 GHz Dongle / Mouse over RF)

VARSTORE = 0x01
NOSTORE = 0x00

POLLING_RATE_CODE_TO_HZ = {
    0x01: 1000,
    0x02: 500,
    0x08: 125,
}
POLLING_RATE_HZ_TO_CODE = {hz: code for code, hz in POLLING_RATE_CODE_TO_HZ.items()}

BUTTON_SLOTS: list[tuple[int, str]] = [
    (0x01, "Left Click"),
    (0x02, "Right Click"),
    (0x03, "Middle Click"),
    (0x04, "Side Button 4 (Back)"),
    (0x05, "Side Button 5 (Forward)"),
    (0x09, "Scroll Up"),
    (0x0A, "Scroll Down"),
    (0x60, "DPI Button (Top)"),
]
BUTTON_SLOT_NAMES: dict[int, str] = dict(BUTTON_SLOTS)

MOUSE_ACTION_NAMES: dict[int, str] = {
    0x01: "Left Click",
    0x02: "Right Click",
    0x03: "Middle Click",
    0x04: "Mouse Button 4 (Back)",
    0x05: "Mouse Button 5 (Forward)",
    0x09: "Scroll Up",
    0x0A: "Scroll Down",
}

DPI_ACTION_NAMES: dict[int, str] = {
    0x01: "DPI Stage +",
    0x02: "DPI Stage -",
    0x05: "DPI Clutch",
    0x06: "DPI Cycle",
}

HID_KEY_NAMES: dict[int, str] = {
    **{0x04 + i: chr(ord("A") + i) for i in range(26)},
    0x1E: "1",
    0x1F: "2",
    0x20: "3",
    0x21: "4",
    0x22: "5",
    0x23: "6",
    0x24: "7",
    0x25: "8",
    0x26: "9",
    0x27: "0",
    0x28: "Enter",
    0x29: "Esc",
    0x2A: "Backspace",
    0x2B: "Tab",
    0x2C: "Space",
    0x3A: "F1",
    0x3B: "F2",
    0x3C: "F3",
    0x3D: "F4",
    0x3E: "F5",
    0x3F: "F6",
    0x40: "F7",
    0x41: "F8",
    0x42: "F9",
    0x43: "F10",
    0x44: "F11",
    0x45: "F12",
    0x4F: "Right",
    0x50: "Left",
    0x51: "Down",
    0x52: "Up",
}

MODIFIER_BITS: list[tuple[int, str]] = [
    (0x01, "Ctrl"),
    (0x02, "Shift"),
    (0x04, "Alt/Opt"),
    (0x08, "Cmd/Win"),
    (0x10, "RCtrl"),
    (0x20, "RShift"),
    (0x40, "RAlt"),
    (0x80, "RCmd"),
]


@dataclass(frozen=True)
class ButtonMapping:
    slot: int
    name: str
    hypershift: int
    kind: int
    payload: tuple[int, ...]
    label: str


def describe_button_binding(kind: int, payload: bytes | tuple[int, ...]) -> str:
    """Return a human-readable label for a Razer button function block."""
    if kind == 0x00:
        return "Disabled"
    if kind == 0x01 and len(payload) >= 1:
        code = payload[0]
        return MOUSE_ACTION_NAMES.get(code, f"Mouse 0x{code:02x}")
    if kind == 0x02 and len(payload) >= 2:
        mod, key = payload[0], payload[1]
        parts = [name for bit, name in MODIFIER_BITS if mod & bit]
        key_name = HID_KEY_NAMES.get(key, f"HID 0x{key:02x}")
        if key:
            parts.append(key_name)
        return " + ".join(parts) if parts else "Empty Key"
    if kind == 0x06 and len(payload) >= 1:
        code = payload[0]
        return DPI_ACTION_NAMES.get(code, f"DPI Fn 0x{code:02x}")
    return f"Custom kind=0x{kind:02x} ({bytes(payload).hex()})"


def cmd_get_serial() -> bytes:
    return build_razer_report(0x00, 0x82, 0x16)


def parse_serial(resp90: bytes) -> str:
    raw = resp90[RAZER_ARGS_OFFSET : RAZER_ARGS_OFFSET + 22]
    return raw.split(b"\x00", 1)[0].decode("ascii", errors="replace").strip()


def cmd_get_polling_rate() -> bytes:
    return build_razer_report(0x00, 0x85, 0x01)


def cmd_set_polling_rate(hz: int) -> bytes:
    if hz not in POLLING_RATE_HZ_TO_CODE:
        raise ValueError(f"Unsupported polling rate {hz} Hz (valid: 125, 500, 1000)")
    return build_razer_report(0x00, 0x05, 0x01, bytes([POLLING_RATE_HZ_TO_CODE[hz]]))


def parse_polling_rate(resp90: bytes) -> tuple[int, int]:
    """Return ``(hz, raw_code)`` from (0x00, 0x85) response."""
    code = resp90[RAZER_ARGS_OFFSET]
    return POLLING_RATE_CODE_TO_HZ.get(code, 0), code


def cmd_get_device_mode() -> bytes:
    return build_razer_report(0x00, 0x84, 0x02)


def cmd_get_battery() -> bytes:
    return build_razer_report(0x07, 0x80, 0x02)


def parse_battery(resp90: bytes) -> tuple[float, int]:
    """Return ``(percentage_0_to_100, raw_byte_0_to_255)``."""
    raw_val = resp90[RAZER_ARGS_OFFSET + 1]
    pct = round((raw_val * 100.0) / 255.0, 1)
    return pct, raw_val


def cmd_get_idle_time() -> bytes:
    return build_razer_report(0x07, 0x83, 0x02)


def cmd_set_idle_time(seconds: int) -> bytes:
    if not (60 <= seconds <= 900):
        raise ValueError("Idle time must be between 60 and 900 seconds")
    return build_razer_report(0x07, 0x03, 0x02, struct.pack(">H", seconds))


def parse_idle_time(resp90: bytes) -> int:
    return struct.unpack_from(">H", resp90, RAZER_ARGS_OFFSET)[0]


def cmd_get_dpi(*, store: bool = True) -> bytes:
    return build_razer_report(0x04, 0x85, 0x07, bytes([VARSTORE if store else NOSTORE]))


def parse_dpi(resp90: bytes) -> tuple[int, int]:
    args = resp90[RAZER_ARGS_OFFSET:]
    dpi_x = (args[1] << 8) | args[2]
    dpi_y = (args[3] << 8) | args[4]
    return dpi_x, dpi_y


def cmd_set_dpi(dpi_x: int, dpi_y: int | None = None, *, store: bool = True) -> bytes:
    if dpi_y is None:
        dpi_y = dpi_x
    if not (100 <= dpi_x <= 16000 and 100 <= dpi_y <= 16000):
        raise ValueError("DPI must be between 100 and 16000")
    args = struct.pack(">BHH", VARSTORE if store else NOSTORE, dpi_x, dpi_y)
    return build_razer_report(0x04, 0x05, 0x07, args)


def cmd_get_dpi_stages(*, store: bool = True) -> bytes:
    return build_razer_report(0x04, 0x86, 0x26, bytes([VARSTORE if store else NOSTORE]))


def parse_dpi_stages(resp90: bytes) -> tuple[int, list[tuple[int, int]]]:
    """Return ``(active_stage_1based, [(dpi_x, dpi_y), ...])`` from (0x04, 0x86)."""
    args = resp90[RAZER_ARGS_OFFSET:]
    active_stage = int(args[1])
    count = max(1, min(5, int(args[2])))
    stages: list[tuple[int, int]] = []
    for i in range(count):
        off = 3 + i * 7
        dx, dy = struct.unpack_from(">HH", args, off + 1)
        stages.append((dx, dy))
    return active_stage, stages


def cmd_set_dpi_stages(
    stages: Iterable[tuple[int, int]],
    *,
    active_stage: int = 1,
    store: bool = True,
) -> bytes:
    stage_list = list(stages)
    if not (1 <= len(stage_list) <= 5):
        raise ValueError("Stages count must be between 1 and 5")
    if not (1 <= active_stage <= len(stage_list)):
        raise ValueError("active_stage must be within 1..len(stages)")
    payload = bytearray(0x26)
    payload[0] = VARSTORE if store else NOSTORE
    payload[1] = active_stage & 0xFF
    payload[2] = len(stage_list) & 0xFF
    for i, (dx, dy) in enumerate(stage_list):
        if not (100 <= dx <= 16000 and 100 <= dy <= 16000):
            raise ValueError("Each stage DPI must be between 100 and 16000")
        off = 3 + i * 7
        payload[off] = i + 1
        struct.pack_into(">HH", payload, off + 1, dx, dy)
    return build_razer_report(0x04, 0x06, 0x26, bytes(payload))


def cmd_get_low_battery_threshold() -> bytes:
    return build_razer_report(0x07, 0x81, 0x01)


def parse_low_battery_threshold(resp90: bytes) -> int:
    """Return low battery warning threshold percentage (approx. 5-25%)."""
    return round((resp90[RAZER_ARGS_OFFSET] * 100.0) / 255.0)


def cmd_set_low_battery_threshold(percent: int) -> bytes:
    if not (5 <= percent <= 25):
        raise ValueError("Low battery threshold must be between 5% and 25%")
    raw = round(percent * 255 / 100)
    return build_razer_report(0x07, 0x01, 0x01, bytes([raw]))


def cmd_get_button_mapping(slot: int, *, hypershift: int = 0, profile: int = 1) -> bytes:
    return build_razer_report(
        0x02, 0x8C, 0x0A, bytes([profile & 0xFF, slot & 0xFF, hypershift & 0xFF])
    )


def parse_button_mapping(resp90: bytes, *, requested_slot: int | None = None, hypershift: int = 0) -> ButtonMapping:
    args = resp90[RAZER_ARGS_OFFSET:]
    slot = int(args[1]) if requested_slot is None else requested_slot
    kind = int(args[3])
    data_len = min(5, int(args[4]))
    payload = tuple(args[5 : 5 + data_len])
    return ButtonMapping(
        slot=slot,
        name=BUTTON_SLOT_NAMES.get(slot, f"Slot 0x{slot:02x}"),
        hypershift=hypershift,
        kind=kind,
        payload=payload,
        label=describe_button_binding(kind, payload),
    )


def cmd_set_button_mapping(
    slot: int,
    kind: int,
    payload: bytes = b"",
    *,
    hypershift: int = 0,
    profile: int = 1,
) -> bytes:
    if len(payload) > 5:
        raise ValueError("Button payload max length is 5 bytes")
    args = bytearray(0x0A)
    args[0] = profile & 0xFF
    args[1] = slot & 0xFF
    args[2] = hypershift & 0xFF
    args[3] = kind & 0xFF
    args[4] = len(payload) & 0xFF
    args[5 : 5 + len(payload)] = payload
    return build_razer_report(0x02, 0x0C, 0x0A, bytes(args))


def cmd_enter_device_mode(mode: int = 0x01) -> bytes:
    return build_razer_report(0x00, 0x04, 0x02, bytes([mode & 0xFF]))


def cmd_get_bl_device_pid() -> bytes:
    return build_razer_report(0x10, 0x80, 0x09)


def parse_bl_device_pid(resp90: bytes) -> int:
    args = resp90[RAZER_ARGS_OFFSET:]
    return (args[7] << 8) | args[8]


def cmd_nxp_dfu_erase(start_addr: int, end_addr: int) -> bytes:
    payload = struct.pack(">II", start_addr & 0xFFFFFFFF, end_addr & 0xFFFFFFFF)
    return build_razer_report(0x10, 0x01, 0x08, payload)


def cmd_nxp_dfu_program(addr: int, chunk: bytes) -> bytes:
    if not (1 <= len(chunk) <= NXP_CHUNK_LEN):
        raise ValueError(f"NXP chunk length must be 1..{NXP_CHUNK_LEN}, got {len(chunk)}")
    payload = bytes([len(chunk)]) + struct.pack(">I", addr & 0xFFFFFFFF) + chunk
    return build_razer_report(0x10, 0x02, 0x08, payload)


def cmd_nxp_dfu_verify(length: int, addr: int) -> bytes:
    if not (1 <= length <= NXP_CHUNK_LEN):
        raise ValueError(f"NXP verify length must be 1..{NXP_CHUNK_LEN}, got {length}")
    payload = bytes([length]) + struct.pack(">I", addr & 0xFFFFFFFF)
    return build_razer_report(0x10, 0x83, 0x05, payload)


def parse_nxp_dfu_verify(resp90: bytes, length: int) -> bytes:
    # FWUpdaterDLL.dll DFUVerify copies args[0] bytes (falling back to requested length)
    # starting at [ebp-0x52] which corresponds to args[5] (report offset 13).
    args = resp90[RAZER_ARGS_OFFSET:]
    actual_len = args[0] if args[0] else length
    return bytes(args[5 : 5 + actual_len])


def cmd_nxp_dfu_exit() -> bytes:
    return build_razer_report(0x10, 0x05, 0x00)


def cmd_enter_nordic_bootloader() -> bytes:
    return build_razer_report(0x0A, 0x00, 0x00)


def cmd_get_nordic_region_info() -> bytes:
    return build_razer_report(0x0A, 0x80, 80)


@dataclass(frozen=True)
class NordicRegionInfo:
    total_regions: int
    region_id: int
    region_type: int
    packet_size: int
    region_size: int


def parse_nordic_region_info(resp90: bytes) -> NordicRegionInfo:
    args = resp90[RAZER_ARGS_OFFSET:]
    total, region_id, rtype, pkt_size = args[0], args[1], args[2], args[3]
    region_size = struct.unpack_from(">I", args, 4)[0]
    return NordicRegionInfo(
        total_regions=total,
        region_id=region_id,
        region_type=rtype,
        packet_size=pkt_size,
        region_size=region_size,
    )


def cmd_program_nordic_hex_line(region_id: int, hex_line: str) -> tuple[bytes, bytes]:
    """Build the Nordic Flash line write report and the 92-byte CRC16 input buffer."""
    clean_line = hex_line.strip("\r\n")
    ascii_bytes = clean_line.encode("ascii")
    if len(ascii_bytes) + 7 > RAZER_MAX_ARGS_LEN:
        raise ValueError(f"Nordic Intel HEX line too long ({len(ascii_bytes)} bytes)")
    args = bytes([region_id & 0xFF, 0, 0, 0, 0, 0, len(ascii_bytes)]) + ascii_bytes
    report = build_razer_report(
        0x0A,
        0x02,
        len(args),
        args,
        remaining_packets=0xFFFF,
    )
    crc_buf = bytearray(NORDIC_LINE_PAD_LEN)
    crc_buf[: len(ascii_bytes)] = ascii_bytes
    return report, bytes(crc_buf)


def cmd_verify_nordic_crc(region_id: int, crc16_val: int) -> bytes:
    hi = (crc16_val >> 8) & 0xFF
    lo = crc16_val & 0xFF
    args = bytes([region_id & 0xFF, 0, 0, 0, 0, 0, 3, 0x3C, hi, lo])
    return build_razer_report(0x0A, 0x02, len(args), args, remaining_packets=0x0000)


def cmd_exit_nordic_bootloader() -> bytes:
    return build_razer_report(0x0C, 0x00, 0x00)


# ---------------------------------------------------------------------------
# Intel HEX Parser (NXP Firmware -> Binary)
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class ParsedHexImage:
    start_addr: int
    end_addr: int
    data: bytes


def parse_intel_hex(lines: Iterable[str]) -> ParsedHexImage:
    """Convert Intel HEX lines into a contiguous binary image padded with 0xFF.

    Matches ``FormFWUStep1.backgroundWorkerProcessFWData_DoWork`` (for Bootloader v2):
    validates leading ``:`` and Intel HEX 8-bit two's-complement checksum, handles
    record types ``0x00`` (Data), ``0x01`` (EOF), ``0x02`` (Extended Segment Address),
    and ``0x04`` (Extended Linear Address), fills gaps with ``0xFF`` aligned in
    512-byte staging pages without trailing padding beyond the final written byte.
    """
    ext_base = 0
    start_addr: int | None = None
    end_addr = 0
    memory: bytearray = bytearray()

    for line_no, raw_line in enumerate(lines, start=1):
        line = raw_line.strip()
        if not line:
            continue
        if not line.startswith(":"):
            raise ProtocolError(f"Line {line_no}: Hex record must start with ':'")
        try:
            raw = bytes.fromhex(line[1:])
        except ValueError as exc:
            raise ProtocolError(f"Line {line_no}: Invalid hex characters") from exc
        if len(raw) < 5 or (sum(raw) & 0xFF) != 0:
            raise ProtocolError(f"Line {line_no}: Intel HEX checksum failed")

        byte_count = raw[0]
        addr16 = (raw[1] << 8) | raw[2]
        rec_type = raw[3]
        payload = raw[4:-1]
        if len(payload) != byte_count:
            raise ProtocolError(f"Line {line_no}: Byte count mismatch")

        if rec_type == 0x00:
            abs_addr = ext_base + addr16
            if start_addr is None:
                start_addr = abs_addr
            rel_offset = abs_addr - start_addr
            if rel_offset < 0:
                # Expand downward if an earlier segment appears out of order
                prepend = start_addr - abs_addr
                memory = bytearray(b"\xff" * prepend) + memory
                start_addr = abs_addr
                rel_offset = 0
            needed = rel_offset + byte_count
            if len(memory) < needed:
                memory.extend(b"\xff" * (needed - len(memory)))
            memory[rel_offset:needed] = payload
            if abs_addr + byte_count > end_addr:
                end_addr = abs_addr + byte_count
        elif rec_type == 0x01:
            break
        elif rec_type == 0x02:
            if byte_count != 2:
                raise ProtocolError(f"Line {line_no}: Invalid type 02 length")
            ext_base = ((payload[0] << 8) | payload[1]) << 4
        elif rec_type == 0x04:
            if byte_count != 2:
                raise ProtocolError(f"Line {line_no}: Invalid type 04 length")
            ext_base = ((payload[0] << 8) | payload[1]) << 16
        elif rec_type in (0x03, 0x05):
            # Start segment / linear address records are informational only
            continue
        else:
            raise ProtocolError(f"Line {line_no}: Unsupported record type {rec_type:#04x}")

    if start_addr is None or not memory:
        raise ProtocolError("Intel HEX file contained no data records")

    return ParsedHexImage(start_addr=start_addr, end_addr=end_addr, data=bytes(memory))


# ---------------------------------------------------------------------------
# BLE / Nordic Secure DFU Frame Builders & Parsers
# ---------------------------------------------------------------------------


def parse_razer_ble_fw_version(notification: bytes) -> str | None:
    """Parse notification from ``52401525-...`` after ``RAZER_BLE_CMD_GET_FW_VER``."""
    if len(notification) >= 8 and notification[0] >= 1 and notification[7] == 0x02:
        return f"{notification[0]}.{notification[1]:02d}.{notification[2]:02d}"
    return None


def dfu_cmd_select(obj_type: int) -> bytes:
    return bytes([DFU_OP_SELECT, obj_type & 0xFF])


def dfu_cmd_create(obj_type: int, size: int) -> bytes:
    return bytes([DFU_OP_CREATE, obj_type & 0xFF]) + struct.pack("<I", size)


def dfu_cmd_calc_checksum() -> bytes:
    return bytes([DFU_OP_CALC_CHECKSUM])


def dfu_cmd_execute() -> bytes:
    return bytes([DFU_OP_EXECUTE])


def dfu_cmd_set_prn(prn: int) -> bytes:
    return bytes([DFU_OP_SET_PRN]) + struct.pack("<H", prn & 0xFFFF)


@dataclass(frozen=True)
class DfuResponse:
    request_opcode: int
    result_code: int
    max_size: int | None = None
    offset: int | None = None
    crc32: int | None = None
    ext_error: int | None = None


def parse_dfu_response(payload: bytes) -> DfuResponse:
    if len(payload) < 3 or payload[0] != DFU_OP_RESPONSE:
        raise ProtocolError(f"Invalid DFU response header: {payload.hex()}")
    req_op = payload[1]
    res_code = payload[2]
    if res_code != DFU_RES_SUCCESS:
        ext = payload[3] if res_code == 0x0B and len(payload) >= 4 else None
        return DfuResponse(request_opcode=req_op, result_code=res_code, ext_error=ext)
    if req_op == DFU_OP_SELECT and len(payload) >= 15:
        max_size, offset, crc = struct.unpack_from("<III", payload, 3)
        return DfuResponse(req_op, res_code, max_size=max_size, offset=offset, crc32=crc)
    if req_op == DFU_OP_CALC_CHECKSUM and len(payload) >= 11:
        offset, crc = struct.unpack_from("<II", payload, 3)
        return DfuResponse(req_op, res_code, offset=offset, crc32=crc)
    return DfuResponse(request_opcode=req_op, result_code=res_code)


def chunk_bytes(data: bytes, chunk_size: int) -> list[bytes]:
    if chunk_size <= 0:
        raise ValueError("chunk_size must be positive")
    return [data[i : i + chunk_size] for i in range(0, len(data), chunk_size)]
