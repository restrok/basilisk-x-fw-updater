"""Mocked end-to-end tests for USB Dongle NXP + Nordic firmware flashing."""

import struct
import unittest
from pathlib import Path
from typing import List

from basiliskx_fwu.hid_transport import (
    DongleUpdater,
    HidDeviceInfo,
    RazerDongleClient,
)
from basiliskx_fwu.protocol import (
    DONGLE_BL_PID,
    DONGLE_NORMAL_PID,
    RAZER_ARGS_OFFSET,
    RAZER_VID,
    STATUS_BUSY,
    STATUS_SUCCESS,
    ProtocolError,
    build_razer_report,
    crc16_razer,
    razer_report_crc,
)

FW_DIR = Path(__file__).resolve().parent.parent / "firmware"


class MockDongleState:
    def __init__(self) -> None:
        self.in_nxp_bl = False
        self.in_nordic_bl = False
        self.nxp_ver = (1, 0, 0)
        self.nordic_ver = (1, 0, 0)
        self.erased_range = None
        self.nxp_memory: bytearray = bytearray()
        self.nordic_crc = 0xFFFF
        self.nordic_lines_received: List[str] = []
        self.busy_once_nxp = True
        self.corrupt_verify = False


class MockHidHandle:
    def __init__(self, state: MockDongleState, pid: int, responsive: bool) -> None:
        self.state = state
        self.pid = pid
        self.responsive = responsive
        self._pending_resp: bytes = b"\x00" * 91
        self._poll_count = 0

    def send_feature_report(self, data: bytes) -> int:
        assert len(data) == 91
        assert data[0] == 0x00
        req90 = data[1:91]
        assert req90[88] == razer_report_crc(req90)

        if not self.responsive:
            self._pending_resp = bytes(91)
            return len(data)

        cmd_class, cmd_id = req90[6], req90[7]
        args = req90[RAZER_ARGS_OFFSET:88]
        resp_args = b""
        data_size = req90[5]

        if self.pid == DONGLE_NORMAL_PID and not self.state.in_nxp_bl:
            if (cmd_class, cmd_id) == (0x00, 0x93):  # NXP + Nordic RF versions (dev_type == 4)
                v_n = (177, 0, 0) if self.state.in_nordic_bl else self.state.nordic_ver
                resp_args = bytes([*self.state.nxp_ver, 0, *v_n, 0])
            elif (cmd_class, cmd_id) == (0x00, 0x87):  # Mouse RF / legacy version
                resp_args = bytes([1, 0, 15, 0, 0, 0, 0, 0])
            elif (cmd_class, cmd_id) == (0x00, 0x04) and args[0] == 0x01:
                self.state.in_nxp_bl = True
            elif (cmd_class, cmd_id) == (0x0A, 0x00):
                self.state.in_nordic_bl = True
                self.state.nordic_crc = 0xFFFF
            elif (cmd_class, cmd_id) == (0x0A, 0x80):
                resp_args = bytes([1, 2, 3, 64]) + struct.pack(">I", 65536)
            elif (cmd_class, cmd_id) == (0x0A, 0x02):
                rem = (req90[2] << 8) | req90[3]
                slen = args[6]
                if rem == 0xFFFF:
                    line_bytes = args[7 : 7 + slen]
                    self.state.nordic_lines_received.append(line_bytes.decode("ascii"))
                    padded = bytearray(92)
                    padded[: len(line_bytes)] = line_bytes
                    self.state.nordic_crc, _ = crc16_razer(bytes(padded), self.state.nordic_crc)
                else:
                    assert args[7] == 0x3C
                    got_crc = (args[8] << 8) | args[9]
                    assert got_crc == self.state.nordic_crc
                data_size = 0  # resp[5] == 0
            elif (cmd_class, cmd_id) == (0x0C, 0x00):
                self.state.in_nordic_bl = False
                self.state.nordic_ver = (1, 2, 0)
        elif self.pid == DONGLE_BL_PID and self.state.in_nxp_bl:
            if (cmd_class, cmd_id) == (0x10, 0x80):
                resp_args = bytes([0] * 7 + [0x00, 0x83])
            elif (cmd_class, cmd_id) == (0x10, 0x01):
                s, e = struct.unpack_from(">II", args, 0)
                self.state.erased_range = (s, e)
                self.state.nxp_memory = bytearray(b"\xff" * (e - s))
            elif (cmd_class, cmd_id) == (0x10, 0x02):
                ln = args[0]
                addr = struct.unpack_from(">I", args, 1)[0]
                rel = addr - self.state.erased_range[0]
                self.state.nxp_memory[rel : rel + ln] = args[5 : 5 + ln]
            elif (cmd_class, cmd_id) == (0x10, 0x83):
                ln = args[0]
                addr = struct.unpack_from(">I", args, 1)[0]
                rel = addr - self.state.erased_range[0]
                chunk = bytearray(self.state.nxp_memory[rel : rel + ln])
                if self.state.corrupt_verify and addr == 0:
                    chunk[0] ^= 0xFF
                resp_args = bytes([ln, 0, 0, 0, 0]) + bytes(chunk)
            elif (cmd_class, cmd_id) == (0x10, 0x05):
                self.state.in_nxp_bl = False
                self.state.nxp_ver = (1, 2, 0)

        self._poll_count = 0
        self._pending_resp = build_razer_report(
            cmd_class, cmd_id, data_size, resp_args, status=STATUS_SUCCESS
        )
        return len(data)

    def get_feature_report(self, report_id: int, max_length: int) -> bytes:
        assert report_id == 0
        self._poll_count += 1
        if self.state.busy_once_nxp and self._poll_count == 1:
            # First poll returns BUSY (without leading 0x00 to also test Linux hidraw 90B return)
            b = bytearray(self._pending_resp)
            b[0] = STATUS_BUSY
            return bytes(b)
        return b"\x00" + self._pending_resp

    def close(self) -> None:
        return None


class MockHidBackend:
    def __init__(self, state: MockDongleState) -> None:
        self.state = state

    def enumerate(self, vendor_id: int, product_id: int) -> List[HidDeviceInfo]:
        if vendor_id != RAZER_VID:
            return []
        if product_id == DONGLE_NORMAL_PID and not self.state.in_nxp_bl:
            # Return non-feature interface 1 first, then working interface 0
            return [
                HidDeviceInfo(path=b"mock-if1", vendor_id=RAZER_VID, product_id=product_id, interface_number=1),
                HidDeviceInfo(path=b"mock-if0", vendor_id=RAZER_VID, product_id=product_id, interface_number=0),
            ]
        if product_id == DONGLE_BL_PID and self.state.in_nxp_bl:
            return [
                HidDeviceInfo(path=b"mock-bl0", vendor_id=RAZER_VID, product_id=product_id, interface_number=0),
            ]
        return []

    def open_path(self, path: bytes | str) -> MockHidHandle:
        if path == b"mock-if1":
            return MockHidHandle(self.state, DONGLE_NORMAL_PID, responsive=False)
        if path == b"mock-if0":
            return MockHidHandle(self.state, DONGLE_NORMAL_PID, responsive=True)
        if path == b"mock-bl0":
            return MockHidHandle(self.state, DONGLE_BL_PID, responsive=True)
        raise OSError(f"Unknown path {path!r}")


def _make_ihex_record(addr: int, rec_type: int, payload: bytes) -> str:
    raw = bytes([len(payload), (addr >> 8) & 0xFF, addr & 0xFF, rec_type]) + payload
    csum = (-sum(raw)) & 0xFF
    return ":" + (raw + bytes([csum])).hex().upper()


def _build_synthetic_ihex(data: bytes, base_addr: int = 0x0000, ext_linear: int = 0) -> List[str]:
    lines: List[str] = []
    if ext_linear:
        lines.append(_make_ihex_record(0, 0x04, struct.pack(">H", ext_linear)))
    for off in range(0, len(data), 16):
        chunk = data[off : off + 16]
        lines.append(_make_ihex_record(base_addr + off, 0x00, chunk))
    lines.append(":00000001FF")
    return lines


class DongleUpdaterTests(unittest.TestCase):
    def test_full_nxp_and_nordic_dongle_flash_with_synthetic_hex(self) -> None:
        state = MockDongleState()
        backend = MockHidBackend(state)
        client = RazerDongleClient(backend=backend, sleep_fn=lambda _s: None)
        updater = DongleUpdater(client, sleep_fn=lambda _s: None)

        nxp_payload = bytes((i * 37) & 0xFF for i in range(533))
        nxp_lines = _build_synthetic_ihex(nxp_payload)
        nordic_payload = bytes((i * 19 + 7) & 0xFF for i in range(256))
        nordic_lines = _build_synthetic_ihex(nordic_payload, ext_linear=1)

        ran_nxp = updater.update_nxp(nxp_lines, "1.02.00")
        self.assertTrue(ran_nxp)
        self.assertEqual(state.nxp_ver, (1, 2, 0))
        self.assertEqual(state.erased_range, (0, len(nxp_payload)))
        self.assertEqual(bytes(state.nxp_memory), nxp_payload)

        # Second run without --force skips because version is already 1.02.00
        self.assertFalse(updater.update_nxp(nxp_lines, "1.02.00"))

        ran_nordic = updater.update_nordic(nordic_lines, "1.02.00")
        self.assertTrue(ran_nordic)
        self.assertEqual(state.nordic_ver, (1, 2, 0))
        self.assertEqual(state.nordic_lines_received, nordic_lines)

        client.open(RAZER_VID, DONGLE_NORMAL_PID)
        self.assertEqual(updater.read_versions(), ("1.02.00", "1.02.00"))
        client.close()

    def test_nxp_verify_mismatch_aborts(self) -> None:
        state = MockDongleState()
        state.corrupt_verify = True
        backend = MockHidBackend(state)
        client = RazerDongleClient(backend=backend, sleep_fn=lambda _s: None)
        updater = DongleUpdater(client, sleep_fn=lambda _s: None)
        nxp_lines = _build_synthetic_ihex(bytes(range(128)))
        with self.assertRaises(ProtocolError):
            updater.update_nxp(nxp_lines, "1.02.00")
        client.close()


if __name__ == "__main__":
    unittest.main()
