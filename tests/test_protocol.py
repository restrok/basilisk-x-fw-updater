"""Unit tests for packet framing, CRCs, Intel HEX conversion, and DFU codecs."""

import json
import unittest
from pathlib import Path

from basiliskx_fwu.ble_transport import increment_ble_mac
from basiliskx_fwu.diagnostics import HeartbeatSample, classify_microcut
from basiliskx_fwu.protocol import (
    DONGLE_BL_BCD_PID,
    STATUS_BUSY,
    STATUS_FAIL,
    STATUS_SUCCESS,
    ProtocolError,
    build_razer_report,
    cmd_get_button_mapping,
    cmd_get_dpi_stages,
    cmd_get_low_battery_threshold,
    cmd_get_nxp_fw_version,
    cmd_nxp_dfu_program,
    cmd_program_nordic_hex_line,
    cmd_set_button_mapping,
    cmd_set_dpi,
    cmd_set_dpi_stages,
    cmd_set_idle_time,
    cmd_set_low_battery_threshold,
    cmd_set_polling_rate,
    cmd_verify_nordic_crc,
    compare_versions,
    crc16_razer,
    crc32_ieee,
    describe_button_binding,
    parse_battery,
    parse_bl_device_pid,
    parse_button_mapping,
    parse_dfu_response,
    parse_dpi,
    parse_dpi_stages,
    parse_idle_time,
    parse_intel_hex,
    parse_low_battery_threshold,
    parse_nordic_fw_version,
    parse_nxp_dfu_verify,
    parse_nxp_fw_version,
    parse_polling_rate,
    parse_razer_ble_fw_version,
    parse_serial,
    parse_wireless_mouse_fw_version,
    razer_report_crc,
    unpack_hid_feature_response,
    validate_razer_response,
)

REPO_ROOT = Path(__file__).resolve().parent.parent
FW_DIR = REPO_ROOT / "firmware"


class ProtocolTests(unittest.TestCase):
    def test_razer_report_layout_and_xor_crc(self) -> None:
        rep = build_razer_report(0x10, 0x01, 0x08, b"\x00\x00\x00\x00\x00\x00\x2c\xd7")
        self.assertEqual(len(rep), 90)
        self.assertEqual(rep[5], 0x08)
        self.assertEqual(rep[6], 0x10)
        self.assertEqual(rep[7], 0x01)
        expected_crc = 0
        for b in rep[2:88]:
            expected_crc ^= b
        self.assertEqual(rep[88], expected_crc)
        self.assertEqual(rep[88], razer_report_crc(rep))
        self.assertEqual(rep[89], 0x00)

    def test_unpack_windows_91_vs_unix_90_feature_report(self) -> None:
        rep = build_razer_report(0x00, 0x93, 0x08, bytes([1, 2, 0]), status=STATUS_SUCCESS)
        self.assertEqual(unpack_hid_feature_response(b"\x00" + rep), rep)
        self.assertEqual(unpack_hid_feature_response(rep), rep)
        with self.assertRaises(ProtocolError):
            unpack_hid_feature_response(b"\x00" * 64)

    def test_validate_razer_response_states(self) -> None:
        req = cmd_get_nxp_fw_version()
        busy = build_razer_report(0x00, 0x93, 0x08, status=STATUS_BUSY)
        ok = build_razer_report(0x00, 0x93, 0x08, bytes([1, 2, 0]), status=STATUS_SUCCESS)
        wrong_cmd = build_razer_report(0x00, 0x87, 0x08, status=STATUS_SUCCESS)
        fail = build_razer_report(0x00, 0x93, 0x08, status=STATUS_FAIL)

        self.assertFalse(validate_razer_response(req, busy))
        self.assertFalse(validate_razer_response(req, wrong_cmd))
        self.assertTrue(validate_razer_response(req, ok))
        self.assertEqual(parse_nxp_fw_version(ok), "1.02.00")
        with self.assertRaises(ProtocolError):
            validate_razer_response(req, fail)

    def test_nordic_version_and_bl_pid_parsers(self) -> None:
        resp_n = build_razer_report(0x00, 0x87, 0x08, bytes([0, 0, 0, 0, 1, 2, 0]), status=STATUS_SUCCESS)
        self.assertEqual(parse_nordic_fw_version(resp_n), "1.02.00")

        resp_pid = build_razer_report(0x10, 0x80, 0x09, bytes([0] * 7 + [0x00, 0x83]), status=STATUS_SUCCESS)
        self.assertEqual(parse_bl_device_pid(resp_pid), DONGLE_BL_BCD_PID)

    def test_verify_payload_slice_and_program_frame(self) -> None:
        chunk = bytes(range(64))
        prog = cmd_nxp_dfu_program(0x0120, chunk)
        self.assertEqual(prog[6], 0x10)
        self.assertEqual(prog[7], 0x02)
        self.assertEqual(prog[8], 64)
        self.assertEqual(prog[9:13], b"\x00\x00\x01\x20")
        self.assertEqual(prog[13 : 13 + 64], chunk)

        verify_resp = build_razer_report(
            0x10,
            0x83,
            0x05,
            bytes([4, 0, 0, 0, 0]) + b"\xaa\xbb\xcc\xdd",
            status=STATUS_SUCCESS,
        )
        self.assertEqual(parse_nxp_dfu_verify(verify_resp, 4), b"\xaa\xbb\xcc\xdd")

    def test_crc16_razer_matches_ccitt_false(self) -> None:
        def ref_ccitt_false(data: bytes) -> int:
            crc = 0xFFFF
            for b in data:
                crc ^= b << 8
                for _ in range(8):
                    crc = ((crc << 1) ^ 0x1021) & 0xFFFF if (crc & 0x8000) else (crc << 1) & 0xFFFF
            return crc

        sample = b":10000000007C0020D9020100AD020100AF02010014" + b"\x00" * 50
        got, got_be = crc16_razer(sample)
        expected = ref_ccitt_false(sample)
        self.assertEqual(got, expected)
        self.assertEqual(got_be, expected.to_bytes(2, "big"))

    @unittest.skipUnless(
        (FW_DIR / "manifest.json").is_file(),
        "Local extracted firmware assets not present (run 'basiliskx-fwu extract-exe' first)",
    )
    def test_real_extracted_firmware_assets(self) -> None:
        manifest = json.loads((FW_DIR / "manifest.json").read_text(encoding="utf-8"))

        # Check Madison_Mouse.dat CRC32 matches InitPKTDataCRC from DeviceUpdater.resources
        dat = (FW_DIR / "Madison_Mouse.dat").read_bytes()
        self.assertEqual(len(dat), 137)
        self.assertEqual(crc32_ieee(dat), manifest["mouse"]["dat_crc32"])
        self.assertEqual(crc32_ieee(dat), 18882669)

        # Check dongle_nxp.hex conversion to binary
        nxp_lines = (FW_DIR / "dongle_nxp.hex").read_text(encoding="ascii").splitlines()
        self.assertEqual(len(nxp_lines), 720)
        img = parse_intel_hex(nxp_lines)
        self.assertEqual(img.start_addr, 0)
        self.assertEqual(img.end_addr, 11479)
        self.assertEqual(len(img.data), 11479)

        # Check dongle_nordic.hex line serialization & CRC16 frame
        nordic_lines = (FW_DIR / "dongle_nordic.hex").read_text(encoding="ascii").splitlines()
        self.assertEqual(len(nordic_lines), 1750)
        crc = 0xFFFF
        for line in nordic_lines:
            req, crc_buf = cmd_program_nordic_hex_line(1, line)
            self.assertEqual(len(req), 90)
            self.assertEqual(req[2:4], b"\xff\xff")
            self.assertEqual(len(crc_buf), 92)
            crc, _ = crc16_razer(crc_buf, initial=crc)
        crc_cmd = cmd_verify_nordic_crc(1, crc)
        self.assertEqual(crc_cmd[8 + 7], 0x3C)

    def test_synthetic_nordic_hex_line_and_crc_frame(self) -> None:
        sample_lines = [
            ":020000040001F9",
            ":10000000000102030405060708090A0B0C0D0E0F78",
            ":00000001FF",
        ]
        crc = 0xFFFF
        for line in sample_lines:
            req, crc_buf = cmd_program_nordic_hex_line(1, line)
            self.assertEqual(len(req), 90)
            self.assertEqual(req[2:4], b"\xff\xff")
            self.assertEqual(len(crc_buf), 92)
            crc, _ = crc16_razer(crc_buf, initial=crc)
        crc_cmd = cmd_verify_nordic_crc(1, crc)
        self.assertEqual(crc_cmd[8 + 7], 0x3C)

    def test_gapped_intel_hex_fills_ff(self) -> None:
        # Construct valid Intel HEX records with dynamic checksum
        def make_rec(cnt: int, addr: int, rtype: int, payload: bytes) -> str:
            raw = bytes([cnt, (addr >> 8) & 0xFF, addr & 0xFF, rtype]) + payload
            csum = (-sum(raw)) & 0xFF
            return ":" + (raw + bytes([csum])).hex().upper()

        hex_lines = [
            make_rec(2, 0x0010, 0x00, b"\x11\x22"),
            make_rec(2, 0x0016, 0x00, b"\x33\x44"),
            ":00000001FF",
        ]
        parsed = parse_intel_hex(hex_lines)
        self.assertEqual(parsed.start_addr, 0x0010)
        self.assertEqual(parsed.end_addr, 0x0018)
        self.assertEqual(parsed.data, b"\x11\x22\xff\xff\xff\xff\x33\x44")

    def test_ble_and_dfu_parsers(self) -> None:
        self.assertEqual(
            parse_razer_ble_fw_version(bytes([1, 2, 0, 0, 0, 0, 0, 0x02])),
            "1.02.00",
        )
        self.assertIsNone(parse_razer_ble_fw_version(bytes([0, 0, 0, 0, 0, 0, 0, 0x02])))
        sel = parse_dfu_response(bytes([0x60, 0x06, 0x01]) + (4096).to_bytes(4, "little") + (137).to_bytes(4, "little") + (0x120206D).to_bytes(4, "little"))
        self.assertEqual(sel.max_size, 4096)
        self.assertEqual(sel.offset, 137)
        self.assertEqual(sel.crc32, 0x0120206D)
        self.assertEqual(increment_ble_mac("AA:BB:CC:DD:EE:FF"), "AA:BB:CC:DD:EE:00")
        self.assertEqual(compare_versions("1.00.00", "1.02.00"), -1)
        self.assertEqual(compare_versions("1.02.00", "1.02.00"), 0)

    def test_diagnostic_parsers_and_microcut_classifier(self) -> None:
        resp_93 = build_razer_report(0x00, 0x93, 0x08, bytes([1, 2, 0, 0, 1, 2, 0, 0]), status=STATUS_SUCCESS)
        self.assertEqual(parse_nxp_fw_version(resp_93), "1.02.00")
        self.assertEqual(parse_nordic_fw_version(resp_93), "1.02.00")

        resp_87 = build_razer_report(0x00, 0x87, 0x08, bytes([1, 0, 15, 0, 0, 0, 0, 0]), status=STATUS_SUCCESS)
        self.assertEqual(parse_wireless_mouse_fw_version(resp_87), "1.00.15")

        resp_batt = build_razer_report(0x07, 0x80, 0x02, bytes([0x00, 0x9B]), status=STATUS_SUCCESS)
        self.assertEqual(parse_battery(resp_batt), (60.8, 155))

        resp_poll = build_razer_report(0x00, 0x85, 0x01, bytes([0x08]), status=STATUS_SUCCESS)
        self.assertEqual(parse_polling_rate(resp_poll), (125, 0x08))
        self.assertEqual(cmd_set_polling_rate(1000)[8], 0x01)

        resp_idle = build_razer_report(0x07, 0x83, 0x02, bytes([0x00, 0xB4]), status=STATUS_SUCCESS)
        self.assertEqual(parse_idle_time(resp_idle), 180)
        self.assertEqual(cmd_set_idle_time(300)[8:10], b"\x01\x2c")

        resp_dpi = build_razer_report(0x04, 0x85, 0x07, bytes([0x00, 0x03, 0x84, 0x03, 0x84, 0, 0]), status=STATUS_SUCCESS)
        self.assertEqual(parse_dpi(resp_dpi), (900, 900))

        resp_ser = build_razer_report(0x00, 0x82, 0x16, b"RAZER0000000001\x00", status=STATUS_SUCCESS)
        self.assertEqual(parse_serial(resp_ser), "RAZER0000000001")

        hbs_usb_stall = [HeartbeatSample(ts=100.0, usb_ok=False, usb_rtt_ms=120.0, rf_ok=False, rf_rtt_ms=0.0, battery_pct=None)]
        self.assertEqual(classify_microcut(100.1, hbs_usb_stall)[0], "USB_STALL")

        hbs_rf_drop = [HeartbeatSample(ts=100.0, usb_ok=True, usb_rtt_ms=4.0, rf_ok=False, rf_rtt_ms=0.0, battery_pct=None)]
        self.assertEqual(classify_microcut(100.1, hbs_rf_drop)[0], "RF_LINK_DROP")

        hbs_ok = [HeartbeatSample(ts=100.0, usb_ok=True, usb_rtt_ms=4.0, rf_ok=True, rf_rtt_ms=5.0, battery_pct=60.8)]
        self.assertEqual(classify_microcut(100.1, hbs_ok)[0], "RF_PACKET_GAP")

    def test_dpi_stages_buttons_and_low_battery_codecs(self) -> None:
        dpi_cmd = cmd_set_dpi(900, 1200)
        self.assertEqual((dpi_cmd[6], dpi_cmd[7]), (0x04, 0x05))
        self.assertEqual(dpi_cmd[8:13], b"\x01\x03\x84\x04\xb0")

        stages_cmd = cmd_set_dpi_stages([(800, 800), (1400, 1400), (2400, 2400)], active_stage=2)
        self.assertEqual((stages_cmd[6], stages_cmd[7], stages_cmd[5]), (0x04, 0x06, 0x26))
        stages_resp = build_razer_report(0x04, 0x86, 0x26, stages_cmd[8:46], status=STATUS_SUCCESS)
        self.assertEqual(parse_dpi_stages(stages_resp), (2, [(800, 800), (1400, 1400), (2400, 2400)]))
        self.assertEqual(cmd_get_dpi_stages()[8], 0x01)

        low_batt_cmd = cmd_set_low_battery_threshold(15)
        self.assertEqual((low_batt_cmd[6], low_batt_cmd[7]), (0x07, 0x01))
        low_batt_resp = build_razer_report(0x07, 0x81, 0x01, bytes([low_batt_cmd[8]]), status=STATUS_SUCCESS)
        self.assertEqual(parse_low_battery_threshold(low_batt_resp), 15)
        self.assertEqual((cmd_get_low_battery_threshold()[6], cmd_get_low_battery_threshold()[7]), (0x07, 0x81))

        bind_cmd = cmd_set_button_mapping(0x04, 0x02, bytes([0x08, 0x1A]))
        self.assertEqual((bind_cmd[6], bind_cmd[7], bind_cmd[5]), (0x02, 0x0C, 0x0A))
        bind_resp = build_razer_report(0x02, 0x8C, 0x0A, bind_cmd[8:18], status=STATUS_SUCCESS)
        parsed_btn = parse_button_mapping(bind_resp, requested_slot=0x04)
        self.assertEqual(parsed_btn.slot, 0x04)
        self.assertEqual(parsed_btn.label, "Cmd/Win + W")
        self.assertEqual(describe_button_binding(0x00, b""), "Disabled")
        self.assertEqual(describe_button_binding(0x06, b"\x06"), "DPI Cycle")
        self.assertEqual((cmd_get_button_mapping(0x60)[6], cmd_get_button_mapping(0x60)[7]), (0x02, 0x8C))


if __name__ == "__main__":
    unittest.main()
