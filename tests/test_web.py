"""Unit tests for the local Web UI server and API routes using a mocked HID backend."""

import json
import struct
import threading
import unittest
import urllib.request

from basiliskx_fwu.hid_transport import HidDeviceInfo
from basiliskx_fwu.protocol import (
    DONGLE_NORMAL_PID,
    POLLING_RATE_HZ_TO_CODE,
    RAZER_VID,
    STATUS_SUCCESS,
    build_razer_report,
    razer_report_crc,
)
from basiliskx_fwu.web import create_web_server


class MockMouseState:
    def __init__(self) -> None:
        self.dpi_x = 900
        self.dpi_y = 900
        self.active_stage = 1
        self.stages: list[tuple[int, int]] = [(900, 900), (1600, 1600)]
        self.polling_hz = 500
        self.idle_s = 300
        self.low_batt_raw = 0x26
        self.buttons: dict[int, tuple[int, bytes]] = {
            0x01: (0x01, b"\x01"),
            0x02: (0x01, b"\x02"),
            0x03: (0x01, b"\x03"),
            0x04: (0x02, b"\x01\x52"),
            0x05: (0x02, b"\x08\x1a"),
            0x09: (0x01, b"\x09"),
            0x0A: (0x01, b"\x0a"),
            0x60: (0x00, b""),
        }


class MockWebHidHandle:
    def __init__(self, state: MockMouseState) -> None:
        self.state = state
        self._resp = bytes(91)

    def send_feature_report(self, data: bytes) -> int:
        req = data[1:91]
        assert req[88] == razer_report_crc(req)
        cls, cid, sz = req[6], req[7], req[5]
        tx = req[1]
        args = req[8:]
        resp_args = b""

        if (cls, cid) == (0x00, 0x93):
            resp_args = bytes([1, 2, 0, 0, 1, 2, 0, 0])
        elif (cls, cid) == (0x00, 0x87):
            resp_args = bytes([1, 2, 0, 0, 0, 0, 0, 0])
        elif (cls, cid) == (0x00, 0x82):
            resp_args = b"TESTSERIAL001\x00"
        elif (cls, cid) == (0x04, 0x85):
            resp_args = struct.pack(">BHH", 1, self.state.dpi_x, self.state.dpi_y)
        elif (cls, cid) == (0x04, 0x05):
            self.state.dpi_x, self.state.dpi_y = struct.unpack_from(">HH", args, 1)
            resp_args = args[:7]
        elif (cls, cid) == (0x04, 0x86):
            buf = bytearray(0x26)
            buf[0] = 1
            buf[1] = self.state.active_stage
            buf[2] = len(self.state.stages)
            for i, (dx, dy) in enumerate(self.state.stages):
                off = 3 + i * 7
                buf[off] = i + 1
                struct.pack_into(">HH", buf, off + 1, dx, dy)
            resp_args = bytes(buf)
        elif (cls, cid) == (0x04, 0x06):
            self.state.active_stage = args[1]
            cnt = args[2]
            self.state.stages = [struct.unpack_from(">HH", args, 3 + i * 7 + 1) for i in range(cnt)]
            if 1 <= self.state.active_stage <= cnt:
                self.state.dpi_x, self.state.dpi_y = self.state.stages[self.state.active_stage - 1]
            resp_args = args[:0x26]
        elif (cls, cid) == (0x00, 0x85):
            resp_args = bytes([POLLING_RATE_HZ_TO_CODE[self.state.polling_hz]])
        elif (cls, cid) == (0x00, 0x05):
            for hz, code in POLLING_RATE_HZ_TO_CODE.items():
                if code == args[0]:
                    self.state.polling_hz = hz
            resp_args = args[:1]
        elif (cls, cid) == (0x07, 0x80):
            resp_args = bytes([0x00, 0x9B])
        elif (cls, cid) == (0x07, 0x81):
            resp_args = bytes([self.state.low_batt_raw])
        elif (cls, cid) == (0x07, 0x01):
            self.state.low_batt_raw = args[0]
            resp_args = args[:1]
        elif (cls, cid) == (0x07, 0x83):
            resp_args = struct.pack(">H", self.state.idle_s)
        elif (cls, cid) == (0x07, 0x03):
            self.state.idle_s = struct.unpack_from(">H", args, 0)[0]
            resp_args = args[:2]
        elif (cls, cid) == (0x02, 0x8C):
            slot = args[1]
            kind, payload = self.state.buttons.get(slot, (0x00, b""))
            buf = bytearray(0x0A)
            buf[0] = args[0]
            buf[1] = slot
            buf[2] = args[2]
            buf[3] = kind
            buf[4] = len(payload)
            buf[5 : 5 + len(payload)] = payload
            resp_args = bytes(buf)
        elif (cls, cid) == (0x02, 0x0C):
            slot = args[1]
            kind = args[3]
            plen = min(5, args[4])
            self.state.buttons[slot] = (kind, bytes(args[5 : 5 + plen]))
            resp_args = args[:0x0A]

        rep90 = build_razer_report(cls, cid, sz, resp_args, status=STATUS_SUCCESS, transaction_id=tx)
        self._resp = b"\x00" + rep90
        return len(data)

    def get_feature_report(self, report_id: int, max_length: int) -> bytes:
        return self._resp

    def close(self) -> None:
        return


class MockWebBackend:
    def __init__(self, state: MockMouseState) -> None:
        self.state = state

    def enumerate(self, vendor_id: int, product_id: int) -> list[HidDeviceInfo]:
        if vendor_id == RAZER_VID and product_id == DONGLE_NORMAL_PID:
            return [HidDeviceInfo(path="mock://0", vendor_id=vendor_id, product_id=product_id, interface_number=0)]
        return []

    def open_path(self, path: bytes | str) -> MockWebHidHandle:
        return MockWebHidHandle(self.state)


class WebServerTests(unittest.TestCase):
    def test_web_ui_and_api_endpoints(self) -> None:
        state = MockMouseState()
        server = create_web_server(
            port=0,
            backend_factory=lambda: MockWebBackend(state),
        )
        port = server.server_address[1]
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            html = urllib.request.urlopen(f"http://127.0.0.1:{port}/").read().decode("utf-8")
            self.assertIn("Basilisk X HyperSpeed", html)

            status = json.loads(urllib.request.urlopen(f"http://127.0.0.1:{port}/api/status").read())
            self.assertEqual(status["dpi_x"], 900)
            self.assertEqual(status["polling_rate"], 500)
            self.assertEqual(status["serial"], "TESTSERIAL001")
            self.assertEqual(len(status["buttons"]), 8)

            def post(path: str, body: dict) -> dict:
                req = urllib.request.Request(
                    f"http://127.0.0.1:{port}{path}",
                    data=json.dumps(body).encode("utf-8"),
                    headers={"Content-Type": "application/json"},
                    method="POST",
                )
                return json.loads(urllib.request.urlopen(req).read())

            dpi_res = post("/api/dpi", {"dpi_x": 1400, "dpi_y": 1400})
            self.assertEqual(dpi_res, {"dpi_x": 1400, "dpi_y": 1400})

            stages_res = post("/api/stages", {"stages": [[800, 800], [1600, 1600], [2400, 2400]], "active_stage": 2})
            self.assertEqual(stages_res["active_stage"], 2)
            self.assertEqual(stages_res["dpi_x"], 1600)

            btn_res = post("/api/button", {"slot": 0x60, "kind": 0x06, "payload": [0x06]})
            self.assertEqual(btn_res["label"], "DPI Cycle")

            poll_res = post("/api/polling", {"hz": 1000})
            self.assertEqual(poll_res["polling_rate"], 1000)

            idle_res = post("/api/idle", {"seconds": 600})
            self.assertEqual(idle_res["idle_time"], 600)

            batt_res = post("/api/low_battery", {"percent": 10})
            self.assertEqual(batt_res["low_battery_threshold"], 10)
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=2)


if __name__ == "__main__":
    unittest.main()
