"""Mocked async end-to-end tests for Mouse BLE version check & Nordic Secure DFU."""

import asyncio
import struct
import unittest
from collections.abc import Callable
from pathlib import Path

from basiliskx_fwu.ble_transport import BleDiscoveredDevice, MouseBleUpdater
from basiliskx_fwu.protocol import (
    DFU_CONTROL_CHAR_UUID,
    DFU_OP_CALC_CHECKSUM,
    DFU_OP_CREATE,
    DFU_OP_EXECUTE,
    DFU_OP_SELECT,
    DFU_OP_SET_PRN,
    DFU_PACKET_CHAR_UUID,
    DFU_SERVICE_UUID,
    RAZER_BLE_CMD_ENTER_DFU_STEP1,
    RAZER_BLE_CMD_ENTER_DFU_STEP2,
    RAZER_BLE_CMD_GET_FW_VER,
    RAZER_BLE_NOTIFY_CHAR_UUID,
    RAZER_BLE_SERVICE_UUID,
    RAZER_BLE_WRITE_CHAR_UUID,
    crc32_ieee,
)

FW_DIR = Path(__file__).resolve().parent.parent / "firmware"


class MockBlePeripheralState:
    def __init__(self) -> None:
        self.version = (1, 0, 0)
        self.in_dfu = False
        self.enter_step1 = False
        self.received_init = bytearray()
        self.received_fw = bytearray()
        self.active_obj_type = 0
        self.current_buf = bytearray()
        self.executed_fw_chunks = 0
        self.max_obj_size = 4096


class MockBleConnection:
    def __init__(self, state: MockBlePeripheralState, is_dfu_conn: bool) -> None:
        self.state = state
        self.is_dfu_conn = is_dfu_conn
        self.callbacks: dict[str, Callable[[int, bytearray], None]] = {}

    async def connect(self) -> None:
        return None

    async def disconnect(self) -> None:
        return None

    async def start_notify(self, char_uuid: str, callback: Callable[[int, bytearray], None]) -> None:
        self.callbacks[char_uuid.lower()] = callback

    async def stop_notify(self, char_uuid: str) -> None:
        self.callbacks.pop(char_uuid.lower(), None)

    async def write_gatt_char(self, char_uuid: str, data: bytes, response: bool = True) -> None:
        cu = char_uuid.lower()
        if not self.is_dfu_conn and cu == RAZER_BLE_WRITE_CHAR_UUID:
            if data == RAZER_BLE_CMD_GET_FW_VER:
                cb = self.callbacks[RAZER_BLE_NOTIFY_CHAR_UUID]
                cb(0, bytearray([*self.state.version, 0, 0, 0, 0, 0x02]))
            elif data == RAZER_BLE_CMD_ENTER_DFU_STEP1:
                self.state.enter_step1 = True
            elif data == RAZER_BLE_CMD_ENTER_DFU_STEP2 and self.state.enter_step1:
                self.state.in_dfu = True
            return

        if self.is_dfu_conn and cu == DFU_PACKET_CHAR_UUID:
            assert len(data) <= 20
            self.state.current_buf.extend(data)
            if self.state.active_obj_type == 1:
                self.state.received_init.extend(data)
            elif self.state.active_obj_type == 2:
                self.state.received_fw.extend(data)
            return

        if self.is_dfu_conn and cu == DFU_CONTROL_CHAR_UUID:
            op = data[0]
            cb = self.callbacks[DFU_CONTROL_CHAR_UUID]
            if op == DFU_OP_SET_PRN:
                cb(0, bytearray([0x60, op, 0x01]))
            elif op == DFU_OP_SELECT:
                obj_type = data[1]
                self.state.active_obj_type = obj_type
                if obj_type == 1:
                    buf = bytes(self.state.received_init)
                    max_sz = 256
                else:
                    buf = bytes(self.state.received_fw)
                    max_sz = self.state.max_obj_size
                resp = bytes([0x60, op, 0x01]) + struct.pack("<III", max_sz, len(buf), crc32_ieee(buf))
                cb(0, bytearray(resp))
            elif op == DFU_OP_CREATE:
                self.state.active_obj_type = data[1]
                self.state.current_buf = bytearray()
                cb(0, bytearray([0x60, op, 0x01]))
            elif op == DFU_OP_CALC_CHECKSUM:
                buf = bytes(self.state.received_init if self.state.active_obj_type == 1 else self.state.received_fw)
                resp = bytes([0x60, op, 0x01]) + struct.pack("<II", len(buf), crc32_ieee(buf))
                cb(0, bytearray(resp))
            elif op == DFU_OP_EXECUTE:
                if self.state.active_obj_type == 2:
                    self.state.executed_fw_chunks += 1
                cb(0, bytearray([0x60, op, 0x01]))


class MockBleScanner:
    def __init__(self, state: MockBlePeripheralState) -> None:
        self.state = state

    async def discover(self, timeout: float = 5.0) -> list[BleDiscoveredDevice]:
        if self.state.in_dfu:
            return [
                BleDiscoveredDevice(
                    name="DfuBasilisk",
                    address="AA:BB:CC:DD:EE:02",
                    service_uuids=(DFU_SERVICE_UUID,),
                )
            ]
        return [
            BleDiscoveredDevice(
                name="Basilisk X HyperSpeed",
                address="AA:BB:CC:DD:EE:01",
                service_uuids=(RAZER_BLE_SERVICE_UUID,),
            )
        ]

    def create_connection(self, address: str) -> MockBleConnection:
        return MockBleConnection(self.state, is_dfu_conn=(address.endswith("02")))


async def _no_sleep(_t: float) -> None:
    return None


class BleDfuTests(unittest.TestCase):
    @staticmethod
    def _synthetic_payloads() -> tuple[bytes, bytes]:
        # Mirror exact real DFU payload sizes: 137-byte init packet + 86,136-byte image (21x4096 + 120)
        init_dat = bytes((i * 13 + 5) & 0xFF for i in range(137))
        fw_bin = bytes((i * 29 + 11) & 0xFF for i in range(86136))
        return init_dat, fw_bin

    def test_full_ble_dfu_update_with_synthetic_mouse_firmware(self) -> None:
        init_dat, fw_bin = self._synthetic_payloads()

        state = MockBlePeripheralState()
        updater = MouseBleUpdater(scanner=MockBleScanner(state), sleep_fn=_no_sleep)
        stages: list[str] = []

        ran = asyncio.run(
            updater.update_mouse(
                init_dat=init_dat,
                fw_bin=fw_bin,
                target_version="1.02.00",
                packet_delay_s=0.0,
                progress_cb=lambda stage, _c, _t: stages.append(stage),
            )
        )
        self.assertTrue(ran)
        self.assertEqual(bytes(state.received_init), init_dat)
        self.assertEqual(bytes(state.received_fw), fw_bin)
        # 86136 / 4096 = 21 full chunks + 1 trailing 120-byte chunk = 22 executes
        self.assertEqual(state.executed_fw_chunks, 22)
        self.assertIn("ble_init_packet", stages)
        self.assertIn("ble_fw_data", stages)

    def test_skips_if_already_current_and_supports_resume(self) -> None:
        init_dat, fw_bin = self._synthetic_payloads()

        state = MockBlePeripheralState()
        state.version = (1, 2, 0)
        updater = MouseBleUpdater(scanner=MockBleScanner(state), sleep_fn=_no_sleep)
        self.assertFalse(
            asyncio.run(
                updater.update_mouse(init_dat, fw_bin, target_version="1.02.00", packet_delay_s=0.0)
            )
        )

        # Resume mid-transfer from 4096 bytes in DFU mode
        state_resume = MockBlePeripheralState()
        state_resume.in_dfu = True
        state_resume.received_init = bytearray(init_dat)
        state_resume.received_fw = bytearray(fw_bin[:4096])
        updater_r = MouseBleUpdater(scanner=MockBleScanner(state_resume), sleep_fn=_no_sleep)
        ran = asyncio.run(
            updater_r.update_mouse(init_dat, fw_bin, target_version="1.02.00", packet_delay_s=0.0)
        )
        self.assertTrue(ran)
        self.assertEqual(bytes(state_resume.received_fw), fw_bin)


if __name__ == "__main__":
    unittest.main()
