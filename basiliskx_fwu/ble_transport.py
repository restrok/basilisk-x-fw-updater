"""Cross-platform Bluetooth Low Energy (BLE) DFU updater for Basilisk X HyperSpeed."""

from __future__ import annotations

import asyncio
import platform
from dataclasses import dataclass
from typing import Any, Awaitable, Callable, Dict, List, Optional, Protocol

from .protocol import (
    DFU_BLE_PACKET_MTU,
    DFU_CONTROL_CHAR_UUID,
    DFU_DEFAULT_ADV_NAME,
    DFU_OBJ_COMMAND,
    DFU_OBJ_DATA,
    DFU_PACKET_CHAR_UUID,
    DFU_RES_NAMES,
    DFU_RES_SUCCESS,
    DFU_SERVICE_UUID,
    RAZER_BLE_CMD_ENTER_DFU_STEP1,
    RAZER_BLE_CMD_ENTER_DFU_STEP2,
    RAZER_BLE_CMD_GET_FW_VER,
    RAZER_BLE_NOTIFY_CHAR_UUID,
    RAZER_BLE_SERVICE_UUID,
    RAZER_BLE_WRITE_CHAR_UUID,
    DfuResponse,
    ProtocolError,
    chunk_bytes,
    compare_versions,
    crc32_ieee,
    dfu_cmd_calc_checksum,
    dfu_cmd_create,
    dfu_cmd_execute,
    dfu_cmd_select,
    dfu_cmd_set_prn,
    parse_dfu_response,
    parse_razer_ble_fw_version,
)

BleProgressCallback = Callable[[str, int, int], None]
BleLogCallback = Callable[[str], None]


@dataclass(frozen=True)
class BleDiscoveredDevice:
    name: str
    address: str
    service_uuids: tuple[str, ...] = ()
    connected: bool = False
    paired: bool = False
    rssi: Optional[int] = None


class AsyncBleConnection(Protocol):
    async def connect(self) -> None: ...
    async def disconnect(self) -> None: ...
    async def start_notify(
        self, char_uuid: str, callback: Callable[[int, bytearray], None]
    ) -> None: ...
    async def stop_notify(self, char_uuid: str) -> None: ...
    async def write_gatt_char(
        self, char_uuid: str, data: bytes, response: bool = True
    ) -> None: ...


class AsyncBleScanner(Protocol):
    async def discover(self, timeout: float = 5.0) -> List[BleDiscoveredDevice]: ...
    def create_connection(self, address: str) -> AsyncBleConnection: ...


async def _discover_windows_paired_ble() -> List[BleDiscoveredDevice]:
    """Query already-paired Windows Bluetooth LE devices via WinRT.

    Paired & connected BLE mice (like Basilisk X HyperSpeed) stop advertising,
    so ``BleakScanner.discover()`` alone cannot see them on Windows.
    """
    if platform.system() != "Windows":
        return []
    try:
        from winrt.windows.devices.bluetooth import BluetoothLEDevice  # type: ignore
        from winrt.windows.devices.enumeration import DeviceInformation  # type: ignore
    except Exception:
        return []

    out: List[BleDiscoveredDevice] = []
    try:
        aqs = BluetoothLEDevice.get_device_selector_from_pairing_state(True)
        infos = await DeviceInformation.find_all_async_aqs_filter(aqs)
        for info in infos:
            name = info.name or ""
            ble = None
            try:
                ble = await BluetoothLEDevice.from_id_async(info.id)
                if ble is None:
                    continue
                addr_int = int(ble.bluetooth_address)
                mac = ":".join(f"{(addr_int >> (8 * i)) & 0xFF:02X}" for i in reversed(range(6)))
                is_conn = int(ble.connection_status) == 1
                out.append(
                    BleDiscoveredDevice(
                        name=name,
                        address=mac,
                        service_uuids=(),
                        connected=is_conn,
                        paired=True,
                    )
                )
            except Exception:
                continue
            finally:
                if ble is not None:
                    try:
                        ble.close()
                    except Exception:
                        pass
    except Exception:
        return []
    return out


class BleakScannerAdapter:
    """``bleak`` wrapper that works uniformly across Windows, macOS, and Linux."""

    def __init__(self) -> None:
        try:
            import bleak  # type: ignore
        except ImportError as exc:
            raise RuntimeError(
                "Missing 'bleak' Python package. Install dependencies with: pip install bleak"
            ) from exc
        self._bleak = bleak
        self._ble_devices: Dict[str, Any] = {}

    async def discover(self, timeout: float = 5.0) -> List[BleDiscoveredDevice]:
        found = await self._bleak.BleakScanner.discover(timeout=timeout, return_adv=True)
        devices: List[BleDiscoveredDevice] = []
        seen: set[str] = set()
        for dev, adv in found.values():
            uuids = tuple(u.lower() for u in (adv.service_uuids or []))
            addr_key = dev.address.upper()
            self._ble_devices[addr_key] = dev
            seen.add(addr_key)
            devices.append(
                BleDiscoveredDevice(
                    name=dev.name or adv.local_name or "",
                    address=dev.address,
                    service_uuids=uuids,
                    rssi=getattr(adv, "rssi", None),
                )
            )
        # Merge Windows paired BLE devices (critical when mouse is already paired/connected)
        for pdev in await _discover_windows_paired_ble():
            if pdev.address.upper() not in seen:
                devices.append(pdev)
        return devices

    def create_connection(self, address: str) -> AsyncBleConnection:
        if platform.system() == "Windows" and _winrt_ble_available():
            return _WinRtDirectBleConnection(address)
        target = self._ble_devices.get(address.upper(), address)
        kwargs: Dict[str, Any] = {"timeout": 15.0}
        return _BleakClientWrapper(self._bleak.BleakClient(target, **kwargs))


def _winrt_ble_available() -> bool:
    try:
        import winrt.windows.devices.bluetooth  # type: ignore  # noqa: F401
        import winrt.windows.devices.bluetooth.genericattributeprofile  # type: ignore  # noqa: F401
        import winrt.windows.storage.streams  # type: ignore  # noqa: F401
        return True
    except Exception:
        return False


class _WinRtDirectBleConnection:
    """Direct WinRT GATT connection using ``BluetoothLEDevice.from_bluetooth_address_async``.

    Unlike ``BleakClient(address)``, this connects immediately to already-paired
    and connected Windows BLE devices (which are not advertising) AND to unpaired
    advertising DFU targets with ``BluetoothCacheMode.UNCACHED``.
    """

    def __init__(self, address: str) -> None:
        self._address = address
        self._dev: Any = None
        self._services: List[Any] = []
        self._chars: Dict[str, Any] = {}
        self._tokens: Dict[str, Any] = {}
        self._loop: Optional[asyncio.AbstractEventLoop] = None

    async def connect(self) -> None:
        from winrt.windows.devices.bluetooth import (  # type: ignore
            BluetoothAddressType,
            BluetoothCacheMode,
            BluetoothLEDevice,
        )

        self._loop = asyncio.get_running_loop()
        addr_int = int(self._address.replace(":", "").replace("-", ""), 16)
        first_byte = (addr_int >> 40) & 0xFF
        dev = None
        if (first_byte & 0xC0) == 0xC0 and hasattr(
            BluetoothLEDevice, "from_bluetooth_address_with_bluetooth_address_type_async"
        ):
            try:
                dev = await BluetoothLEDevice.from_bluetooth_address_with_bluetooth_address_type_async(
                    addr_int, BluetoothAddressType.RANDOM
                )
            except Exception:
                dev = None
        if dev is None:
            dev = await BluetoothLEDevice.from_bluetooth_address_async(addr_int)
        if dev is None:
            raise ProtocolError(f"WinRT could not open BLE device {self._address}")
        self._dev = dev
        svc_res = await dev.get_gatt_services_async(BluetoothCacheMode.UNCACHED)
        if int(svc_res.status) != 0:
            raise ProtocolError(
                f"WinRT get_gatt_services_async failed for {self._address} (status={svc_res.status})"
            )
        self._services = list(svc_res.services)
        self._chars.clear()
        for svc in self._services:
            try:
                cres = await svc.get_characteristics_async(BluetoothCacheMode.UNCACHED)
                if int(cres.status) == 0:
                    for ch in cres.characteristics:
                        self._chars[str(ch.uuid).lower()] = ch
            except Exception:
                continue

    def _get_char(self, char_uuid: str) -> Any:
        ch = self._chars.get(char_uuid.lower())
        if ch is None:
            raise ProtocolError(
                f"GATT characteristic {char_uuid} not found on {self._address} "
                f"(available: {sorted(self._chars.keys())})"
            )
        return ch

    async def disconnect(self) -> None:
        for cu in list(self._tokens.keys()):
            try:
                await self.stop_notify(cu)
            except Exception:
                pass
        for svc in self._services:
            try:
                svc.close()
            except Exception:
                pass
        self._services.clear()
        self._chars.clear()
        if self._dev is not None:
            try:
                self._dev.close()
            except Exception:
                pass
            self._dev = None

    async def start_notify(
        self, char_uuid: str, callback: Callable[[int, bytearray], None]
    ) -> None:
        from winrt.windows.devices.bluetooth.genericattributeprofile import (  # type: ignore
            GattClientCharacteristicConfigurationDescriptorValue,
        )
        from winrt.windows.storage.streams import DataReader  # type: ignore

        ch = self._get_char(char_uuid)
        loop = self._loop or asyncio.get_running_loop()

        def _on_val(_sender: Any, args: Any) -> None:
            buf = args.characteristic_value
            dr = DataReader.from_buffer(buf)
            raw = bytearray(dr.read_byte() for _ in range(buf.length))
            loop.call_soon_threadsafe(callback, 0, raw)

        tok = ch.add_value_changed(_on_val)
        self._tokens[char_uuid.lower()] = (ch, tok)
        st = await ch.write_client_characteristic_configuration_descriptor_async(
            GattClientCharacteristicConfigurationDescriptorValue.NOTIFY
        )
        if int(st) != 0:
            raise ProtocolError(
                f"Failed to enable notifications on {char_uuid} (status={st})"
            )

    async def stop_notify(self, char_uuid: str) -> None:
        from winrt.windows.devices.bluetooth.genericattributeprofile import (  # type: ignore
            GattClientCharacteristicConfigurationDescriptorValue,
        )

        entry = self._tokens.pop(char_uuid.lower(), None)
        if entry is None:
            return
        ch, tok = entry
        try:
            ch.remove_value_changed(tok)
        except Exception:
            pass
        try:
            await ch.write_client_characteristic_configuration_descriptor_async(
                GattClientCharacteristicConfigurationDescriptorValue.NONE
            )
        except Exception:
            pass

    async def write_gatt_char(
        self, char_uuid: str, data: bytes, response: bool = True
    ) -> None:
        from winrt.windows.devices.bluetooth.genericattributeprofile import (  # type: ignore
            GattWriteOption,
        )
        from winrt.windows.storage.streams import DataWriter  # type: ignore

        ch = self._get_char(char_uuid)
        dw = DataWriter()
        dw.write_bytes(data)
        opt = (
            GattWriteOption.WRITE_WITH_RESPONSE
            if response
            else GattWriteOption.WRITE_WITHOUT_RESPONSE
        )
        st = await ch.write_value_with_option_async(dw.detach_buffer(), opt)
        if int(st) != 0:
            raise ProtocolError(
                f"WinRT GATT write to {char_uuid} (response={response}) failed (status={st})"
            )


class _BleakClientWrapper:
    def __init__(self, client: object) -> None:
        self._client = client

    async def connect(self) -> None:
        await self._client.connect()  # type: ignore[attr-defined]

    async def disconnect(self) -> None:
        await self._client.disconnect()  # type: ignore[attr-defined]

    async def start_notify(
        self, char_uuid: str, callback: Callable[[int, bytearray], None]
    ) -> None:
        await self._client.start_notify(char_uuid, callback)  # type: ignore[attr-defined]

    async def stop_notify(self, char_uuid: str) -> None:
        await self._client.stop_notify(char_uuid)  # type: ignore[attr-defined]

    async def write_gatt_char(
        self, char_uuid: str, data: bytes, response: bool = True
    ) -> None:
        await self._client.write_gatt_char(char_uuid, data, response=response)  # type: ignore[attr-defined]


def increment_ble_mac(address: str) -> Optional[str]:
    """Nordic DFU bootloader advertises with MAC + 1 on Linux/Windows."""
    clean = address.strip().replace("-", ":")
    parts = clean.split(":")
    if len(parts) != 6:
        return None
    try:
        vals = [int(p, 16) for p in parts]
    except ValueError:
        return None
    vals[-1] = (vals[-1] + 1) & 0xFF
    return ":".join(f"{b:02X}" for b in vals)


class MouseBleUpdater:
    """Razer BLE version check + Nordic nRF5 Secure DFU flasher."""

    def __init__(
        self,
        scanner: Optional[AsyncBleScanner] = None,
        sleep_fn: Callable[[float], Awaitable[None]] = asyncio.sleep,
    ) -> None:
        self._scanner = scanner
        self._sleep = sleep_fn

    @property
    def scanner(self) -> AsyncBleScanner:
        if self._scanner is None:
            self._scanner = BleakScannerAdapter()
        return self._scanner

    def _match_mouse_device(
        self,
        devices: List[BleDiscoveredDevice],
        address: Optional[str] = None,
        *,
        require_active: bool = False,
    ) -> Optional[BleDiscoveredDevice]:
        if address:
            target = address.lower()
            for dev in devices:
                if dev.address.lower() == target:
                    return dev
            return None

        # Prefer advertising devices with Razer UUID, then advertising/connected by name
        for dev in devices:
            if RAZER_BLE_SERVICE_UUID in dev.service_uuids:
                return dev
        for dev in devices:
            if "basilisk x" in dev.name.lower() and (not dev.paired or dev.connected):
                return dev
        if not require_active:
            for dev in devices:
                if "basilisk x" in dev.name.lower():
                    return dev
        return None

    def _match_dfu_device(
        self,
        devices: List[BleDiscoveredDevice],
        dfu_name: str = DFU_DEFAULT_ADV_NAME,
        hint_address: Optional[str] = None,
    ) -> Optional[BleDiscoveredDevice]:
        mac_plus1 = increment_ble_mac(hint_address) if hint_address else None
        # Prefer actively advertising DFU targets first
        for dev in devices:
            if DFU_SERVICE_UUID in dev.service_uuids:
                return dev
        for dev in devices:
            if dev.name.lower() == dfu_name.lower() and (not dev.paired or dev.connected):
                return dev
        for dev in devices:
            if mac_plus1 and dev.address.upper() == mac_plus1.upper():
                return dev
        for dev in devices:
            if dev.name.lower() == dfu_name.lower():
                return dev
        return None

    async def find_mouse_device(
        self, address: Optional[str] = None, timeout: float = 6.0
    ) -> BleDiscoveredDevice:
        devices = await self.scanner.discover(timeout=timeout)
        dev = self._match_mouse_device(devices, address=address, require_active=False)
        if dev is not None:
            return dev
        if address:
            raise ProtocolError(f"BLE device {address} not found during scan")
        raise ProtocolError(
            "Basilisk X HyperSpeed BLE mouse not found. Switch the mouse to BLE mode "
            "and wake or pair it before running the updater."
        )

    async def find_dfu_device(
        self,
        dfu_name: str = DFU_DEFAULT_ADV_NAME,
        hint_address: Optional[str] = None,
        timeout: float = 15.0,
    ) -> BleDiscoveredDevice:
        loop = asyncio.get_running_loop()
        deadline = loop.time() + timeout
        while loop.time() < deadline:
            devices = await self.scanner.discover(timeout=3.0)
            dev = self._match_dfu_device(devices, dfu_name=dfu_name, hint_address=hint_address)
            if dev is not None:
                return dev
            await self._sleep(0.5)
        raise ProtocolError(f"Timed out waiting for BLE DFU target '{dfu_name}'")

    async def read_fw_version(self, address: str, timeout: float = 8.0) -> str:
        conn = self.scanner.create_connection(address)
        await conn.connect()
        try:
            fut: asyncio.Future[str] = asyncio.get_running_loop().create_future()

            def on_notify(_sender: int, data: bytearray) -> None:
                ver = parse_razer_ble_fw_version(bytes(data))
                if ver and not fut.done():
                    fut.set_result(ver)

            await conn.start_notify(RAZER_BLE_NOTIFY_CHAR_UUID, on_notify)
            await conn.write_gatt_char(
                RAZER_BLE_WRITE_CHAR_UUID, RAZER_BLE_CMD_GET_FW_VER, response=True
            )
            return await asyncio.wait_for(fut, timeout=timeout)
        finally:
            try:
                await conn.stop_notify(RAZER_BLE_NOTIFY_CHAR_UUID)
            except Exception:
                pass
            try:
                await conn.disconnect()
            except Exception:
                pass

    async def enter_dfu_mode(self, address: str) -> None:
        conn = self.scanner.create_connection(address)
        await conn.connect()
        try:
            await conn.write_gatt_char(
                RAZER_BLE_WRITE_CHAR_UUID, RAZER_BLE_CMD_ENTER_DFU_STEP1, response=True
            )
            await self._sleep(0.15)
            try:
                await conn.write_gatt_char(
                    RAZER_BLE_WRITE_CHAR_UUID, RAZER_BLE_CMD_ENTER_DFU_STEP2, response=True
                )
            except Exception:
                # Mouse may drop BLE immediately as it reboots into DFU bootloader
                pass
        finally:
            try:
                await conn.disconnect()
            except Exception:
                pass

    async def update_mouse(
        self,
        init_dat: bytes,
        fw_bin: bytes,
        target_version: str,
        *,
        address: Optional[str] = None,
        dfu_name: str = DFU_DEFAULT_ADV_NAME,
        force: bool = False,
        dry_run: bool = False,
        packet_delay_s: float = 0.004,
        progress_cb: Optional[BleProgressCallback] = None,
        log_cb: Optional[BleLogCallback] = None,
    ) -> bool:
        """Perform full Razer BLE version check + Nordic Secure DFU update."""
        def _log(msg: str) -> None:
            if log_cb:
                log_cb(msg)

        dfu_dev: Optional[BleDiscoveredDevice] = None
        mouse_addr = address

        # Initial scan: detect if mouse is ALREADY advertising in DFU mode first
        _log("Scanning BLE for DfuBasilisk or Basilisk X HyperSpeed...")
        initial_devices = await self.scanner.discover(timeout=5.0)
        dfu_dev = self._match_dfu_device(initial_devices, dfu_name=dfu_name, hint_address=mouse_addr)

        if dfu_dev is not None:
            _log(f"Detected mouse already in DFU mode: {dfu_dev.name or dfu_name} [{dfu_dev.address}]")
            if dry_run:
                return True
        else:
            normal_dev = self._match_mouse_device(
                initial_devices, address=address, require_active=True
            ) or self._match_mouse_device(initial_devices, address=address, require_active=False)

            if normal_dev is not None:
                mouse_addr = normal_dev.address
                _log(
                    f"Found mouse in normal BLE mode: {normal_dev.name or '(unnamed)'} "
                    f"[{mouse_addr}] (paired={normal_dev.paired}, connected={normal_dev.connected})"
                )
                try:
                    cur_ver = await self.read_fw_version(mouse_addr)
                    _log(f"Current mouse BLE firmware version: {cur_ver} (target: {target_version})")
                    if not force and compare_versions(cur_ver, target_version) >= 0:
                        return False
                    if dry_run:
                        return True
                    if progress_cb:
                        progress_cb("ble_enter_dfu", 0, 1)
                    _log("Sending Razer GATT EnterBL command...")
                    await self.enter_dfu_mode(mouse_addr)
                    await self._sleep(1.5)
                except Exception as exc:
                    _log(f"Could not query/trigger normal BLE mode ({exc}); checking for DFU target...")
                    dfu_dev = await self.find_dfu_device(
                        dfu_name=dfu_name, hint_address=mouse_addr, timeout=8.0
                    )
                    if dry_run:
                        return True
            else:
                dfu_dev = await self.find_dfu_device(
                    dfu_name=dfu_name, hint_address=mouse_addr, timeout=10.0
                )
                if dry_run:
                    return True

        if dfu_dev is None:
            _log(f"Waiting for DFU bootloader '{dfu_name}' to advertise...")
            dfu_dev = await self.find_dfu_device(
                dfu_name=dfu_name, hint_address=mouse_addr, timeout=20.0
            )
            _log(f"Found DFU target: {dfu_dev.name or dfu_name} [{dfu_dev.address}]")

        await self.perform_nordic_dfu(
            dfu_dev.address,
            init_dat=init_dat,
            fw_bin=fw_bin,
            packet_delay_s=packet_delay_s,
            progress_cb=progress_cb,
            log_cb=log_cb,
        )

        # Wait for reboot back into Razer BLE application mode
        _log("DFU transfer complete! Waiting for mouse to reset...")
        await self._sleep(5.0)
        return True

    async def perform_nordic_dfu(
        self,
        dfu_address: str,
        init_dat: bytes,
        fw_bin: bytes,
        *,
        packet_delay_s: float = 0.004,
        max_obj_retries: int = 3,
        progress_cb: Optional[BleProgressCallback] = None,
        log_cb: Optional[BleLogCallback] = None,
    ) -> None:
        def _log(msg: str) -> None:
            if log_cb:
                log_cb(msg)

        conn = self.scanner.create_connection(dfu_address)
        _log(f"Connecting to Nordic Secure DFU target [{dfu_address}]...")
        await conn.connect()
        try:
            resp_queue: asyncio.Queue[DfuResponse] = asyncio.Queue()

            def on_ctrl_notify(_sender: int, data: bytearray) -> None:
                resp = parse_dfu_response(bytes(data))
                resp_queue.put_nowait(resp)

            async def send_ctrl(cmd: bytes, timeout: float = 12.0) -> DfuResponse:
                await conn.write_gatt_char(DFU_CONTROL_CHAR_UUID, cmd, response=True)
                resp = await asyncio.wait_for(resp_queue.get(), timeout=timeout)
                if resp.result_code != DFU_RES_SUCCESS:
                    name = DFU_RES_NAMES.get(resp.result_code, hex(resp.result_code))
                    raise ProtocolError(
                        f"DFU opcode {resp.request_opcode:#04x} failed with {name} "
                        f"(ext={resp.ext_error})"
                    )
                return resp

            await conn.start_notify(DFU_CONTROL_CHAR_UUID, on_ctrl_notify)

            # Set PRN = 0 (validate per object with CALC_CHECKSUM + retry on packet drop)
            await send_ctrl(dfu_cmd_set_prn(0))

            # 1. Init Packet (Command Object)
            sel_cmd = await send_ctrl(dfu_cmd_select(DFU_OBJ_COMMAND))
            expected_dat_crc = crc32_ieee(init_dat)
            if sel_cmd.offset == len(init_dat) and sel_cmd.crc32 == expected_dat_crc:
                _log("Init packet already staged; executing...")
                await send_ctrl(dfu_cmd_execute())
            else:
                for attempt in range(1, max_obj_retries + 1):
                    await send_ctrl(dfu_cmd_create(DFU_OBJ_COMMAND, len(init_dat)))
                    for part in chunk_bytes(init_dat, DFU_BLE_PACKET_MTU):
                        await conn.write_gatt_char(DFU_PACKET_CHAR_UUID, part, response=False)
                        if packet_delay_s > 0:
                            await self._sleep(packet_delay_s * attempt)
                    chk = await send_ctrl(dfu_cmd_calc_checksum())
                    if chk.offset == len(init_dat) and chk.crc32 == expected_dat_crc:
                        break
                    if attempt == max_obj_retries:
                        raise ProtocolError(
                            f"Init packet CRC32 mismatch: expected {expected_dat_crc:#010x} @ {len(init_dat)}, "
                            f"got {chk.crc32:#010x} @ {chk.offset}"
                        )
                    _log(f"Init packet checksum mismatch (attempt {attempt}/{max_obj_retries}), retrying...")
                await send_ctrl(dfu_cmd_execute())
            if progress_cb:
                progress_cb("ble_init_packet", len(init_dat), len(init_dat))

            # 2. Firmware Image (Data Object)
            sel_data = await send_ctrl(dfu_cmd_select(DFU_OBJ_DATA))
            max_obj_size = sel_data.max_size or 4096
            offset = 0
            if (
                sel_data.offset
                and 0 < sel_data.offset <= len(fw_bin)
                and sel_data.crc32 == crc32_ieee(fw_bin[: sel_data.offset])
            ):
                _log(f"Resuming DFU firmware transfer from offset {sel_data.offset}/{len(fw_bin)}")
                if sel_data.offset % max_obj_size == 0 or sel_data.offset == len(fw_bin):
                    await send_ctrl(dfu_cmd_execute())
                offset = sel_data.offset

            total_len = len(fw_bin)
            while offset < total_len:
                chunk = fw_bin[offset : offset + max_obj_size]
                next_offset = offset + len(chunk)
                expected_crc = crc32_ieee(fw_bin[:next_offset])

                for attempt in range(1, max_obj_retries + 1):
                    await send_ctrl(dfu_cmd_create(DFU_OBJ_DATA, len(chunk)))
                    delay = packet_delay_s * attempt
                    for sub in chunk_bytes(chunk, DFU_BLE_PACKET_MTU):
                        await conn.write_gatt_char(DFU_PACKET_CHAR_UUID, sub, response=False)
                        if delay > 0:
                            await self._sleep(delay)
                    chk = await send_ctrl(dfu_cmd_calc_checksum())
                    if chk.offset == next_offset and chk.crc32 == expected_crc:
                        break
                    if attempt == max_obj_retries:
                        raise ProtocolError(
                            f"Firmware CRC32 mismatch at offset {next_offset}: expected {expected_crc:#010x}, "
                            f"got {chk.crc32:#010x} @ {chk.offset}"
                        )
                    _log(
                        f"Chunk CRC mismatch at {offset}->{next_offset} "
                        f"(got {chk.offset}, attempt {attempt}/{max_obj_retries}); retrying slower..."
                    )

                offset = next_offset
                await send_ctrl(dfu_cmd_execute())
                if progress_cb:
                    progress_cb("ble_fw_data", offset, total_len)
        finally:
            try:
                await conn.stop_notify(DFU_CONTROL_CHAR_UUID)
            except Exception:
                pass
            try:
                await conn.disconnect()
            except Exception:
                pass
