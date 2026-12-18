"""Cross-platform USB HID Feature Report transport and Dongle updater logic."""

from __future__ import annotations

import time
from dataclasses import dataclass
from typing import Callable, Iterable, List, Optional, Protocol, Sequence, Tuple

from .protocol import (
    DONGLE_BL_BCD_PID,
    DONGLE_BL_PID,
    DONGLE_NORMAL_PID,
    NORDIC_BL_VERSION_PREFIX,
    NXP_CHUNK_LEN,
    RAZER_HID_BUF_LEN,
    RAZER_REPORT_LEN,
    RAZER_VID,
    REPORT_ID,
    NordicRegionInfo,
    ParsedHexImage,
    ProtocolError,
    cmd_enter_device_mode,
    cmd_enter_nordic_bootloader,
    cmd_exit_nordic_bootloader,
    cmd_get_bl_device_pid,
    cmd_get_legacy_fw_version,
    cmd_get_nordic_fw_version,
    cmd_get_nordic_region_info,
    cmd_get_nxp_fw_version,
    cmd_nxp_dfu_erase,
    cmd_nxp_dfu_exit,
    cmd_nxp_dfu_program,
    cmd_nxp_dfu_verify,
    cmd_program_nordic_hex_line,
    cmd_verify_nordic_crc,
    compare_versions,
    crc16_razer,
    parse_bl_device_pid,
    parse_intel_hex,
    parse_nordic_fw_version,
    parse_nordic_region_info,
    parse_nxp_dfu_verify,
    parse_nxp_fw_version,
    parse_wireless_mouse_fw_version,
    unpack_hid_feature_response,
    validate_razer_response,
)

ProgressCallback = Callable[[str, int, int], None]


@dataclass(frozen=True)
class HidDeviceInfo:
    path: bytes | str
    vendor_id: int
    product_id: int
    interface_number: int = -1
    usage_page: int = 0
    usage: int = 0
    product_string: str = ""


class HidDeviceHandle(Protocol):
    def send_feature_report(self, data: bytes) -> int: ...
    def get_feature_report(self, report_id: int, max_length: int) -> bytes: ...
    def close(self) -> None: ...


class HidBackend(Protocol):
    def enumerate(self, vendor_id: int, product_id: int) -> List[HidDeviceInfo]: ...
    def open_path(self, path: bytes | str) -> HidDeviceHandle: ...


class HidapiBackend:
    """Adapter around python-hidapi (``import hid``), supporting both cython-hidapi and pyhidapi."""

    def __init__(self) -> None:
        try:
            import hid  # type: ignore
        except ImportError as exc:
            raise RuntimeError(
                "Missing 'hidapi' Python package. Install dependencies with: pip install hidapi"
            ) from exc
        self._hid = hid

    def enumerate(self, vendor_id: int, product_id: int) -> List[HidDeviceInfo]:
        raw_list = self._hid.enumerate(vendor_id, product_id)
        out: List[HidDeviceInfo] = []
        for item in raw_list:
            out.append(
                HidDeviceInfo(
                    path=item["path"],
                    vendor_id=int(item.get("vendor_id", vendor_id)),
                    product_id=int(item.get("product_id", product_id)),
                    interface_number=int(item.get("interface_number", -1)),
                    usage_page=int(item.get("usage_page", 0)),
                    usage=int(item.get("usage", 0)),
                    product_string=str(item.get("product_string") or ""),
                )
            )
        # Prefer Razer vendor/interface 0 paths first for faster deterministic probing
        out.sort(key=lambda d: (0 if d.interface_number == 0 else 1, -d.usage_page, d.interface_number))
        return out

    def open_path(self, path: bytes | str) -> HidDeviceHandle:
        if hasattr(self._hid, "device"):
            dev = self._hid.device()
            dev.open_path(path)
            return _CythonHidHandle(dev)
        # Fallback for 'hid' (ctypes wrapper around libhidapi)
        dev = self._hid.Device(path=path)
        return _CtypesHidHandle(dev)


class _CythonHidHandle:
    def __init__(self, dev: object) -> None:
        self._dev = dev

    def send_feature_report(self, data: bytes) -> int:
        res = self._dev.send_feature_report(data)  # type: ignore[attr-defined]
        if res < 0:
            raise OSError(f"hid send_feature_report failed ({res})")
        return int(res)

    def get_feature_report(self, report_id: int, max_length: int) -> bytes:
        raw = self._dev.get_feature_report(report_id, max_length)  # type: ignore[attr-defined]
        return bytes(raw)

    def close(self) -> None:
        self._dev.close()  # type: ignore[attr-defined]


class _CtypesHidHandle:
    def __init__(self, dev: object) -> None:
        self._dev = dev

    def send_feature_report(self, data: bytes) -> int:
        return int(self._dev.send_feature_report(data))  # type: ignore[attr-defined]

    def get_feature_report(self, report_id: int, max_length: int) -> bytes:
        return bytes(self._dev.get_feature_report(report_id, max_length))  # type: ignore[attr-defined]

    def close(self) -> None:
        self._dev.close()  # type: ignore[attr-defined]


class RazerDongleClient:
    """Razer 90-byte HID feature-report RPC transport."""

    def __init__(
        self,
        backend: Optional[HidBackend] = None,
        sleep_fn: Callable[[float], None] = time.sleep,
    ) -> None:
        self._backend = backend
        self._sleep = sleep_fn
        self._handle: Optional[HidDeviceHandle] = None
        self._current_pid: Optional[int] = None

    @property
    def backend(self) -> HidBackend:
        if self._backend is None:
            self._backend = HidapiBackend()
        return self._backend

    def close(self) -> None:
        if self._handle is not None:
            try:
                self._handle.close()
            finally:
                self._handle = None
                self._current_pid = None

    def __enter__(self) -> "RazerDongleClient":
        return self

    def __exit__(self, *args: object) -> None:
        self.close()

    def open(self, vendor_id: int = RAZER_VID, product_id: int = DONGLE_NORMAL_PID) -> HidDeviceInfo:
        """Open the Razer HID interface that accepts 90-byte Feature Reports."""
        self.close()
        candidates = self.backend.enumerate(vendor_id, product_id)
        if not candidates:
            raise ProtocolError(
                f"No HID device found for {vendor_id:04X}:{product_id:04X}. "
                "Verify the HyperSpeed USB dongle is plugged in (and udev rules on Linux)."
            )

        last_err: Optional[Exception] = None
        probe_cmd = (
            cmd_get_bl_device_pid()
            if product_id == DONGLE_BL_PID
            else cmd_get_nxp_fw_version()
        )
        for info in candidates:
            handle: Optional[HidDeviceHandle] = None
            try:
                handle = self.backend.open_path(info.path)
                self._handle = handle
                self._current_pid = product_id
                # Probe this HID interface to verify it routes Razer feature reports
                self.exchange(probe_cmd, max_poll_retries=3, poll_delay_s=0.015, outer_retries=1)
                return info
            except Exception as exc:
                last_err = exc
                if handle is not None:
                    try:
                        handle.close()
                    except Exception:
                        pass
                self._handle = None
                self._current_pid = None

        raise ProtocolError(
            f"Found {len(candidates)} HID interface(s) for {vendor_id:04X}:{product_id:04X}, "
            f"but none responded to Razer feature report probe: {last_err}"
        )

    def wait_for_device(
        self,
        vendor_id: int,
        product_id: int,
        timeout_s: float = 15.0,
        poll_interval_s: float = 0.5,
    ) -> HidDeviceInfo:
        deadline = time.monotonic() + timeout_s
        last_err: Optional[Exception] = None
        while time.monotonic() < deadline:
            try:
                return self.open(vendor_id, product_id)
            except Exception as exc:
                last_err = exc
                self._sleep(poll_interval_s)
        raise ProtocolError(
            f"Timed out after {timeout_s:.1f}s waiting for {vendor_id:04X}:{product_id:04X}: {last_err}"
        )

    def exchange(
        self,
        req90: bytes,
        *,
        max_poll_retries: int = 10,
        poll_delay_s: float = 0.02,
        outer_retries: int = 3,
    ) -> bytes:
        """Send a 90-byte feature report and poll until SUCCESS response.

        Mirrors ``FWUpdaterDLL.dll`` ``SendCommand`` (0x1000ad30): up to 3 SetFeature
        attempts, polling GetFeature until ``status == 0x02`` (SUCCESS), wrapped in
        outer retry attempts if the device remains busy.
        """
        if self._handle is None:
            raise ProtocolError("HID device is not open")
        if len(req90) != RAZER_REPORT_LEN:
            raise ValueError(f"Expected 90-byte report, got {len(req90)}")

        wire_req = bytes([REPORT_ID]) + req90
        last_err: Optional[Exception] = None

        for _outer in range(max(1, outer_retries)):
            # 1. HidD_SetFeature up to 3 attempts
            sent = False
            for _set_try in range(3):
                try:
                    self._handle.send_feature_report(wire_req)
                    sent = True
                    break
                except Exception as exc:
                    last_err = exc
                    self._sleep(poll_delay_s)
            if not sent:
                continue

            self._sleep(poll_delay_s)

            # 2. Poll HidD_GetFeature
            for _poll in range(max(1, max_poll_retries)):
                try:
                    raw = self._handle.get_feature_report(REPORT_ID, RAZER_HID_BUF_LEN)
                    resp90 = unpack_hid_feature_response(raw)
                    if validate_razer_response(req90, resp90):
                        return resp90
                except ProtocolError:
                    raise
                except Exception as exc:
                    last_err = exc
                self._sleep(poll_delay_s)

        raise ProtocolError(
            f"No valid response for command ({req90[6]:#04x}, {req90[7]:#04x}): {last_err}"
        )


class DongleUpdater:
    """High-level NXP + Nordic firmware updater for the HyperSpeed USB Dongle."""

    def __init__(
        self,
        client: RazerDongleClient,
        sleep_fn: Callable[[float], None] = time.sleep,
    ) -> None:
        self.client = client
        self._sleep = sleep_fn

    def read_versions(self) -> Tuple[str, str]:
        """Return ``(nxp_version, nordic_version)`` from an open normal dongle.

        Per ``FWUpdaterDLL.dll::GetFWVersion`` for ``dev_type == 4`` (Basilisk X
        HyperSpeed dongle), command ``(0x00, 0x93)`` returns NXP FW at
        ``args[0..2]`` and Dongle Nordic RF FW at ``args[4..6]``. Falls back to
        ``(0x00, 0x87)`` if ``args[4..6]`` is all-zero.
        """
        resp_93 = self.client.exchange(cmd_get_nxp_fw_version(), max_poll_retries=5, poll_delay_s=0.02)
        nxp_ver = parse_nxp_fw_version(resp_93)
        nordic_ver = parse_nordic_fw_version(resp_93)
        if nordic_ver == "0.00.00":
            try:
                resp_87 = self.client.exchange(
                    cmd_get_legacy_fw_version(), max_poll_retries=5, poll_delay_s=0.02
                )
                fallback = parse_nordic_fw_version(resp_87)
                if fallback != "0.00.00":
                    nordic_ver = fallback
            except ProtocolError:
                pass
        return nxp_ver, nordic_ver

    def read_wireless_mouse_version(self) -> Optional[str]:
        """Query the wireless mouse firmware version over 2.4 GHz via ``(0x00, 0x87)``."""
        try:
            resp_87 = self.client.exchange(
                cmd_get_legacy_fw_version(), max_poll_retries=5, poll_delay_s=0.02
            )
            ver = parse_wireless_mouse_fw_version(resp_87)
            return None if ver == "0.00.00" else ver
        except ProtocolError:
            return None

    def update_nxp(
        self,
        hex_lines: Iterable[str],
        target_version: str,
        *,
        force: bool = False,
        dry_run: bool = False,
        progress_cb: Optional[ProgressCallback] = None,
    ) -> bool:
        """Flash NXP dongle firmware if needed. Returns True if an update ran."""
        image: ParsedHexImage = parse_intel_hex(hex_lines)

        # Check whether dongle is already stuck in NXP Bootloader (1532:110E)
        in_bootloader = False
        try:
            self.client.open(RAZER_VID, DONGLE_NORMAL_PID)
            nxp_ver, _ = self.read_versions()
            if not force and compare_versions(nxp_ver, target_version) >= 0:
                return False
        except ProtocolError:
            self.client.open(RAZER_VID, DONGLE_BL_PID)
            in_bootloader = True

        if dry_run:
            return True

        if not in_bootloader:
            if progress_cb:
                progress_cb("nxp_enter_bl", 0, 1)
            self.client.exchange(cmd_enter_device_mode(0x01), max_poll_retries=5, poll_delay_s=0.02)
            self.client.close()
            self._sleep(1.5)
            self.client.wait_for_device(RAZER_VID, DONGLE_BL_PID, timeout_s=15.0)

        pid_resp = self.client.exchange(cmd_get_bl_device_pid(), max_poll_retries=5, poll_delay_s=0.02)
        bl_pid = parse_bl_device_pid(pid_resp)
        if bl_pid != DONGLE_BL_BCD_PID:
            raise ProtocolError(
                f"Bootloader reported unexpected device PID {bl_pid:#06x} "
                f"(expected {DONGLE_BL_BCD_PID:#06x})"
            )

        if progress_cb:
            progress_cb("nxp_erase", 0, 1)
        self.client.exchange(
            cmd_nxp_dfu_erase(image.start_addr, image.end_addr),
            max_poll_retries=20,
            poll_delay_s=0.05,
        )

        total_len = len(image.data)
        offset = 0
        while offset < total_len:
            chunk = image.data[offset : offset + NXP_CHUNK_LEN]
            addr = image.start_addr + offset
            self.client.exchange(
                cmd_nxp_dfu_program(addr, chunk),
                max_poll_retries=10,
                poll_delay_s=0.005,
            )
            offset += len(chunk)
            if progress_cb:
                progress_cb("nxp_program", offset, total_len)

        offset = 0
        while offset < total_len:
            expected = image.data[offset : offset + NXP_CHUNK_LEN]
            addr = image.start_addr + offset
            resp = self.client.exchange(
                cmd_nxp_dfu_verify(len(expected), addr),
                max_poll_retries=10,
                poll_delay_s=0.005,
            )
            actual = parse_nxp_dfu_verify(resp, len(expected))
            if actual != expected:
                raise ProtocolError(
                    f"NXP verify mismatch at {addr:#08x}: expected {expected.hex()}, got {actual.hex()}"
                )
            offset += len(expected)
            if progress_cb:
                progress_cb("nxp_verify", offset, total_len)

        if progress_cb:
            progress_cb("nxp_exit_bl", 0, 1)
        self.client.exchange(cmd_nxp_dfu_exit(), max_poll_retries=5, poll_delay_s=0.02)
        self.client.close()
        self._sleep(1.5)
        self.client.wait_for_device(RAZER_VID, DONGLE_NORMAL_PID, timeout_s=15.0)
        return True

    def update_nordic(
        self,
        hex_lines: Sequence[str],
        target_version: str,
        *,
        force: bool = False,
        dry_run: bool = False,
        progress_cb: Optional[ProgressCallback] = None,
    ) -> bool:
        """Flash Nordic RF IC on the dongle via Razer Flash Bootloader."""
        clean_lines = [line.strip("\r\n") for line in hex_lines if line.strip()]
        if not clean_lines:
            raise ProtocolError("Nordic firmware Intel HEX input is empty")

        self.client.open(RAZER_VID, DONGLE_NORMAL_PID)
        _nxp_ver, nordic_ver = self.read_versions()
        already_in_bl = nordic_ver.startswith(NORDIC_BL_VERSION_PREFIX)
        if not already_in_bl and not force and compare_versions(nordic_ver, target_version) >= 0:
            return False

        if dry_run:
            return True

        if not already_in_bl:
            if progress_cb:
                progress_cb("nordic_enter_bl", 0, 1)
            self.client.exchange(cmd_enter_nordic_bootloader(), max_poll_retries=5, poll_delay_s=0.1)
            entered = False
            for _ in range(10):
                self._sleep(0.5)
                resp = self.client.exchange(cmd_get_nordic_fw_version(), max_poll_retries=5, poll_delay_s=0.02)
                if parse_nordic_fw_version(resp).startswith(NORDIC_BL_VERSION_PREFIX):
                    entered = True
                    break
            if not entered:
                raise ProtocolError("Dongle did not transition into Nordic bootloader (177.*)")
            self._sleep(3.0)

        reg_resp = self.client.exchange(cmd_get_nordic_region_info(), max_poll_retries=5, poll_delay_s=0.1)
        region: NordicRegionInfo = parse_nordic_region_info(reg_resp)
        if region.total_regions == 0 or region.region_type not in (2, 3):
            raise ProtocolError(
                f"Invalid Nordic flash region info: total={region.total_regions}, "
                f"id={region.region_id}, type={region.region_type}"
            )

        crc = 0xFFFF
        total = len(clean_lines)
        for idx, line in enumerate(clean_lines, start=1):
            req, crc_buf = cmd_program_nordic_hex_line(region.region_id, line)
            crc, _ = crc16_razer(crc_buf, initial=crc)
            resp = self.client.exchange(req, max_poll_retries=5, poll_delay_s=0.002)
            # FWUpdaterDLL/FormFWUStep1 verifies args returned DataLen/ack byte resp[5] == 0
            if resp[5] != 0:
                raise ProtocolError(
                    f"Nordic flash write rejected at line {idx}/{total} (resp[5]={resp[5]})"
                )
            if progress_cb:
                progress_cb("nordic_program", idx, total)

        crc_resp = self.client.exchange(
            cmd_verify_nordic_crc(region.region_id, crc),
            max_poll_retries=5,
            poll_delay_s=0.002,
        )
        if crc_resp[5] != 0:
            raise ProtocolError(f"Nordic flash CRC verification failed (resp[5]={crc_resp[5]})")

        if progress_cb:
            progress_cb("nordic_exit_bl", 0, 1)
        self.client.exchange(cmd_exit_nordic_bootloader(), max_poll_retries=5, poll_delay_s=0.01)
        self._sleep(2.0)
        return True
