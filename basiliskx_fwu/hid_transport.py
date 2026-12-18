"""Cross-platform USB HID Feature Report transport and Dongle updater logic."""

from __future__ import annotations

import ctypes
import sys
import time
from collections.abc import Callable, Iterable, Sequence
from dataclasses import dataclass
from typing import Any, Protocol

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
    def enumerate(self, vendor_id: int, product_id: int) -> list[HidDeviceInfo]: ...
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

    def enumerate(self, vendor_id: int, product_id: int) -> list[HidDeviceInfo]:
        raw_list = self._hid.enumerate(vendor_id, product_id)
        out: list[HidDeviceInfo] = []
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


class MacOSIOKitBackend:
    """Zero-dependency macOS backend via IOKit ``IOUSBDeviceInterface::DeviceRequest``.

    Avoids macOS TCC Input Monitoring blocks that affect ``IOHIDDeviceOpen`` on
    mouse HID interfaces when sending 90-byte Razer Feature Reports.
    """

    class _CFUUIDBytes(ctypes.Structure):
        _fields_ = [("bytes", ctypes.c_uint8 * 16)]

    class _IOUSBDevRequest(ctypes.Structure):
        _fields_ = [
            ("bmRequestType", ctypes.c_uint8),
            ("bRequest", ctypes.c_uint8),
            ("wValue", ctypes.c_uint16),
            ("wIndex", ctypes.c_uint16),
            ("wLength", ctypes.c_uint16),
            ("pData", ctypes.c_void_p),
            ("wLenDone", ctypes.c_uint32),
        ]

    def __init__(self) -> None:
        if sys.platform != "darwin":
            raise RuntimeError("MacOSIOKitBackend is only supported on macOS")
        self._cf = ctypes.CDLL("/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation")
        self._iokit = ctypes.CDLL("/System/Library/Frameworks/IOKit.framework/IOKit")
        self._setup_bindings()

    def _setup_bindings(self) -> None:
        cf, iokit = self._cf, self._iokit
        c_vp, c_u32, c_i32, c_cp, c_l = (
            ctypes.c_void_p,
            ctypes.c_uint32,
            ctypes.c_int32,
            ctypes.c_char_p,
            ctypes.c_long,
        )
        cf.CFRelease.argtypes = [c_vp]
        cf.CFRelease.restype = None
        cf.CFStringCreateWithCString.argtypes = [c_vp, c_cp, c_u32]
        cf.CFStringCreateWithCString.restype = c_vp
        cf.CFStringGetCString.argtypes = [c_vp, c_cp, c_l, c_u32]
        cf.CFStringGetCString.restype = ctypes.c_bool
        cf.CFNumberGetValue.argtypes = [c_vp, c_l, c_vp]
        cf.CFNumberGetValue.restype = ctypes.c_bool
        cf.CFUUIDGetConstantUUIDWithBytes.argtypes = [c_vp] + [ctypes.c_uint8] * 16
        cf.CFUUIDGetConstantUUIDWithBytes.restype = c_vp
        cf.CFUUIDGetUUIDBytes.argtypes = [c_vp]
        cf.CFUUIDGetUUIDBytes.restype = self._CFUUIDBytes

        iokit.IOServiceMatching.argtypes = [c_cp]
        iokit.IOServiceMatching.restype = c_vp
        iokit.IOServiceGetMatchingServices.argtypes = [c_u32, c_vp, ctypes.POINTER(c_u32)]
        iokit.IOServiceGetMatchingServices.restype = c_i32
        iokit.IOIteratorNext.argtypes = [c_u32]
        iokit.IOIteratorNext.restype = c_u32
        iokit.IOObjectRelease.argtypes = [c_u32]
        iokit.IOObjectRelease.restype = c_i32
        iokit.IORegistryEntryCreateCFProperty.argtypes = [c_u32, c_vp, c_vp, c_u32]
        iokit.IORegistryEntryCreateCFProperty.restype = c_vp
        iokit.IOCreatePlugInInterfaceForService.argtypes = [
            c_u32,
            c_vp,
            c_vp,
            ctypes.POINTER(c_vp),
            ctypes.POINTER(c_i32),
        ]
        iokit.IOCreatePlugInInterfaceForService.restype = c_i32

    def _cfstr(self, s: str) -> ctypes.c_void_p:
        return self._cf.CFStringCreateWithCString(None, s.encode("utf-8"), 0x08000100)

    def _get_reg_int(self, service: int, key: str) -> int | None:
        k = self._cfstr(key)
        val = self._iokit.IORegistryEntryCreateCFProperty(service, k, None, 0)
        self._cf.CFRelease(k)
        if not val:
            return None
        out = ctypes.c_int32(0)
        ok = self._cf.CFNumberGetValue(val, 3, ctypes.byref(out))
        self._cf.CFRelease(val)
        return int(out.value) if ok else None

    def _get_reg_str(self, service: int, key: str) -> str:
        k = self._cfstr(key)
        val = self._iokit.IORegistryEntryCreateCFProperty(service, k, None, 0)
        self._cf.CFRelease(k)
        if not val:
            return ""
        buf = ctypes.create_string_buffer(256)
        ok = self._cf.CFStringGetCString(val, buf, 256, 0x08000100)
        self._cf.CFRelease(val)
        return buf.value.decode("utf-8", errors="replace") if ok else ""

    def _matching_services(self, vendor_id: int, product_id: int) -> list[tuple[int, str]]:
        match = self._iokit.IOServiceMatching(b"IOUSBDevice")
        iterator = ctypes.c_uint32(0)
        kr = self._iokit.IOServiceGetMatchingServices(0, match, ctypes.byref(iterator))
        if kr != 0:
            raise OSError(f"IOServiceGetMatchingServices failed: 0x{kr & 0xFFFFFFFF:08x}")
        found: list[tuple[int, str]] = []
        try:
            while True:
                svc = int(self._iokit.IOIteratorNext(iterator))
                if not svc:
                    break
                vid = self._get_reg_int(svc, "idVendor")
                pid = self._get_reg_int(svc, "idProduct")
                if vid == vendor_id and pid == product_id:
                    found.append((svc, self._get_reg_str(svc, "USB Product Name")))
                else:
                    self._iokit.IOObjectRelease(svc)
        finally:
            self._iokit.IOObjectRelease(iterator)
        return found

    def enumerate(self, vendor_id: int, product_id: int) -> list[HidDeviceInfo]:
        services = self._matching_services(vendor_id, product_id)
        out: list[HidDeviceInfo] = []
        for idx, (svc, name) in enumerate(services):
            self._iokit.IOObjectRelease(svc)
            out.append(
                HidDeviceInfo(
                    path=f"iokit:{vendor_id:04x}:{product_id:04x}:{idx}",
                    vendor_id=vendor_id,
                    product_id=product_id,
                    interface_number=0,
                    usage_page=0xFF00,
                    usage=0x02,
                    product_string=name,
                )
            )
        return out

    def open_path(self, path: bytes | str) -> HidDeviceHandle:
        path_str = path.decode("utf-8") if isinstance(path, bytes) else path
        parts = path_str.split(":")
        if len(parts) != 4 or parts[0] != "iokit":
            raise OSError(f"Invalid IOKit device path: {path_str}")
        vid, pid, target_idx = int(parts[1], 16), int(parts[2], 16), int(parts[3])
        services = self._matching_services(vid, pid)
        if target_idx >= len(services):
            for svc, _ in services:
                self._iokit.IOObjectRelease(svc)
            raise OSError(f"IOKit device index {target_idx} not found for {vid:04X}:{pid:04X}")
        target_svc = services[target_idx][0]
        for idx, (svc, _) in enumerate(services):
            if idx != target_idx:
                self._iokit.IOObjectRelease(svc)
        return _MacOSIOKitHandle(self, target_svc)


class _MacOSIOKitHandle:
    def __init__(self, backend: MacOSIOKitBackend, service: int) -> None:
        self._b = backend
        self._service = service
        self._dev: ctypes.c_void_p | None = None
        self._opened = False
        self._open()

    @staticmethod
    def _vtable_fn(com_ptr: ctypes.c_void_p, index: int, fn_type: Any) -> Any:
        vtable = ctypes.cast(com_ptr, ctypes.POINTER(ctypes.c_void_p))[0]
        fn_addr = ctypes.cast(vtable, ctypes.POINTER(ctypes.c_void_p))[index]
        return fn_type(fn_addr)

    def _open(self) -> None:
        cf, iokit = self._b._cf, self._b._iokit
        try:
            k_user_client = cf.CFUUIDGetConstantUUIDWithBytes(
                None, 0x9D, 0xC7, 0xB7, 0x80, 0x9E, 0xC0, 0x11, 0xD4, 0xA5, 0x4F, 0x00, 0x0A, 0x27, 0x05, 0x28, 0x61
            )
            k_plugin_id = cf.CFUUIDGetConstantUUIDWithBytes(
                None, 0xC2, 0x44, 0xE8, 0x58, 0x10, 0x9C, 0x11, 0xD4, 0x91, 0xD4, 0x00, 0x50, 0xE4, 0xC6, 0x42, 0x6F
            )
            k_dev_id = cf.CFUUIDGetConstantUUIDWithBytes(
                None, 0x5C, 0x81, 0x87, 0xD0, 0x9E, 0xF3, 0x11, 0xD4, 0x8B, 0x45, 0x00, 0x0A, 0x27, 0x05, 0x28, 0x61
            )
            plugin = ctypes.c_void_p()
            score = ctypes.c_int32(0)
            kr = iokit.IOCreatePlugInInterfaceForService(
                self._service, k_user_client, k_plugin_id, ctypes.byref(plugin), ctypes.byref(score)
            )
            if kr != 0 or not plugin:
                raise OSError(f"IOCreatePlugInInterfaceForService failed: 0x{kr & 0xFFFFFFFF:08x}")

            qi_fn = ctypes.CFUNCTYPE(ctypes.c_int32, ctypes.c_void_p, self._b._CFUUIDBytes, ctypes.POINTER(ctypes.c_void_p))
            rel_fn = ctypes.CFUNCTYPE(ctypes.c_uint32, ctypes.c_void_p)
            dev = ctypes.c_void_p()
            res = self._vtable_fn(plugin, 1, qi_fn)(plugin, cf.CFUUIDGetUUIDBytes(k_dev_id), ctypes.byref(dev))
            self._vtable_fn(plugin, 3, rel_fn)(plugin)
            if res != 0 or not dev:
                raise OSError(f"QueryInterface(IOUSBDeviceInterface) failed: 0x{res & 0xFFFFFFFF:08x}")

            self._dev = dev
            open_fn = ctypes.CFUNCTYPE(ctypes.c_int32, ctypes.c_void_p)
            kr = self._vtable_fn(dev, 8, open_fn)(dev)
            if kr != 0:
                raise OSError(f"USBDeviceOpen failed: 0x{kr & 0xFFFFFFFF:08x}")
            self._opened = True
        except Exception:
            self.close()
            raise

    def _device_request(self, bm_request_type: int, b_request: int, buf: ctypes.Array[ctypes.c_uint8]) -> None:
        req = self._b._IOUSBDevRequest(
            bmRequestType=bm_request_type,
            bRequest=b_request,
            wValue=0x0300,
            wIndex=0x0000,
            wLength=len(buf),
            pData=ctypes.cast(buf, ctypes.c_void_p),
            wLenDone=0,
        )
        req_fn = ctypes.CFUNCTYPE(
            ctypes.c_int32, ctypes.c_void_p, ctypes.POINTER(self._b._IOUSBDevRequest)
        )
        kr = self._vtable_fn(self._dev, 26, req_fn)(self._dev, ctypes.byref(req))  # type: ignore[arg-type]
        if kr != 0:
            raise OSError(f"USB DeviceRequest failed: 0x{kr & 0xFFFFFFFF:08x}")

    def send_feature_report(self, data: bytes) -> int:
        payload = data[1:] if len(data) == RAZER_HID_BUF_LEN and data[0] == REPORT_ID else data
        if len(payload) != RAZER_REPORT_LEN:
            raise ValueError(f"Expected 90-byte Razer report, got {len(payload)}")
        buf = (ctypes.c_uint8 * RAZER_REPORT_LEN)(*payload)
        self._device_request(0x21, 0x09, buf)
        return len(data)

    def get_feature_report(self, report_id: int, max_length: int) -> bytes:
        buf = (ctypes.c_uint8 * RAZER_REPORT_LEN)()
        self._device_request(0xA1, 0x01, buf)
        return bytes([report_id & 0xFF]) + bytes(buf)

    def close(self) -> None:
        rel_fn = ctypes.CFUNCTYPE(ctypes.c_uint32, ctypes.c_void_p)
        close_fn = ctypes.CFUNCTYPE(ctypes.c_int32, ctypes.c_void_p)
        if self._dev is not None:
            if self._opened:
                self._vtable_fn(self._dev, 9, close_fn)(self._dev)
                self._opened = False
            self._vtable_fn(self._dev, 3, rel_fn)(self._dev)
            self._dev = None
        if self._service:
            self._b._iokit.IOObjectRelease(self._service)
            self._service = 0


class RazerDongleClient:
    """Razer 90-byte HID feature-report RPC transport."""

    def __init__(
        self,
        backend: HidBackend | None = None,
        sleep_fn: Callable[[float], None] = time.sleep,
    ) -> None:
        self._backend = backend
        self._explicit_backend = backend is not None
        self._sleep = sleep_fn
        self._handle: HidDeviceHandle | None = None
        self._current_pid: int | None = None

    @property
    def backend(self) -> HidBackend:
        if self._backend is None:
            try:
                self._backend = HidapiBackend()
            except RuntimeError:
                if sys.platform == "darwin":
                    self._backend = MacOSIOKitBackend()
                else:
                    raise
        return self._backend

    def close(self) -> None:
        if self._handle is not None:
            try:
                self._handle.close()
            finally:
                self._handle = None
                self._current_pid = None

    def __enter__(self) -> RazerDongleClient:
        return self

    def __exit__(self, *args: object) -> None:
        self.close()

    def open(self, vendor_id: int = RAZER_VID, product_id: int = DONGLE_NORMAL_PID) -> HidDeviceInfo:
        """Open the Razer HID interface that accepts 90-byte Feature Reports."""
        try:
            return self._open_with_backend(self.backend, vendor_id, product_id)
        except ProtocolError:
            if (
                not self._explicit_backend
                and sys.platform == "darwin"
                and isinstance(self._backend, HidapiBackend)
            ):
                self._backend = MacOSIOKitBackend()
                return self._open_with_backend(self._backend, vendor_id, product_id)
            raise

    def _open_with_backend(
        self,
        backend: HidBackend,
        vendor_id: int,
        product_id: int,
    ) -> HidDeviceInfo:
        self.close()
        candidates = backend.enumerate(vendor_id, product_id)
        if not candidates:
            raise ProtocolError(
                f"No HID device found for {vendor_id:04X}:{product_id:04X}. "
                "Verify the HyperSpeed USB dongle is plugged in (and udev rules on Linux)."
            )

        last_err: Exception | None = None
        probe_cmd = (
            cmd_get_bl_device_pid()
            if product_id == DONGLE_BL_PID
            else cmd_get_nxp_fw_version()
        )
        for info in candidates:
            handle: HidDeviceHandle | None = None
            try:
                handle = backend.open_path(info.path)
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
        last_err: Exception | None = None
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
        last_err: Exception | None = None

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

    def read_versions(self) -> tuple[str, str]:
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

    def read_wireless_mouse_version(self) -> str | None:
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
        progress_cb: ProgressCallback | None = None,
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
        progress_cb: ProgressCallback | None = None,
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
