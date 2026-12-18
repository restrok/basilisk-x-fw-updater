"""Real-time 2.4 GHz HyperSpeed debug, telemetry, and micro-cut diagnostic engine."""

from __future__ import annotations

import ctypes
import ctypes.wintypes as wt
import json
import math
import platform
import subprocess
import threading
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Tuple

from .hid_transport import RazerDongleClient
from .protocol import (
    DONGLE_NORMAL_PID,
    RAZER_VID,
    ProtocolError,
    cmd_get_battery,
    cmd_get_device_mode,
    cmd_get_dpi,
    cmd_get_idle_time,
    cmd_get_legacy_fw_version,
    cmd_get_nxp_fw_version,
    cmd_get_polling_rate,
    cmd_get_serial,
    compare_versions,
    parse_battery,
    parse_dpi,
    parse_idle_time,
    parse_nordic_fw_version,
    parse_nxp_fw_version,
    parse_polling_rate,
    parse_serial,
    parse_wireless_mouse_fw_version,
)


@dataclass
class DongleTelemetrySnapshot:
    timestamp: float
    nxp_version: str
    nordic_version: str
    wireless_mouse_version: Optional[str]
    serial: Optional[str]
    polling_rate_hz: int
    polling_rate_raw: int
    battery_pct: Optional[float]
    battery_raw: Optional[int]
    idle_time_s: Optional[int]
    dpi_x: Optional[int]
    dpi_y: Optional[int]
    device_mode: Optional[Tuple[int, int]]
    usb_rtt_ms: float
    rf_rtt_ms: Optional[float]


@dataclass
class HostAuditFinding:
    severity: str  # "CRITICAL", "WARNING", "INFO"
    category: str
    summary: str
    recommendation: str


@dataclass
class HostEnvironmentAudit:
    platform: str
    dongle_parent_id: Optional[str] = None
    dongle_location: Optional[str] = None
    usb_selective_suspend_ac: Optional[bool] = None
    usb_selective_suspend_dc: Optional[bool] = None
    power_off_enabled_devices: List[str] = field(default_factory=list)
    notable_processes: List[str] = field(default_factory=list)
    findings: List[HostAuditFinding] = field(default_factory=list)


@dataclass
class HeartbeatSample:
    ts: float
    usb_ok: bool
    usb_rtt_ms: float
    rf_ok: bool
    rf_rtt_ms: float
    battery_pct: Optional[float]
    error: Optional[str] = None


@dataclass
class MicroCutEvent:
    ts: float
    elapsed_s: float
    gap_ms: float
    expected_ms: float
    classification: str
    usb_rtt_ms: Optional[float]
    rf_rtt_ms: Optional[float]
    battery_pct: Optional[float]
    detail: str


@dataclass
class MonitorSummary:
    duration_s: float
    total_packets: int
    motion_packets: int
    configured_polling_hz: int
    observed_polling_hz: float
    interval_p50_ms: float
    interval_p95_ms: float
    interval_p99_ms: float
    interval_max_ms: float
    microcut_threshold_ms: float
    microcut_count: int
    usb_polls: int
    usb_errors: int
    usb_rtt_avg_ms: float
    usb_rtt_max_ms: float
    rf_errors: int
    rf_rtt_avg_ms: float
    microcuts: List[MicroCutEvent] = field(default_factory=list)


def read_dongle_telemetry(client: RazerDongleClient) -> DongleTelemetrySnapshot:
    """Collect a full live telemetry snapshot from the 2.4 GHz HyperSpeed dongle."""
    now = time.time()
    t0 = time.perf_counter()
    resp_93 = client.exchange(cmd_get_nxp_fw_version(), max_poll_retries=5, poll_delay_s=0.01)
    usb_rtt_ms = (time.perf_counter() - t0) * 1000.0
    nxp_ver = parse_nxp_fw_version(resp_93)
    nordic_ver = parse_nordic_fw_version(resp_93)

    wireless_ver: Optional[str] = None
    try:
        resp_87 = client.exchange(cmd_get_legacy_fw_version(), max_poll_retries=5, poll_delay_s=0.01)
        w = parse_wireless_mouse_fw_version(resp_87)
        if w != "0.00.00":
            wireless_ver = w
        if nordic_ver == "0.00.00":
            fallback = parse_nordic_fw_version(resp_87)
            if fallback != "0.00.00":
                nordic_ver = fallback
    except ProtocolError:
        pass

    serial: Optional[str] = None
    try:
        serial = parse_serial(client.exchange(cmd_get_serial(), max_poll_retries=5, poll_delay_s=0.01))
    except ProtocolError:
        pass

    poll_hz, poll_raw = 0, 0
    try:
        poll_hz, poll_raw = parse_polling_rate(
            client.exchange(cmd_get_polling_rate(), max_poll_retries=5, poll_delay_s=0.01)
        )
    except ProtocolError:
        pass

    battery_pct: Optional[float] = None
    battery_raw: Optional[int] = None
    rf_rtt_ms: Optional[float] = None
    try:
        t1 = time.perf_counter()
        resp_batt = client.exchange(cmd_get_battery(), max_poll_retries=5, poll_delay_s=0.01)
        rf_rtt_ms = (time.perf_counter() - t1) * 1000.0
        battery_pct, battery_raw = parse_battery(resp_batt)
    except ProtocolError:
        pass

    idle_time_s: Optional[int] = None
    try:
        idle_time_s = parse_idle_time(
            client.exchange(cmd_get_idle_time(), max_poll_retries=5, poll_delay_s=0.01)
        )
    except ProtocolError:
        pass

    dpi_x: Optional[int] = None
    dpi_y: Optional[int] = None
    try:
        dpi_x, dpi_y = parse_dpi(client.exchange(cmd_get_dpi(), max_poll_retries=5, poll_delay_s=0.01))
    except ProtocolError:
        pass

    dev_mode: Optional[Tuple[int, int]] = None
    try:
        r_mode = client.exchange(cmd_get_device_mode(), max_poll_retries=5, poll_delay_s=0.01)
        dev_mode = (r_mode[8], r_mode[9])
    except ProtocolError:
        pass

    return DongleTelemetrySnapshot(
        timestamp=now,
        nxp_version=nxp_ver,
        nordic_version=nordic_ver,
        wireless_mouse_version=wireless_ver,
        serial=serial,
        polling_rate_hz=poll_hz,
        polling_rate_raw=poll_raw,
        battery_pct=battery_pct,
        battery_raw=battery_raw,
        idle_time_s=idle_time_s,
        dpi_x=dpi_x,
        dpi_y=dpi_y,
        device_mode=dev_mode,
        usb_rtt_ms=round(usb_rtt_ms, 2),
        rf_rtt_ms=round(rf_rtt_ms, 2) if rf_rtt_ms is not None else None,
    )


def _run_ps(script: str, timeout: float = 8.0) -> str:
    try:
        res = subprocess.run(
            ["powershell", "-NoProfile", "-Command", script],
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
        return res.stdout.strip()
    except Exception:
        return ""


def audit_host_environment(
    snapshot: Optional[DongleTelemetrySnapshot] = None,
    target_version: str = "1.02.00",
) -> HostEnvironmentAudit:
    """Inspect OS USB topology, power settings, and telemetry for 2.4 GHz stutter causes."""
    audit = HostEnvironmentAudit(platform=platform.system())

    if snapshot is not None:
        if snapshot.wireless_mouse_version and compare_versions(
            snapshot.wireless_mouse_version, target_version
        ) < 0:
            audit.findings.append(
                HostAuditFinding(
                    severity="CRITICAL",
                    category="firmware_mismatch",
                    summary=(
                        f"Mouse wireless FW ({snapshot.wireless_mouse_version}) is behind "
                        f"Dongle FW (NXP {snapshot.nxp_version} / Nordic {snapshot.nordic_version})."
                    ),
                    recommendation=(
                        "Update the mouse firmware over BLE DFU to 1.02.00 "
                        "('basiliskx-fwu update-mouse')."
                    ),
                )
            )
        if snapshot.polling_rate_hz == 125:
            audit.findings.append(
                HostAuditFinding(
                    severity="WARNING",
                    category="polling_rate",
                    summary="Mouse polling rate is set to 125 Hz (8 ms interval), which feels stuttery.",
                    recommendation=(
                        "Consider setting polling rate to 500 Hz or 1000 Hz "
                        "('basiliskx-fwu config --polling-rate 1000')."
                    ),
                )
            )
        if snapshot.battery_pct is not None and snapshot.battery_pct < 20.0:
            audit.findings.append(
                HostAuditFinding(
                    severity="WARNING",
                    category="battery",
                    summary=f"Mouse battery is low ({snapshot.battery_pct:.1f}%).",
                    recommendation="Replace AA battery; low voltage on AA cells causes 2.4 GHz RF brownouts.",
                )
            )

    if platform.system() != "Windows":
        return audit

    ps_script = r"""
$out = @{}
$comp = Get-PnpDevice -InstanceId 'USB\VID_1532&PID_0083\*' -ErrorAction SilentlyContinue | Select-Object -First 1
if ($comp) {
    $out['parent'] = (Get-PnpDeviceProperty -InstanceId $comp.InstanceId -KeyName 'DEVPKEY_Device_Parent' -ErrorAction SilentlyContinue).Data
    $out['location'] = (Get-PnpDeviceProperty -InstanceId $comp.InstanceId -KeyName 'DEVPKEY_Device_LocationInfo' -ErrorAction SilentlyContinue).Data
}
$pwr = Get-CimInstance -Namespace root\wmi -ClassName MSPower_DeviceEnable -ErrorAction SilentlyContinue |
    Where-Object { $_.Enable -eq $true -and ($_.InstanceName -match '1532|0083|ROOT_HUB') } |
    Select-Object -ExpandProperty InstanceName
$out['power_off'] = @($pwr)
$procs = Get-Process -ErrorAction SilentlyContinue |
    Where-Object { $_.ProcessName -match 'razer|synapse|gameinput' } |
    Select-Object -ExpandProperty ProcessName -Unique
$out['procs'] = @($procs)
$pq = (powercfg /q SCHEME_CURRENT 2a737441-1930-4402-8d77-b2bebba308a3 48e6b7a6-50f5-4782-a5d4-53bb8f07e226) -join "`n"
$out['powercfg'] = $pq
$out | ConvertTo-Json -Compress
"""
    raw = _run_ps(ps_script)
    if raw:
        try:
            data = json.loads(raw)
            audit.dongle_parent_id = data.get("parent")
            audit.dongle_location = data.get("location")
            audit.power_off_enabled_devices = [
                str(x) for x in (data.get("power_off") or []) if x
            ]
            audit.notable_processes = [str(x) for x in (data.get("procs") or []) if x]
            pq_text = str(data.get("powercfg") or "")
            hex_vals = [
                line.split(":")[-1].strip()
                for line in pq_text.splitlines()
                if "0x0000000" in line
            ]
            if len(hex_vals) >= 2:
                audit.usb_selective_suspend_ac = hex_vals[-2].endswith("1")
                audit.usb_selective_suspend_dc = hex_vals[-1].endswith("1")
        except Exception:
            pass

    if audit.dongle_parent_id and "ROOT_HUB" not in audit.dongle_parent_id.upper():
        audit.findings.append(
            HostAuditFinding(
                severity="WARNING",
                category="usb_hub_rf_interference",
                summary=f"2.4 GHz dongle is attached through an intermediate USB hub ({audit.dongle_parent_id}).",
                recommendation=(
                    "USB 3.x hubs radiate broadband 2.4 GHz RF noise and add hub-suspend latency. "
                    "Plug the dongle into a direct rear USB 2.0 port or a short USB 2.0 extension cable "
                    "away from USB 3.0 ports/drives."
                ),
            )
        )

    if audit.usb_selective_suspend_ac or audit.power_off_enabled_devices:
        audit.findings.append(
            HostAuditFinding(
                severity="WARNING",
                category="usb_power_management",
                summary=(
                    f"USB Selective Suspend is enabled (AC={audit.usb_selective_suspend_ac}) and "
                    f"{len(audit.power_off_enabled_devices)} Razer/USB root hub device(s) allow power-off."
                ),
                recommendation=(
                    "Disable 'USB selective suspend setting' in Windows Power Plan and uncheck "
                    "'Allow the computer to turn off this device to save power' on the Razer dongle/hub."
                ),
            )
        )

    if any("gameinput" in p.lower() for p in audit.notable_processes):
        audit.findings.append(
            HostAuditFinding(
                severity="INFO",
                category="windows_input_service",
                summary="GameInputRedistService / GameInputRawInputProxy is active.",
                recommendation=(
                    "If micro-cuts persist after updating mouse FW and moving off the USB 3.x hub, "
                    "test with duplicate/older Microsoft GameInput installations removed."
                ),
            )
        )

    return audit


def _percentile(sorted_vals: List[float], p: float) -> float:
    if not sorted_vals:
        return 0.0
    k = (len(sorted_vals) - 1) * (p / 100.0)
    f = math.floor(k)
    c = math.ceil(k)
    if f == c:
        return sorted_vals[int(k)]
    return sorted_vals[f] + (sorted_vals[c] - sorted_vals[f]) * (k - f)


def classify_microcut(
    event_ts: float,
    heartbeats: List[HeartbeatSample],
    window_s: float = 0.85,
) -> Tuple[str, Optional[float], Optional[float], Optional[float], str]:
    """Correlate a Raw Input packet gap against concurrent USB/RF dongle heartbeats."""
    nearby = [hb for hb in heartbeats if abs(hb.ts - event_ts) <= window_s]
    if not nearby:
        return ("UNKNOWN", None, None, None, "No concurrent dongle heartbeat sample in window")

    # Sort closest first
    nearby.sort(key=lambda hb: abs(hb.ts - event_ts))
    closest = nearby[0]
    usb_err = any(not hb.usb_ok for hb in nearby)
    usb_slow = max(hb.usb_rtt_ms for hb in nearby)
    rf_err = any(not hb.rf_ok for hb in nearby)
    batt_zero = any(hb.battery_pct is not None and hb.battery_pct == 0.0 for hb in nearby)

    if usb_err or usb_slow > 40.0:
        return (
            "USB_STALL",
            round(usb_slow, 2),
            round(closest.rf_rtt_ms, 2),
            closest.battery_pct,
            "Dongle USB HID control path stalled or errored (USB hub / xHCI / Selective Suspend)",
        )
    if rf_err or batt_zero:
        return (
            "RF_LINK_DROP",
            round(closest.usb_rtt_ms, 2),
            round(closest.rf_rtt_ms, 2),
            closest.battery_pct,
            "USB dongle stayed healthy, but RF query to mouse failed/dropped (2.4 GHz link loss)",
        )
    return (
        "RF_PACKET_GAP",
        round(closest.usb_rtt_ms, 2),
        round(closest.rf_rtt_ms, 2),
        closest.battery_pct,
        "USB dongle healthy (<40ms); transient 2.4 GHz RF interference, mouse FW stall, or sensor pause",
    )


# ---------------------------------------------------------------------------
# Windows Raw Input Mouse Packet Sniffer (VID_1532&PID_0083)
# ---------------------------------------------------------------------------

if platform.system() == "Windows":
    _user32 = ctypes.windll.user32
    _kernel32 = ctypes.windll.kernel32

    WM_INPUT = 0x00FF
    WM_QUIT = 0x0012
    RIM_TYPEMOUSE = 0
    RID_INPUT = 0x10000003
    RIDI_DEVICENAME = 0x20000007
    RIDEV_INPUTSINK = 0x00000100
    HWND_MESSAGE = ctypes.c_void_p(-3)

    LRESULT = ctypes.c_ssize_t
    WPARAM = ctypes.c_size_t
    LPARAM = ctypes.c_ssize_t
    WNDPROC = ctypes.WINFUNCTYPE(LRESULT, wt.HWND, wt.UINT, WPARAM, LPARAM)

    class _WNDCLASSEXW(ctypes.Structure):
        _fields_ = [
            ("cbSize", wt.UINT),
            ("style", wt.UINT),
            ("lpfnWndProc", WNDPROC),
            ("cbClsExtra", ctypes.c_int),
            ("cbWndExtra", ctypes.c_int),
            ("hInstance", wt.HINSTANCE),
            ("hIcon", wt.HICON),
            ("hCursor", wt.HANDLE),
            ("hbrBackground", wt.HBRUSH),
            ("lpszMenuName", wt.LPCWSTR),
            ("lpszClassName", wt.LPCWSTR),
            ("hIconSm", wt.HICON),
        ]

    class _RAWINPUTDEVICE(ctypes.Structure):
        _fields_ = [
            ("usUsagePage", wt.USHORT),
            ("usUsage", wt.USHORT),
            ("dwFlags", wt.DWORD),
            ("hwndTarget", wt.HWND),
        ]

    class _RAWINPUTHEADER(ctypes.Structure):
        _fields_ = [
            ("dwType", wt.DWORD),
            ("dwSize", wt.DWORD),
            ("hDevice", wt.HANDLE),
            ("wParam", WPARAM),
        ]

    class _RAWMOUSE(ctypes.Structure):
        _fields_ = [
            ("usFlags", wt.USHORT),
            ("ulButtons", wt.ULONG),
            ("ulRawButtons", wt.ULONG),
            ("lLastX", wt.LONG),
            ("lLastY", wt.LONG),
            ("ulExtraInformation", wt.ULONG),
        ]

    class _RAWINPUT(ctypes.Structure):
        _fields_ = [
            ("header", _RAWINPUTHEADER),
            ("mouse", _RAWMOUSE),
        ]

    _user32.DefWindowProcW.argtypes = [wt.HWND, wt.UINT, WPARAM, LPARAM]
    _user32.DefWindowProcW.restype = LRESULT
    _user32.RegisterClassExW.argtypes = [ctypes.POINTER(_WNDCLASSEXW)]
    _user32.RegisterClassExW.restype = wt.ATOM
    _user32.CreateWindowExW.argtypes = [
        wt.DWORD, wt.LPCWSTR, wt.LPCWSTR, wt.DWORD,
        ctypes.c_int, ctypes.c_int, ctypes.c_int, ctypes.c_int,
        wt.HWND, wt.HMENU, wt.HINSTANCE, wt.LPVOID,
    ]
    _user32.CreateWindowExW.restype = wt.HWND
    _user32.DestroyWindow.argtypes = [wt.HWND]
    _user32.UnregisterClassW.argtypes = [wt.LPCWSTR, wt.HINSTANCE]
    _user32.RegisterRawInputDevices.argtypes = [ctypes.POINTER(_RAWINPUTDEVICE), wt.UINT, wt.UINT]
    _user32.RegisterRawInputDevices.restype = wt.BOOL
    _user32.GetRawInputData.argtypes = [
        wt.HANDLE, wt.UINT, ctypes.c_void_p, ctypes.POINTER(wt.UINT), wt.UINT
    ]
    _user32.GetRawInputData.restype = wt.UINT
    _user32.GetRawInputDeviceInfoW.argtypes = [
        wt.HANDLE, wt.UINT, ctypes.c_void_p, ctypes.POINTER(wt.UINT)
    ]
    _user32.GetRawInputDeviceInfoW.restype = wt.UINT
    _user32.PeekMessageW.argtypes = [ctypes.POINTER(wt.MSG), wt.HWND, wt.UINT, wt.UINT, wt.UINT]
    _user32.PeekMessageW.restype = wt.BOOL
    _user32.TranslateMessage.argtypes = [ctypes.POINTER(wt.MSG)]
    _user32.DispatchMessageW.argtypes = [ctypes.POINTER(wt.MSG)]
    _kernel32.GetModuleHandleW.argtypes = [wt.LPCWSTR]
    _kernel32.GetModuleHandleW.restype = wt.HMODULE


def run_live_microcut_monitor(
    *,
    duration_s: float = 20.0,
    dropout_threshold_ms: Optional[float] = None,
    max_gap_ms: float = 1500.0,
    heartbeat_interval_s: float = 0.5,
    on_event: Optional[Callable[[MicroCutEvent], None]] = None,
    on_status: Optional[Callable[[str], None]] = None,
    json_log_path: Optional[Path] = None,
) -> Tuple[DongleTelemetrySnapshot, HostEnvironmentAudit, MonitorSummary]:
    """Run live 2.4 GHz Raw Input packet timing + USB/RF dongle heartbeat correlation."""
    if platform.system() != "Windows":
        raise RuntimeError(
            "Live Raw Input packet sniffing is currently implemented for Windows. "
            "Use '--snapshot' for cross-platform HID dongle telemetry."
        )

    with RazerDongleClient() as client:
        client.open(RAZER_VID, DONGLE_NORMAL_PID)
        snapshot = read_dongle_telemetry(client)
        audit = audit_host_environment(snapshot)

        expected_ms = (
            1000.0 / snapshot.polling_rate_hz if snapshot.polling_rate_hz > 0 else 8.0
        )
        threshold_ms = (
            dropout_threshold_ms
            if dropout_threshold_ms is not None
            else max(25.0, round(expected_ms * 3.5, 1))
        )

        stop_event = threading.Event()
        hb_lock = threading.Lock()
        heartbeats: List[HeartbeatSample] = []

        def heartbeat_worker() -> None:
            poll_idx = 0
            while not stop_event.is_set():
                ts = time.time()
                usb_ok = False
                rf_ok = True
                usb_rtt = 0.0
                rf_rtt = 0.0
                batt: Optional[float] = None
                err_msg: Optional[str] = None
                try:
                    t0 = time.perf_counter()
                    client.exchange(cmd_get_nxp_fw_version(), max_poll_retries=4, poll_delay_s=0.005, outer_retries=1)
                    usb_rtt = (time.perf_counter() - t0) * 1000.0
                    usb_ok = True
                except Exception as exc:
                    err_msg = f"USB: {exc}"
                # Query RF battery only every ~5s so we never add RF control jitter during motion
                if usb_ok and (poll_idx % 10 == 0):
                    rf_ok = False
                    try:
                        t1 = time.perf_counter()
                        r_b = client.exchange(cmd_get_battery(), max_poll_retries=4, poll_delay_s=0.005, outer_retries=1)
                        rf_rtt = (time.perf_counter() - t1) * 1000.0
                        batt, _ = parse_battery(r_b)
                        rf_ok = True
                    except Exception as exc:
                        err_msg = f"RF: {exc}"
                poll_idx += 1
                with hb_lock:
                    heartbeats.append(
                        HeartbeatSample(
                            ts=ts,
                            usb_ok=usb_ok,
                            usb_rtt_ms=usb_rtt,
                            rf_ok=rf_ok,
                            rf_rtt_ms=rf_rtt,
                            battery_pct=batt,
                            error=err_msg,
                        )
                    )
                stop_event.wait(heartbeat_interval_s)

        hb_thread = threading.Thread(target=heartbeat_worker, daemon=True)
        hb_thread.start()

        # Raw Input state
        device_match_cache: Dict[int, bool] = {}
        start_mono = time.perf_counter()
        last_motion_ns: Optional[int] = None
        consecutive_motion = 0
        total_packets = 0
        motion_packets = 0
        intervals_ms: List[float] = []
        microcuts: List[MicroCutEvent] = []

        def is_target_dongle(hdevice: int) -> bool:
            if hdevice in device_match_cache:
                return device_match_cache[hdevice]
            size = wt.UINT(0)
            _user32.GetRawInputDeviceInfoW(hdevice, RIDI_DEVICENAME, None, ctypes.byref(size))
            if size.value == 0:
                device_match_cache[hdevice] = False
                return False
            buf = ctypes.create_unicode_buffer(size.value + 1)
            res = _user32.GetRawInputDeviceInfoW(hdevice, RIDI_DEVICENAME, buf, ctypes.byref(size))
            name = buf.value.upper() if res != 0xFFFFFFFF else ""
            matched = ("VID_1532" in name) and ("PID_0083" in name)
            device_match_cache[hdevice] = matched
            return matched

        def wnd_proc(hwnd: int, msg: int, wparam: int, lparam: int) -> int:
            nonlocal last_motion_ns, consecutive_motion, total_packets, motion_packets
            if msg == WM_INPUT:
                now_ns = time.perf_counter_ns()
                raw_obj = _RAWINPUT()
                sz = wt.UINT(ctypes.sizeof(raw_obj))
                hdr_sz = ctypes.sizeof(_RAWINPUTHEADER)
                got = _user32.GetRawInputData(
                    ctypes.c_void_p(lparam), RID_INPUT, ctypes.byref(raw_obj), ctypes.byref(sz), hdr_sz
                )
                if got != 0xFFFFFFFF and raw_obj.header.dwType == RIM_TYPEMOUSE:
                    hdev = int(raw_obj.header.hDevice or 0)
                    if is_target_dongle(hdev):
                        total_packets += 1
                        dx = raw_obj.mouse.lLastX
                        dy = raw_obj.mouse.lLastY
                        if dx != 0 or dy != 0:
                            motion_packets += 1
                            if last_motion_ns is not None:
                                dt_ms = (now_ns - last_motion_ns) / 1_000_000.0
                                if dt_ms <= max_gap_ms:
                                    intervals_ms.append(dt_ms)
                                    if dt_ms >= threshold_ms and consecutive_motion >= 3:
                                        ev_ts = time.time()
                                        with hb_lock:
                                            hbs_copy = list(heartbeats[-12:])
                                        cls, u_rtt, r_rtt, batt, detail = classify_microcut(
                                            ev_ts, hbs_copy
                                        )
                                        ev = MicroCutEvent(
                                            ts=ev_ts,
                                            elapsed_s=round(time.perf_counter() - start_mono, 2),
                                            gap_ms=round(dt_ms, 2),
                                            expected_ms=round(expected_ms, 2),
                                            classification=cls,
                                            usb_rtt_ms=u_rtt,
                                            rf_rtt_ms=r_rtt,
                                            battery_pct=batt,
                                            detail=detail,
                                        )
                                        microcuts.append(ev)
                                        if on_event:
                                            on_event(ev)
                                else:
                                    consecutive_motion = 0
                            last_motion_ns = now_ns
                            consecutive_motion += 1
            return _user32.DefWindowProcW(hwnd, msg, wparam, lparam)

        wnd_proc_ref = WNDPROC(wnd_proc)
        hinst = _kernel32.GetModuleHandleW(None)
        cls_name = f"BasiliskXDebugWnd_{threading.get_ident()}_{int(time.time() * 1000)}"
        wc = _WNDCLASSEXW()
        wc.cbSize = ctypes.sizeof(_WNDCLASSEXW)
        wc.lpfnWndProc = wnd_proc_ref
        wc.hInstance = hinst
        wc.lpszClassName = cls_name
        atom = _user32.RegisterClassExW(ctypes.byref(wc))
        if not atom:
            stop_event.set()
            raise RuntimeError("Failed to register Win32 Raw Input listener window class")

        hwnd = _user32.CreateWindowExW(
            0, cls_name, cls_name, 0, 0, 0, 0, 0, HWND_MESSAGE, None, hinst, None
        )
        if not hwnd:
            _user32.UnregisterClassW(cls_name, hinst)
            stop_event.set()
            raise RuntimeError("Failed to create Win32 message-only window")

        rid = _RAWINPUTDEVICE(0x01, 0x02, RIDEV_INPUTSINK, hwnd)
        if not _user32.RegisterRawInputDevices(ctypes.byref(rid), 1, ctypes.sizeof(rid)):
            _user32.DestroyWindow(hwnd)
            _user32.UnregisterClassW(cls_name, hinst)
            stop_event.set()
            raise RuntimeError("Failed to register Win32 Raw Input mouse device")

        if on_status:
            on_status(
                f"Listening to 2.4 GHz dongle packets (threshold >= {threshold_ms:.1f} ms) "
                f"for {duration_s:.0f}s... Move the mouse continuously to test for micro-cuts!"
            )

        msg = wt.MSG()
        deadline = start_mono + duration_s
        try:
            while time.perf_counter() < deadline:
                while _user32.PeekMessageW(ctypes.byref(msg), hwnd, 0, 0, 1):
                    _user32.TranslateMessage(ctypes.byref(msg))
                    _user32.DispatchMessageW(ctypes.byref(msg))
                time.sleep(0.002)
        except KeyboardInterrupt:
            pass
        finally:
            stop_event.set()
            hb_thread.join(timeout=2.0)
            _user32.DestroyWindow(hwnd)
            _user32.UnregisterClassW(cls_name, hinst)

        elapsed_total = round(time.perf_counter() - start_mono, 2)
        sorted_iv = sorted(intervals_ms)
        p50 = _percentile(sorted_iv, 50)
        p95 = _percentile(sorted_iv, 95)
        p99 = _percentile(sorted_iv, 99)
        imax = sorted_iv[-1] if sorted_iv else 0.0
        obs_hz = round(1000.0 / p50, 1) if p50 > 0 else 0.0

        with hb_lock:
            hbs = list(heartbeats)
        usb_ok_rtts = [h.usb_rtt_ms for h in hbs if h.usb_ok]
        rf_ok_rtts = [h.rf_rtt_ms for h in hbs if h.rf_ok and h.rf_rtt_ms > 0]

        summary = MonitorSummary(
            duration_s=elapsed_total,
            total_packets=total_packets,
            motion_packets=motion_packets,
            configured_polling_hz=snapshot.polling_rate_hz,
            observed_polling_hz=obs_hz,
            interval_p50_ms=round(p50, 2),
            interval_p95_ms=round(p95, 2),
            interval_p99_ms=round(p99, 2),
            interval_max_ms=round(imax, 2),
            microcut_threshold_ms=round(threshold_ms, 1),
            microcut_count=len(microcuts),
            usb_polls=len(hbs),
            usb_errors=sum(1 for h in hbs if not h.usb_ok),
            usb_rtt_avg_ms=round(sum(usb_ok_rtts) / len(usb_ok_rtts), 2) if usb_ok_rtts else 0.0,
            usb_rtt_max_ms=round(max(usb_ok_rtts), 2) if usb_ok_rtts else 0.0,
            rf_errors=sum(1 for h in hbs if h.usb_ok and not h.rf_ok),
            rf_rtt_avg_ms=round(sum(rf_ok_rtts) / len(rf_ok_rtts), 2) if rf_ok_rtts else 0.0,
            microcuts=microcuts,
        )

        if json_log_path is not None:
            payload: Dict[str, Any] = {
                "snapshot": asdict(snapshot),
                "host_audit": asdict(audit),
                "summary": asdict(summary),
            }
            json_log_path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")

        return snapshot, audit, summary
