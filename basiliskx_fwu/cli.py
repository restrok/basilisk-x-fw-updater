"""Cross-platform CLI for updating Razer Basilisk X HyperSpeed Dongle and Mouse firmware."""

from __future__ import annotations

import argparse
import asyncio
import json
import platform
import sys
from pathlib import Path
from typing import Any

from .ble_transport import MouseBleUpdater
from .diagnostics import (
    DongleTelemetrySnapshot,
    HostEnvironmentAudit,
    MicroCutEvent,
    MonitorSummary,
    audit_host_environment,
    read_dongle_telemetry,
    run_live_microcut_monitor,
)
from .hid_transport import DongleUpdater, RazerDongleClient
from .protocol import (
    BUTTON_SLOTS,
    DONGLE_BL_PID,
    DONGLE_NORMAL_PID,
    RAZER_VID,
    ProtocolError,
    cmd_get_button_mapping,
    cmd_get_dpi_stages,
    cmd_get_low_battery_threshold,
    cmd_set_button_mapping,
    cmd_set_dpi,
    cmd_set_dpi_stages,
    cmd_set_idle_time,
    cmd_set_low_battery_threshold,
    cmd_set_polling_rate,
    compare_versions,
    parse_button_mapping,
    parse_dpi_stages,
    parse_low_battery_threshold,
)
from .sfx_extract import extract_firmware_from_exe
from .web import serve_web_ui


def default_firmware_dir() -> Path:
    """Locate ``firmware/`` next to the package or in the current working directory."""
    pkg_root = Path(__file__).resolve().parent.parent / "firmware"
    if (pkg_root / "manifest.json").is_file():
        return pkg_root
    cwd_dir = Path.cwd() / "firmware"
    if (cwd_dir / "manifest.json").is_file():
        return cwd_dir
    return pkg_root


def load_manifest(fw_dir: Path) -> dict[str, Any]:
    manifest_path = fw_dir / "manifest.json"
    if not manifest_path.is_file():
        raise FileNotFoundError(
            f"Firmware manifest not found at {manifest_path}. "
            "Run 'basiliskx-fwu extract-exe <path-to-razer-updater.exe>' first."
        )
    return json.loads(manifest_path.read_text(encoding="utf-8"))


def _print_progress(stage: str, current: int, total: int) -> None:
    pct = int((current * 100) / total) if total > 0 else 100
    sys.stdout.write(f"\r  [{stage}] {current}/{total} ({pct:3d}%)")
    sys.stdout.flush()
    if current >= total:
        sys.stdout.write("\n")


def cmd_info(fw_dir: Path) -> int:
    manifest = load_manifest(fw_dir)
    dongle = manifest["dongle"]
    mouse = manifest["mouse"]
    print(f"Product      : {manifest['product']}")
    print(f"Platform     : {platform.system()} ({platform.machine()})")
    print(f"Firmware dir : {fw_dir}")
    print("\n[USB 2.4GHz HyperSpeed Dongle]")
    print(f"  VID:PID (normal)     : {dongle['vid']:04X}:{dongle['pid']:04X}")
    print(f"  VID:PID (bootloader) : {dongle['bl_vid']:04X}:{dongle['bl_pid']:04X}")
    print(f"  NXP version          : {dongle['nxp_version']} ({dongle['nxp_hex_lines']} lines)")
    print(f"  Nordic version       : {dongle['nordic_version']} ({dongle['nordic_hex_lines']} lines)")
    print("\n[BLE Mouse]")
    print(f"  DFU target name      : {mouse['dfu_name']}")
    print(f"  Mouse version        : {mouse['version']}")
    print(f"  Init packet (.dat)   : {mouse['dat_size']} bytes (CRC32 {mouse['dat_crc32']:#010x})")
    print(f"  Firmware (.bin)      : {mouse['bin_size']} bytes (CRC32 {mouse['bin_crc32']:#010x})")
    return 0


def cmd_check(fw_dir: Path, check_dongle: bool, check_ble: bool, ble_address: str | None) -> int:
    manifest = load_manifest(fw_dir)
    if not check_dongle and not check_ble:
        check_dongle = True
        check_ble = True

    if check_dongle:
        print("=== Checking USB 2.4GHz HyperSpeed Dongle ===")
        with RazerDongleClient() as client:
            updater = DongleUpdater(client)
            try:
                client.open(RAZER_VID, DONGLE_NORMAL_PID)
                nxp_ver, nordic_ver = updater.read_versions()
                mouse_rf_ver = updater.read_wireless_mouse_version()
                tgt_nxp = manifest["dongle"]["nxp_version"]
                tgt_nordic = manifest["dongle"]["nordic_version"]
                tgt_mouse = manifest["mouse"]["version"]
                print(f"  Dongle NXP FW    : {nxp_ver} (target: {tgt_nxp}, up_to_date={compare_versions(nxp_ver, tgt_nxp) >= 0})")
                print(f"  Dongle Nordic FW : {nordic_ver} (target: {tgt_nordic}, up_to_date={compare_versions(nordic_ver, tgt_nordic) >= 0})")
                if mouse_rf_ver:
                    print(
                        f"  Mouse RF FW      : {mouse_rf_ver} (target: {tgt_mouse}, "
                        f"up_to_date={compare_versions(mouse_rf_ver, tgt_mouse) >= 0})"
                    )
            except ProtocolError as exc:
                try:
                    client.open(RAZER_VID, DONGLE_BL_PID)
                    print("  Dongle is currently in NXP Bootloader mode (1532:110E). Run 'update-dongle' to recover.")
                except ProtocolError:
                    print(f"  Dongle check skipped/failed: {exc}")

    if check_ble:
        print("=== Checking BLE Mouse ===")

        async def _run_ble_check() -> None:
            ble = MouseBleUpdater()
            dev = await ble.find_mouse_device(address=ble_address)
            status_note = ""
            if dev.paired:
                status_note = f" [paired, connected={dev.connected}]"
            print(f"  Device    : {dev.name or '(unnamed)'} [{dev.address}]{status_note}")
            if dev.paired and not dev.connected:
                print("  Status    : Paired in OS, currently disconnected (switch mouse to BT to query/update).")
                return
            ver = await ble.read_fw_version(dev.address)
            tgt = manifest["mouse"]["version"]
            print(f"  Mouse FW  : {ver} (target: {tgt}, up_to_date={compare_versions(ver, tgt) >= 0})")

        try:
            asyncio.run(_run_ble_check())
        except Exception as exc:
            print(f"  BLE check skipped/failed: {exc}")
    return 0


def cmd_update_dongle(
    fw_dir: Path,
    *,
    force: bool,
    dry_run: bool,
    skip_nxp: bool,
    skip_nordic: bool,
) -> int:
    manifest = load_manifest(fw_dir)
    d = manifest["dongle"]
    nxp_lines = (fw_dir / d["nxp_hex_file"]).read_text(encoding="ascii").splitlines()
    nordic_lines = (fw_dir / d["nordic_hex_file"]).read_text(encoding="ascii").splitlines()

    with RazerDongleClient() as client:
        updater = DongleUpdater(client)
        if not skip_nxp and d.get("update_nxp", True):
            print(f"Step 1/2: Dongle NXP firmware (target {d['nxp_version']})...")
            ran = updater.update_nxp(
                nxp_lines,
                d["nxp_version"],
                force=force,
                dry_run=dry_run,
                progress_cb=_print_progress,
            )
            if dry_run:
                print("  [dry-run] NXP update would execute." if ran else "  [dry-run] NXP already up to date.")
            elif ran:
                print("  NXP update completed.")
            else:
                print("  NXP firmware already up to date; skipped.")

        if not skip_nordic and d.get("update_nordic", True):
            print(f"Step 2/2: Dongle Nordic RF firmware (target {d['nordic_version']})...")
            ran = updater.update_nordic(
                nordic_lines,
                d["nordic_version"],
                force=force,
                dry_run=dry_run,
                progress_cb=_print_progress,
            )
            if dry_run:
                print("  [dry-run] Nordic update would execute." if ran else "  [dry-run] Nordic already up to date.")
            elif ran:
                print("  Nordic update completed.")
            else:
                print("  Nordic firmware already up to date; skipped.")

        if not dry_run:
            client.open(RAZER_VID, DONGLE_NORMAL_PID)
            nxp_ver, nordic_ver = updater.read_versions()
            print(f"Verified Dongle versions -> NXP: {nxp_ver}, Nordic: {nordic_ver}")
    return 0


def cmd_update_mouse(
    fw_dir: Path,
    *,
    address: str | None,
    force: bool,
    dry_run: bool,
    packet_delay_s: float = 0.004,
) -> int:
    manifest = load_manifest(fw_dir)
    m = manifest["mouse"]
    init_dat = (fw_dir / m["dat_file"]).read_bytes()
    fw_bin = (fw_dir / m["bin_file"]).read_bytes()

    async def _run() -> bool:
        ble = MouseBleUpdater()
        return await ble.update_mouse(
            init_dat=init_dat,
            fw_bin=fw_bin,
            target_version=m["version"],
            address=address,
            dfu_name=m["dfu_name"],
            force=force,
            dry_run=dry_run,
            packet_delay_s=packet_delay_s,
            progress_cb=_print_progress,
            log_cb=lambda msg: print(f"  [BLE] {msg}", flush=True),
        )

    print(f"Updating Basilisk X HyperSpeed Mouse via BLE DFU (target {m['version']})...")
    print("  Tip: You can also force hardware DFU mode directly:")
    print("       Hold Left + Right + Middle mouse buttons, then flip the switch to BT.")
    ran = asyncio.run(_run())
    if dry_run:
        print("  [dry-run] Mouse BLE update would execute." if ran else "  [dry-run] Mouse already up to date.")
    elif ran:
        print("Mouse BLE firmware update complete!")
    else:
        print("Mouse BLE firmware already up to date; skipped.")
    return 0


def _print_telemetry_snapshot(snap: DongleTelemetrySnapshot, target_ver: str) -> None:
    print("=== 2.4 GHz Dongle & Mouse Live Telemetry ===")
    print(f"  Dongle NXP FW     : {snap.nxp_version} (target: {target_ver})")
    print(f"  Dongle Nordic FW  : {snap.nordic_version} (target: {target_ver})")
    if snap.wireless_mouse_version:
        mismatch = " <-- OUTDATED!" if compare_versions(snap.wireless_mouse_version, target_ver) < 0 else " (up to date)"
        print(f"  Mouse RF FW       : {snap.wireless_mouse_version}{mismatch}")
    if snap.serial:
        print(f"  Serial            : {snap.serial}")
    if snap.polling_rate_hz:
        print(f"  Polling Rate      : {snap.polling_rate_hz} Hz (raw={snap.polling_rate_raw:#04x}, interval={1000.0/snap.polling_rate_hz:.1f} ms)")
    else:
        print(f"  Polling Rate      : unknown (raw={snap.polling_rate_raw:#04x})")
    if snap.battery_pct is not None:
        print(f"  Battery           : {snap.battery_pct:.1f}% (raw={snap.battery_raw}/255)")
    if snap.dpi_x is not None and snap.dpi_y is not None:
        print(f"  Active DPI        : {snap.dpi_x} x {snap.dpi_y}")
    if snap.idle_time_s is not None:
        print(f"  Idle Sleep Timeout: {snap.idle_time_s} s")
    print(f"  USB HID RTT       : {snap.usb_rtt_ms:.2f} ms")
    if snap.rf_rtt_ms is not None:
        print(f"  RF Query RTT      : {snap.rf_rtt_ms:.2f} ms")


def _print_host_audit(audit: HostEnvironmentAudit) -> None:
    print("\n=== Host Environment & RF/USB Audit ===")
    if audit.dongle_parent_id:
        print(f"  USB Parent        : {audit.dongle_parent_id}")
    if audit.dongle_location:
        print(f"  USB Location      : {audit.dongle_location}")
    if audit.usb_selective_suspend_ac is not None:
        print(f"  Selective Suspend : AC={audit.usb_selective_suspend_ac}, DC={audit.usb_selective_suspend_dc}")
    if audit.notable_processes:
        print(f"  Input Processes   : {', '.join(audit.notable_processes)}")
    if not audit.findings:
        print("  Findings          : No obvious host/USB issues detected.")
    else:
        print("  Findings:")
        for f in audit.findings:
            print(f"    [{f.severity}] ({f.category}) {f.summary}")
            print(f"      -> {f.recommendation}")


def _print_monitor_summary(summary: MonitorSummary) -> None:
    print("\n=== Live 2.4 GHz Micro-Cut Telemetry Summary ===")
    print(f"  Capture Duration  : {summary.duration_s:.1f} s")
    print(f"  HID Packets       : {summary.total_packets} total ({summary.motion_packets} motion)")
    print(f"  Polling Rate      : configured={summary.configured_polling_hz} Hz, observed={summary.observed_polling_hz:.1f} Hz")
    print(
        f"  Packet Intervals  : p50={summary.interval_p50_ms:.2f} ms | "
        f"p95={summary.interval_p95_ms:.2f} ms | p99={summary.interval_p99_ms:.2f} ms | "
        f"max={summary.interval_max_ms:.2f} ms"
    )
    print(
        f"  Dongle Heartbeats : {summary.usb_polls} polls | "
        f"USB errors={summary.usb_errors} (avg={summary.usb_rtt_avg_ms:.2f} ms, max={summary.usb_rtt_max_ms:.2f} ms) | "
        f"RF errors={summary.rf_errors} (avg={summary.rf_rtt_avg_ms:.2f} ms)"
    )
    print(f"  Micro-Cuts (>={summary.microcut_threshold_ms:.1f} ms): {summary.microcut_count}")
    for idx, ev in enumerate(summary.microcuts, start=1):
        print(
            f"    #{idx} t=+{ev.elapsed_s:6.2f}s | gap={ev.gap_ms:6.1f} ms | "
            f"class={ev.classification} | usb_rtt={ev.usb_rtt_ms} ms | batt={ev.battery_pct}%"
        )
        print(f"       {ev.detail}")


def cmd_debug(
    fw_dir: Path,
    *,
    snapshot_only: bool,
    duration_s: float,
    threshold_ms: float | None,
    json_log: Path | None,
) -> int:
    target_ver = "1.02.00"
    try:
        target_ver = load_manifest(fw_dir)["mouse"]["version"]
    except Exception:
        pass

    if snapshot_only:
        with RazerDongleClient() as client:
            client.open(RAZER_VID, DONGLE_NORMAL_PID)
            snap = read_dongle_telemetry(client)
        audit = audit_host_environment(snap, target_version=target_ver)
        _print_telemetry_snapshot(snap, target_ver)
        _print_host_audit(audit)
        if json_log is not None:
            from dataclasses import asdict
            json_log.write_text(
                json.dumps({"snapshot": asdict(snap), "host_audit": asdict(audit)}, indent=2) + "\n",
                encoding="utf-8",
            )
            print(f"\nSaved JSON report to {json_log}")
        return 0

    def _on_event(ev: MicroCutEvent) -> None:
        print(
            f"  [MICROCUT t=+{ev.elapsed_s:6.2f}s] gap={ev.gap_ms:6.1f} ms "
            f"(expected {ev.expected_ms:.1f} ms) -> {ev.classification} "
            f"(usb_rtt={ev.usb_rtt_ms} ms, batt={ev.battery_pct}%)",
            flush=True,
        )

    snap, audit, summary = run_live_microcut_monitor(
        duration_s=duration_s,
        dropout_threshold_ms=threshold_ms,
        on_event=_on_event,
        on_status=lambda msg: print(f"\n[LIVE MONITOR] {msg}", flush=True),
        json_log_path=json_log,
    )
    _print_telemetry_snapshot(snap, target_ver)
    _print_host_audit(audit)
    _print_monitor_summary(summary)
    if json_log is not None:
        print(f"\nSaved JSON telemetry log to {json_log}")
    return 0


def _parse_int_auto(val: str) -> int:
    return int(val, 16) if val.lower().startswith("0x") else int(val)


def cmd_config(
    *,
    polling_rate: int | None = None,
    idle_time: int | None = None,
    dpi: int | None = None,
    dpi_y: int | None = None,
    stages: list[int] | None = None,
    active_stage: int = 1,
    low_battery: int | None = None,
    show_buttons: bool = False,
    bind_args: list[str] | None = None,
) -> int:
    with RazerDongleClient() as client:
        client.open(RAZER_VID, DONGLE_NORMAL_PID)
        if dpi is not None:
            client.exchange(cmd_set_dpi(dpi, dpi_y, store=True), max_poll_retries=6, poll_delay_s=0.025)
            print(f"Set DPI -> {dpi} x {dpi_y or dpi}")
        if stages:
            pairs = [(v, v) for v in stages]
            client.exchange(
                cmd_set_dpi_stages(pairs, active_stage=active_stage, store=True),
                max_poll_retries=6,
                poll_delay_s=0.025,
            )
            print(f"Set DPI stages -> {stages} (active #{active_stage})")
        if polling_rate is not None:
            client.exchange(cmd_set_polling_rate(polling_rate), max_poll_retries=6, poll_delay_s=0.025)
            print(f"Set polling rate -> {polling_rate} Hz")
        if idle_time is not None:
            client.exchange(cmd_set_idle_time(idle_time), max_poll_retries=6, poll_delay_s=0.025)
            print(f"Set idle sleep timeout -> {idle_time} s")
        if low_battery is not None:
            client.exchange(cmd_set_low_battery_threshold(low_battery), max_poll_retries=6, poll_delay_s=0.025)
            print(f"Set low battery threshold -> {low_battery}%")
        if bind_args is not None:
            if len(bind_args) < 2:
                raise ValueError("--bind requires at least SLOT and KIND (e.g. --bind 0x60 0x00)")
            slot = _parse_int_auto(bind_args[0])
            kind = _parse_int_auto(bind_args[1])
            payload = bytes(_parse_int_auto(b) for b in bind_args[2:])
            client.exchange(cmd_set_button_mapping(slot, kind, payload), max_poll_retries=6, poll_delay_s=0.025)
            rb = parse_button_mapping(
                client.exchange(cmd_get_button_mapping(slot), max_poll_retries=6, poll_delay_s=0.025),
                requested_slot=slot,
            )
            print(f"Bound 0x{rb.slot:02x} ({rb.name}) -> {rb.label}")

        snap = read_dongle_telemetry(client)
        stage_active, stage_list = parse_dpi_stages(
            client.exchange(cmd_get_dpi_stages(), max_poll_retries=6, poll_delay_s=0.025)
        )
        low_batt = parse_low_battery_threshold(
            client.exchange(cmd_get_low_battery_threshold(), max_poll_retries=6, poll_delay_s=0.025)
        )
        print(
            f"Current config -> Polling: {snap.polling_rate_hz} Hz | "
            f"DPI: {snap.dpi_x}x{snap.dpi_y} | Stages (active #{stage_active}): {[x for x, _ in stage_list]} | "
            f"Idle: {snap.idle_time_s} s | Battery: {snap.battery_pct}% (warn <= {low_batt}%)"
        )
        if show_buttons:
            for slot, _ in BUTTON_SLOTS:
                bm = parse_button_mapping(
                    client.exchange(cmd_get_button_mapping(slot), max_poll_retries=6, poll_delay_s=0.025),
                    requested_slot=slot,
                )
                raw_hex = " ".join(f"{b:02x}" for b in bm.payload)
                print(f"  0x{bm.slot:02x}  {bm.name:24s} -> {bm.label} [kind=0x{bm.kind:02x} {raw_hex}]")
    return 0


def cmd_extract_exe(exe_path: Path, out_dir: Path) -> int:
    manifest = extract_firmware_from_exe(exe_path, out_dir)
    print(f"Extracted firmware assets to {out_dir}")
    print(f"  Product        : {manifest['product']}")
    print(f"  Dongle NXP     : {manifest['dongle']['nxp_version']} ({manifest['dongle']['nxp_hex_lines']} lines)")
    print(f"  Dongle Nordic  : {manifest['dongle']['nordic_version']} ({manifest['dongle']['nordic_hex_lines']} lines)")
    print(f"  Mouse BLE      : {manifest['mouse']['version']} ({manifest['mouse']['bin_size']} bytes)")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="basiliskx-fwu",
        description="Cross-platform firmware updater for Razer Basilisk X HyperSpeed.",
    )
    parser.add_argument(
        "--firmware-dir",
        type=Path,
        default=default_firmware_dir(),
        help="Path to extracted firmware directory (default: ./firmware)",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    sub.add_parser("info", help="Show firmware manifest details and USB/BLE targets.")

    p_check = sub.add_parser("check", help="Check current dongle and/or BLE mouse firmware versions.")
    p_check.add_argument("--dongle", action="store_true", help="Only check USB dongle.")
    p_check.add_argument("--ble", action="store_true", help="Only check BLE mouse.")
    p_check.add_argument("--address", help="Optional BLE MAC/UUID address.")

    p_dongle = sub.add_parser("update-dongle", help="Update 2.4GHz HyperSpeed USB dongle (NXP + Nordic).")
    p_dongle.add_argument("--force", action="store_true", help="Flash even if version >= target.")
    p_dongle.add_argument("--dry-run", action="store_true", help="Probe versions without flashing.")
    p_dongle.add_argument("--skip-nxp", action="store_true", help="Skip NXP MCU stage.")
    p_dongle.add_argument("--skip-nordic", action="store_true", help="Skip Nordic RF stage.")

    p_mouse = sub.add_parser("update-mouse", help="Update mouse over Bluetooth Low Energy (Nordic Secure DFU).")
    p_mouse.add_argument("--address", help="Optional BLE MAC/UUID address of mouse.")
    p_mouse.add_argument("--force", action="store_true", help="Flash even if version >= target.")
    p_mouse.add_argument("--dry-run", action="store_true", help="Probe version without flashing.")
    p_mouse.add_argument(
        "--packet-delay",
        type=float,
        default=0.004,
        help="Inter-packet pacing delay in seconds for BLE DFU writes (default: 0.004).",
    )

    p_dbg = sub.add_parser(
        "debug",
        help="Run 2.4 GHz dongle/mouse diagnostic snapshot and real-time micro-cut telemetry monitor.",
    )
    p_dbg.add_argument(
        "--snapshot",
        action="store_true",
        help="Only print telemetry snapshot and host USB/power audit without live packet capture.",
    )
    p_dbg.add_argument(
        "--duration",
        type=float,
        default=25.0,
        help="Live packet capture duration in seconds (default: 25).",
    )
    p_dbg.add_argument(
        "--threshold-ms",
        type=float,
        default=None,
        help="Custom micro-cut gap threshold in milliseconds (auto-scaled from polling rate by default).",
    )
    p_dbg.add_argument(
        "--json-log",
        type=Path,
        default=None,
        help="Optional output path to save full JSON telemetry report.",
    )

    p_cfg = sub.add_parser(
        "config",
        help="Inspect or configure 2.4 GHz mouse parameters (DPI, stages, buttons, polling, sleep).",
    )
    p_cfg.add_argument(
        "--dpi",
        type=int,
        help="Set mouse DPI (100-16000).",
    )
    p_cfg.add_argument(
        "--dpi-y",
        type=int,
        default=None,
        help="Optional independent Y-axis DPI when using --dpi.",
    )
    p_cfg.add_argument(
        "--stages",
        type=int,
        nargs="+",
        help="Set up to 5 onboard DPI stages (e.g. --stages 800 1600 2400).",
    )
    p_cfg.add_argument(
        "--active-stage",
        type=int,
        default=1,
        help="Active 1-based stage index when using --stages (default: 1).",
    )
    p_cfg.add_argument(
        "--polling-rate",
        type=int,
        choices=[125, 500, 1000],
        help="Set USB/RF polling rate in Hz (125, 500, or 1000).",
    )
    p_cfg.add_argument(
        "--idle-time",
        type=int,
        help="Set idle sleep timeout in seconds (60-900).",
    )
    p_cfg.add_argument(
        "--low-battery",
        type=int,
        help="Set low-battery warning threshold percentage (5-25).",
    )
    p_cfg.add_argument(
        "--buttons",
        action="store_true",
        help="Print current onboard button mappings.",
    )
    p_cfg.add_argument(
        "--bind",
        nargs="+",
        metavar="ARG",
        help="Remap an onboard button slot: SLOT KIND [BYTES...] (e.g. --bind 0x60 0x00).",
    )

    p_web = sub.add_parser(
        "web",
        help="Launch the lightweight local Web UI to configure DPI, stages, buttons, and power.",
    )
    p_web.add_argument("--port", type=int, default=8765, help="Localhost port (default: 8765).")
    p_web.add_argument("--no-open", action="store_true", help="Do not automatically open the browser.")

    p_ext = sub.add_parser("extract-exe", help="Extract firmware payloads from Razer Windows .exe updater.")
    p_ext.add_argument("exe_path", type=Path, help="Path to Basilisk X HyperSpeed_FirmwareUpdater_*.exe")
    p_ext.add_argument("--out-dir", type=Path, help="Output firmware directory (defaults to --firmware-dir)")

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    try:
        if args.command == "info":
            return cmd_info(args.firmware_dir)
        if args.command == "check":
            return cmd_check(args.firmware_dir, args.dongle, args.ble, args.address)
        if args.command == "update-dongle":
            return cmd_update_dongle(
                args.firmware_dir,
                force=args.force,
                dry_run=args.dry_run,
                skip_nxp=args.skip_nxp,
                skip_nordic=args.skip_nordic,
            )
        if args.command == "update-mouse":
            return cmd_update_mouse(
                args.firmware_dir,
                address=args.address,
                force=args.force,
                dry_run=args.dry_run,
                packet_delay_s=args.packet_delay,
            )
        if args.command == "debug":
            return cmd_debug(
                args.firmware_dir,
                snapshot_only=args.snapshot,
                duration_s=args.duration,
                threshold_ms=args.threshold_ms,
                json_log=args.json_log,
            )
        if args.command == "config":
            return cmd_config(
                polling_rate=args.polling_rate,
                idle_time=args.idle_time,
                dpi=args.dpi,
                dpi_y=args.dpi_y,
                stages=args.stages,
                active_stage=args.active_stage,
                low_battery=args.low_battery,
                show_buttons=args.buttons,
                bind_args=args.bind,
            )
        if args.command == "web":
            return serve_web_ui(port=args.port, open_browser=not args.no_open)
        if args.command == "extract-exe":
            return cmd_extract_exe(args.exe_path, args.out_dir or args.firmware_dir)
        parser.error(f"Unknown command: {args.command}")
        return 2
    except (ProtocolError, FileNotFoundError, ValueError, RuntimeError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1
