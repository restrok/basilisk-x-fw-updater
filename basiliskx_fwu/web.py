"""Lightweight, zero-dependency local Web UI for Razer Basilisk X HyperSpeed."""

from __future__ import annotations

import json
import threading
import webbrowser
from collections.abc import Callable
from dataclasses import asdict
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from importlib import resources
from typing import Any

from .hid_transport import DongleUpdater, HidBackend, RazerDongleClient
from .protocol import (
    BUTTON_SLOTS,
    DONGLE_NORMAL_PID,
    RAZER_VID,
    ProtocolError,
    cmd_get_battery,
    cmd_get_button_mapping,
    cmd_get_dpi,
    cmd_get_dpi_stages,
    cmd_get_idle_time,
    cmd_get_low_battery_threshold,
    cmd_get_polling_rate,
    cmd_get_serial,
    cmd_set_button_mapping,
    cmd_set_dpi,
    cmd_set_dpi_stages,
    cmd_set_idle_time,
    cmd_set_low_battery_threshold,
    cmd_set_polling_rate,
    parse_battery,
    parse_button_mapping,
    parse_dpi,
    parse_dpi_stages,
    parse_idle_time,
    parse_low_battery_threshold,
    parse_polling_rate,
    parse_serial,
)


def _exchange(client: RazerDongleClient, req90: bytes) -> bytes:
    return client.exchange(req90, max_poll_retries=6, poll_delay_s=0.025, outer_retries=4)


def read_web_status(client: RazerDongleClient) -> dict[str, Any]:
    """Read complete mouse + dongle status over the 2.4 GHz USB receiver."""
    updater = DongleUpdater(client)
    nxp_ver, nordic_ver = updater.read_versions()
    mouse_fw = updater.read_wireless_mouse_version()

    serial = ""
    try:
        serial = parse_serial(_exchange(client, cmd_get_serial()))
    except ProtocolError:
        pass

    dpi_x, dpi_y = parse_dpi(_exchange(client, cmd_get_dpi()))
    active_stage, stages = parse_dpi_stages(_exchange(client, cmd_get_dpi_stages()))
    polling_hz, _ = parse_polling_rate(_exchange(client, cmd_get_polling_rate()))
    battery_pct, _ = parse_battery(_exchange(client, cmd_get_battery()))
    low_batt = parse_low_battery_threshold(_exchange(client, cmd_get_low_battery_threshold()))
    idle_time = parse_idle_time(_exchange(client, cmd_get_idle_time()))

    buttons: list[dict[str, Any]] = []
    for slot, _ in BUTTON_SLOTS:
        try:
            mapping = parse_button_mapping(
                _exchange(client, cmd_get_button_mapping(slot, hypershift=0)),
                requested_slot=slot,
                hypershift=0,
            )
            buttons.append(
                {
                    "slot": mapping.slot,
                    "name": mapping.name,
                    "hypershift": mapping.hypershift,
                    "kind": mapping.kind,
                    "payload": list(mapping.payload),
                    "label": mapping.label,
                }
            )
        except ProtocolError:
            continue

    return {
        "name": "Razer Basilisk X HyperSpeed",
        "vid": f"0x{RAZER_VID:04x}",
        "pid": f"0x{DONGLE_NORMAL_PID:04x}",
        "nxp_version": nxp_ver,
        "nordic_version": nordic_ver,
        "mouse_version": mouse_fw or "unknown",
        "serial": serial,
        "dpi_x": dpi_x,
        "dpi_y": dpi_y,
        "stages": [[dx, dy] for dx, dy in stages],
        "active_stage": active_stage,
        "buttons": buttons,
        "polling_rate": polling_hz,
        "battery": round(battery_pct),
        "low_battery_threshold": low_batt,
        "idle_time": idle_time,
    }


def load_web_ui_html() -> bytes:
    return resources.files(__package__).joinpath("web_ui.html").read_bytes()


def create_web_server(
    host: str = "127.0.0.1",
    port: int = 8765,
    *,
    backend_factory: Callable[[], HidBackend] | None = None,
) -> ThreadingHTTPServer:
    """Create the local HTTP server for the Basilisk X HyperSpeed Web UI."""
    usb_lock = threading.Lock()
    html_bytes = load_web_ui_html()

    def _open_client() -> RazerDongleClient:
        backend = backend_factory() if backend_factory is not None else None
        client = RazerDongleClient(backend=backend)
        client.open(RAZER_VID, DONGLE_NORMAL_PID)
        return client

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:
            return

        def _send_json(self, code: int, payload: dict[str, Any]) -> None:
            body = json.dumps(payload).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(body)

        def _read_json(self) -> dict[str, Any]:
            length = int(self.headers.get("Content-Length", "0"))
            raw = self.rfile.read(length) if length > 0 else b"{}"
            data = json.loads(raw.decode("utf-8"))
            if not isinstance(data, dict):
                raise ValueError("JSON body must be an object")
            return data

        def do_GET(self) -> None:
            if self.path in ("/", "/index.html"):
                self.send_response(HTTPStatus.OK)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(html_bytes)))
                self.end_headers()
                self.wfile.write(html_bytes)
                return

            if self.path == "/api/status":
                try:
                    with usb_lock, _open_client() as client:
                        self._send_json(HTTPStatus.OK, read_web_status(client))
                except Exception as exc:
                    self._send_json(HTTPStatus.BAD_GATEWAY, {"error": str(exc)})
                return

            self._send_json(HTTPStatus.NOT_FOUND, {"error": "Not found"})

        def do_POST(self) -> None:
            try:
                data = self._read_json()
                with usb_lock, _open_client() as client:
                    if self.path == "/api/dpi":
                        dpi_x = int(data["dpi_x"])
                        dpi_y = int(data.get("dpi_y", dpi_x))
                        store = bool(data.get("store", True))
                        _exchange(client, cmd_set_dpi(dpi_x, dpi_y, store=store))
                        actual_x, actual_y = parse_dpi(_exchange(client, cmd_get_dpi(store=store)))
                        self._send_json(HTTPStatus.OK, {"dpi_x": actual_x, "dpi_y": actual_y})
                        return

                    if self.path == "/api/stages":
                        raw_stages = data["stages"]
                        stages = [
                            (int(s[0]), int(s[1])) if isinstance(s, (list, tuple)) else (int(s), int(s))
                            for s in raw_stages
                        ]
                        active_stage = int(data.get("active_stage", 1))
                        _exchange(client, cmd_set_dpi_stages(stages, active_stage=active_stage, store=True))
                        actual_active, actual_stages = parse_dpi_stages(_exchange(client, cmd_get_dpi_stages()))
                        dpi_x, dpi_y = parse_dpi(_exchange(client, cmd_get_dpi()))
                        self._send_json(
                            HTTPStatus.OK,
                            {
                                "active_stage": actual_active,
                                "stages": [[dx, dy] for dx, dy in actual_stages],
                                "dpi_x": dpi_x,
                                "dpi_y": dpi_y,
                            },
                        )
                        return

                    if self.path == "/api/button":
                        slot = int(data["slot"])
                        kind = int(data["kind"])
                        payload = bytes(int(b) for b in data.get("payload", []))
                        hypershift = int(data.get("hypershift", 0))
                        _exchange(
                            client,
                            cmd_set_button_mapping(slot, kind, payload, hypershift=hypershift),
                        )
                        mapping = parse_button_mapping(
                            _exchange(client, cmd_get_button_mapping(slot, hypershift=hypershift)),
                            requested_slot=slot,
                            hypershift=hypershift,
                        )
                        out = asdict(mapping)
                        out["payload"] = list(mapping.payload)
                        self._send_json(HTTPStatus.OK, out)
                        return

                    if self.path == "/api/polling":
                        hz = int(data["hz"])
                        _exchange(client, cmd_set_polling_rate(hz))
                        actual_hz, _ = parse_polling_rate(_exchange(client, cmd_get_polling_rate()))
                        self._send_json(HTTPStatus.OK, {"polling_rate": actual_hz})
                        return

                    if self.path == "/api/idle":
                        seconds = int(data["seconds"])
                        _exchange(client, cmd_set_idle_time(seconds))
                        actual_s = parse_idle_time(_exchange(client, cmd_get_idle_time()))
                        self._send_json(HTTPStatus.OK, {"idle_time": actual_s})
                        return

                    if self.path == "/api/low_battery":
                        percent = int(data["percent"])
                        _exchange(client, cmd_set_low_battery_threshold(percent))
                        actual_pct = parse_low_battery_threshold(
                            _exchange(client, cmd_get_low_battery_threshold())
                        )
                        self._send_json(HTTPStatus.OK, {"low_battery_threshold": actual_pct})
                        return

                self._send_json(HTTPStatus.NOT_FOUND, {"error": "Not found"})
            except Exception as exc:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})

    return ThreadingHTTPServer((host, port), Handler)


def serve_web_ui(*, port: int = 8765, open_browser: bool = True) -> int:
    """Start the local Web UI HTTP server and block until Ctrl+C."""
    server = create_web_server(port=port)
    actual_port = server.server_address[1]
    url = f"http://127.0.0.1:{actual_port}/"
    print(f"Basilisk X HyperSpeed Web UI running at {url} (Ctrl+C to stop)")

    if open_browser:
        threading.Timer(0.3, lambda: webbrowser.open(url)).start()

    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nStopped.")
    finally:
        server.server_close()
    return 0
