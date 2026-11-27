#!/usr/bin/env python3
"""A fake miner for testing the sweet-spot finder without real hardware.

It speaks three protocols:

    --mode axeos       AxeOS / ESP-Miner REST API (Bitaxe, NerdQAxe, ...)
    --mode braiinsos   BraiinsOS / BOS+ REST API (power-target autotuning)
    --mode closed      a Bitmain-style web page with no usable API
    --mode cgminer     a CGMiner TCP 4028 statistics socket

Inside, a small physics model turns a frequency + core voltage into hashrate,
power, temperature and error rate, so a sweep produces a believable curve with
a real optimum. Nothing here talks to the internet.

Examples
--------
    python tools/mock_miner.py --mode axeos --port 8080
    python tools/mock_miner.py --mode braiinsos --port 8081 --auth root:example
    python tools/mock_miner.py --mode closed --port 8082
    python tools/mock_miner.py --mode cgminer --port 4028

    python sweetspot.py scan 127.0.0.1:8080
"""

from __future__ import annotations

import argparse
import base64
import json
import socketserver
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Dict, List, Optional, Tuple

# --------------------------------------------------------------------- physics
FREQUENCY_OPTIONS = list(range(400, 1025, 25))       # MHz
VOLTAGE_OPTIONS = list(range(1000, 1425, 25))        # mV
POWER_TARGETS = [500, 800, 1200, 2000, 2800]         # W, BraiinsOS efficiency profile


def vmin_for(frequency: float) -> float:
    """Minimum core voltage the chip needs to be stable at this frequency."""
    return 940.0 + 0.0009 * max(0.0, frequency - 400.0) ** 2


def simulate(frequency: float, voltage: float, scale: float = 1.0,
             rated_w: float = 40.0) -> Dict[str, float]:
    """Turn a setting into the numbers a miner would report.

    ``scale`` makes the same model describe a large machine (a whole S19 board
    stack) instead of a single Bitaxe.  ``rated_w`` is the wall power at which
    the cooling is considered fully loaded.
    """
    nominal = 2.02 * frequency * (1.0 - 0.00055 * max(0.0, frequency - 650.0)) * scale
    deficit = max(0.0, vmin_for(frequency) - voltage) / max(1.0, vmin_for(frequency))
    error_pct = 0.05 + 30.0 * deficit ** 1.5
    effective = nominal * (1.0 - error_pct / 100.0)

    asic_power = 0.0233 * frequency * (voltage / 1000.0) ** 2 * scale
    wall_power = 4.2 * scale + asic_power * 1.06          # controller + PSU loss
    load = min(1.4, wall_power / max(1.0, rated_w))
    temp = 26.0 + 38.0 * load + 4.0 * (voltage - 1000.0) / 400.0
    vr_temp = temp + 7.0
    fan = 1500.0 + 3200.0 * load
    j_per_th = wall_power / (effective / 1000.0) if effective > 0 else 999.0
    return {
        "hashrate_ghs": round(effective, 1),
        "power_w": round(wall_power, 1),
        "temp_c": round(temp, 1),
        "vr_temp_c": round(vr_temp, 1),
        "fan_rpm": int(fan),
        "error_pct": round(error_pct, 3),
        "j_per_th": round(j_per_th, 2),
    }


def best_setting_for_power(watt: float, scale: float = 1.0,
                           rated_w: float = 3600.0) -> Tuple[float, float]:
    """BraiinsOS autotuning: pick the cheapest stable setting near this wattage."""
    best: Optional[Tuple[Tuple[float, float], Tuple[float, float]]] = None
    for frequency in FREQUENCY_OPTIONS:
        needed = vmin_for(frequency)
        voltage = next((v for v in VOLTAGE_OPTIONS if v >= needed), VOLTAGE_OPTIONS[-1])
        simulated = simulate(frequency, voltage, scale, rated_w)
        distance = abs(simulated["power_w"] - watt)
        quality = simulated["hashrate_ghs"]
        score = (distance, -quality)
        if best is None or score < best[0]:
            best = (score, (frequency, voltage))
    return best[1] if best else (500.0, 1100.0)


class Sim:
    """The state of one fake miner."""

    def __init__(self, frequency: float = 500.0, voltage: float = 1100.0,
                 power_target: float = 0.0, start_ghs: float = 0.0) -> None:
        self.lock = threading.Lock()
        self.frequency = frequency
        self.voltage = voltage
        self.power_target = power_target
        self.overclock_enabled = True
        self.mode = "power_target" if power_target else "manual"
        self.scale = 1.0
        self.rated_w = 40.0
        self.writes = 0
        self.started = time.time()
        self.drop_until = 0.0
        self.drop_at: Optional[int] = None
        self.drop_seconds = 0.0
        self.history: List[Dict[str, Any]] = []
        self.shares_accepted = 4200
        self.shares_rejected = 12
        self.no_work = False

        # Safety-test controls.  These let the self-test prove the tool refuses
        # to write when telemetry is missing, a fault is flagged, or the
        # firmware locks overclocking.
        self.overheat = False
        self.power_fault = 0
        self.hardware_fault = 0
        self.omit: set = set()          # telemetry keys to leave out entirely
        self.omit_asic: set = set()     # firmware-declared fields to leave out
        self.abs_limits: Dict[str, float] = {}

        # The settings the miner booted with.  ``restored`` is True only while
        # every writable knob is back at those values.
        self.original_frequency = frequency
        self.original_voltage = voltage
        self.original_power_target = power_target
        del start_ghs

    @property
    def restored(self) -> bool:
        if self.power_target:
            return abs(self.power_target - self.original_power_target) < 1e-9
        return (
            abs(self.frequency - self.original_frequency) < 1e-9
            and abs(self.voltage - self.original_voltage) < 1e-9
        )

    # ---------------------------------------------------------------- lifecycle
    def arm_drop(self, at: Optional[int], seconds: float) -> None:
        self.drop_at = at
        self.drop_seconds = seconds

    def note_write(self, kind: str, value: Any) -> None:
        self.writes += 1
        self.history.append({"write": self.writes, "kind": kind, "value": value, "at": time.time()})
        if self.drop_at is not None and self.writes == self.drop_at and self.drop_seconds > 0:
            self.drop_until = time.time() + self.drop_seconds
            self.history.append({"dropped": True, "seconds": self.drop_seconds})

    def dropping(self) -> bool:
        return time.time() < self.drop_until

    # ---------------------------------------------------------------- telemetry
    def current(self) -> Tuple[float, float]:
        if self.power_target and self.mode == "power_target":
            return best_setting_for_power(self.power_target, self.scale, self.rated_w)
        return self.frequency, self.voltage

    def telemetry(self) -> Dict[str, float]:
        frequency, voltage = self.current()
        simulated = simulate(frequency, voltage, self.scale, self.rated_w)
        simulated["frequency"] = frequency
        simulated["core_voltage"] = voltage
        if self.no_work:
            simulated["hashrate_ghs"] = 0.0
            simulated["power_w"] = 0.0
            simulated["error_pct"] = 0.0
            simulated["j_per_th"] = 0.0
        return simulated

    def uptime(self) -> float:
        return max(1.0, time.time() - self.started)


# ----------------------------------------------------------------------- HTTP
class MinerHTTPServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, address, handler, sim: Sim, mode: str,
                 auth: Optional[Tuple[str, str]] = None, verbose: bool = False):
        super().__init__(address, handler)
        self.sim = sim
        self.mode = mode
        self.auth = auth
        self.verbose = verbose


class BaseMinerHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server: MinerHTTPServer

    # ----------------------------------------------------------------- helpers
    def log_message(self, format: str, *args) -> None:  # noqa: A002
        if self.server.verbose:
            sys.stderr.write("  mock: " + (format % args) + "\n")

    def _send(self, status: int, body: str, content_type: str = "application/json",
              headers: Optional[Dict[str, str]] = None) -> None:
        raw = body.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(raw)))
        for key, value in (headers or {}).items():
            self.send_header(key, value)
        self.end_headers()
        try:
            self.wfile.write(raw)
        except (BrokenPipeError, ConnectionResetError):
            pass

    def _json(self, payload: Any, status: int = 200) -> None:
        self._send(status, json.dumps(payload, indent=2) + "\n")

    def _body(self) -> Dict[str, Any]:
        length = int(self.headers.get("Content-Length") or 0)
        if not length:
            return {}
        try:
            return json.loads(self.rfile.read(length).decode("utf-8"))
        except (ValueError, UnicodeDecodeError):
            return {}

    def _check_drop(self) -> bool:
        if self.server.sim.dropping():
            self._send(503, '{"error":"miner restarting"}\n')
            return True
        return False

    def _check_auth(self) -> bool:
        if not self.server.auth:
            return True
        header = self.headers.get("Authorization") or ""
        if header.startswith("Basic "):
            try:
                decoded = base64.b64decode(header[6:]).decode("utf-8", "ignore")
            except Exception:
                decoded = ""
            user, _, password = decoded.partition(":")
            expected_user, expected_password = self.server.auth
            if user == expected_user and password == expected_password:
                return True
        self._send(
            401,
            '{"error":"authentication required"}\n',
            headers={"WWW-Authenticate": 'Basic realm="mock-miner"'},
        )
        return False


class AxeOSHandler(BaseMinerHandler):
    """ESP-Miner / AxeOS REST API."""

    def do_GET(self) -> None:  # noqa: N802
        if self._check_drop() or not self._check_auth():
            return
        path = self.path.split("?", 1)[0].rstrip("/") or "/"
        if path == "/":
            page = (
                "<!doctype html><html><head><title>AxeOS - Bitaxe</title></head>"
                "<body><h1>AxeOS</h1><p>ESP-Miner web interface</p></body></html>"
            )
            self._send(200, page, "text/html")
        elif path == "/api/system/info":
            self._json(self.info())
        elif path == "/api/system/asic":
            self._json(self.asic())
        else:
            self._send(404, '{"error":"not found"}\n')

    def do_PATCH(self) -> None:  # noqa: N802
        if self._check_drop() or not self._check_auth():
            return
        if self.path.split("?", 1)[0].rstrip("/") != "/api/system":
            self._send(404, '{"error":"not found"}\n')
            return
        body = self._body()
        applied: Dict[str, Any] = {}
        with self.server.sim.lock:
            for key, options in (("frequency", FREQUENCY_OPTIONS), ("coreVoltage", VOLTAGE_OPTIONS)):
                if key in body:
                    try:
                        value = float(body[key])
                    except (TypeError, ValueError):
                        self._json({"error": f"{key} must be a number"}, 400)
                        return
                    if value not in [float(v) for v in options]:
                        self._json({"error": f"{key} {value:g} is not an allowed value"}, 400)
                        return
                    applied[key] = value
            if "frequency" in applied:
                self.server.sim.frequency = applied["frequency"]
            if "coreVoltage" in applied:
                self.server.sim.voltage = applied["coreVoltage"]
            # a PATCH to the ASIC settings takes the device out of autotune mode
            self.server.sim.power_target = 0.0
            self.server.sim.note_write("patch", applied)
        self._json({"ok": True, **applied})

    def info(self) -> Dict[str, Any]:
        with self.server.sim.lock:
            sim = self.server.sim
            telemetry = sim.telemetry()
            payload: Dict[str, Any] = {
                "ASICModel": "BM1370",
                "deviceModel": "gamma",
                "manufacturer": "Bitaxe",
                "boardVersion": "v2.0",
                "swarmConfig": {},
                "frequency": telemetry["frequency"],
                "coreVoltage": telemetry["core_voltage"],
                "coreVoltageActual": telemetry["core_voltage"],
                "actualFrequency": telemetry["frequency"],
                "hashRate": telemetry["hashrate_ghs"],
                "expectedHashrate": telemetry["hashrate_ghs"],
                "power": telemetry["power_w"],
                "voltage": 5025,
                "current": 810,
                "temp": telemetry["temp_c"],
                "vrTemp": telemetry["vr_temp_c"],
                "fanrpm": telemetry["fan_rpm"],
                "fan2rpm": 0,
                "errorPercentage": telemetry["error_pct"],
                "sharesAccepted": sim.shares_accepted,
                "sharesRejected": sim.shares_rejected,
                "overclockEnabled": 1 if sim.overclock_enabled else 0,
                "overheat_mode": 1 if sim.overheat else 0,
                "power_fault": sim.power_fault,
                "hardware_fault": sim.hardware_fault,
                "maxPower": 40,
                "version": "v2.15.1",
                "axeOSVersion": "v2.15.1",
                "uptimeSeconds": int(sim.uptime()),
            }
            for key in list(sim.omit):
                payload.pop(key, None)
            return payload

    def asic(self) -> Dict[str, Any]:
        sim = self.server.sim
        payload: Dict[str, Any] = {
            "ASICModel": "BM1370",
            "deviceModel": "gamma",
            "defaultFrequency": 525,
            "frequencyOptions": FREQUENCY_OPTIONS,
            "defaultVoltage": 1150,
            "voltageOptions": VOLTAGE_OPTIONS,
        }
        payload.update(sim.abs_limits)
        for key in list(sim.omit_asic):
            payload.pop(key, None)
        return payload


class BraiinsHandler(BaseMinerHandler):
    """BraiinsOS / BOS+ REST API."""

    def do_GET(self) -> None:  # noqa: N802
        if self._check_drop() or not self._check_auth():
            return
        path = self.path.split("?", 1)[0].rstrip("/")
        sim = self.server.sim
        telemetry = sim.telemetry()
        if path == "":
            self._send(200, "<html><head><title>Braiins OS+</title></head>"
                            "<body>BOS+</body></html>", "text/html")
        elif path == "/api/v1/version":
            self._json({"major": 24, "minor": 8, "patch": 0})
        elif path == "/api/v1/miner/details":
            self._json({
                "miner_identity": {
                    "name": "Antminer S19j Pro",
                    "miner_model": "S19j Pro",
                    "manufacturer": "Bitmain",
                    "hardware_revision": "am2-s19jpro",
                },
                "platform": "am2-s19jpro",
                "bos_version": {"major": 24, "minor": 8, "patch": 0},
                "bosminer_uptime_s": int(sim.uptime()),
                "psu_info": "APW12",
            })
        elif path == "/api/v1/configuration/constraints":
            power_target = {
                "min": {"watt": 400},
                "max": {"watt": 3600},
                "default": {"watt": 1200},
                "step": {"watt": 50},
            }
            if "power_min" in sim.omit:
                power_target.pop("min", None)
            if "power_max" in sim.omit:
                power_target.pop("max", None)
            self._json({
                "tuner_constraints": {"power_target": power_target},
                "min_frequency": {"mhz": 400},
                "max_frequency": {"mhz": 900},
            })
        elif path == "/api/v1/performance/efficiency-profile":
            self._json({
                "points": [
                    {"power_target": {"watt": watt},
                     "efficiency": {"joule_per_terahash": self._eff(watt)}}
                    for watt in POWER_TARGETS
                ]
            })
        elif path == "/api/v1/miner/stats":
            miner_stats: Dict[str, Any] = {}
            if "hashrate" not in sim.omit:
                miner_stats["real_hashrate"] = {
                    "last_1m": {"gigahash_per_second": telemetry["hashrate_ghs"]}
                }
                miner_stats["nominal_hashrate"] = {
                    "gigahash_per_second": telemetry["hashrate_ghs"]
                }
                miner_stats["error_hashrate"] = {
                    "megahash_per_second": telemetry["error_pct"] * telemetry["hashrate_ghs"] / 100.0
                }
            power_stats: Dict[str, Any] = {}
            if "power" not in sim.omit:
                power_stats["approximated_consumption"] = {"watt": telemetry["power_w"]}
                power_stats["efficiency"] = {"joule_per_terahash": telemetry["j_per_th"]}
            self._json({
                "miner_stats": miner_stats,
                "power_stats": power_stats,
                "pool_stats": {
                    "accepted_shares": sim.shares_accepted,
                    "rejected_shares": sim.shares_rejected,
                },
            })
        elif path == "/api/v1/cooling/state":
            payload: Dict[str, Any] = {}
            if "temp" not in sim.omit:
                payload["highest_temperature"] = {
                    "temperature": {"degree_c": telemetry["temp_c"]}
                }
            payload["fans"] = [{"rpm": telemetry["fan_rpm"]}]
            self._json(payload)
        elif path == "/api/v1/performance/mode":
            self._json({"mode": "power_target", "power_target": {"watt": sim.power_target}})
        elif path == "/api/v1/performance/tuner-state":
            self._json({
                "mode_state": {
                    "powertargetmodestate": {"current_target": {"watt": sim.power_target}}
                }
            })
        else:
            self._send(404, '{"error":"not found"}\n')

    @staticmethod
    def _eff(watt: float) -> float:
        return round(30.0 - watt / 600.0, 2)   # the tuner's own curve, roughly

    def do_PUT(self) -> None:  # noqa: N802
        if self._check_drop() or not self._check_auth():
            return
        path = self.path.split("?", 1)[0].rstrip("/")
        body = self._body()
        sim = self.server.sim
        if path == "/api/v1/performance/power-target":
            try:
                watt = float(body.get("watt"))
            except (TypeError, ValueError):
                self._json({"error": "watt must be a number"}, 400)
                return
            if not 400 <= watt <= 3600:
                self._json({"error": f"watt {watt:g} outside 400-3600"}, 400)
                return
            with sim.lock:
                sim.power_target = watt
                sim.mode = "power_target"
                sim.note_write("power_target", watt)
            self._json({"ok": True, "watt": watt})
        elif path == "/api/v1/performance/mode":
            with sim.lock:
                sim.mode = str(body.get("mode") or "power_target")
                sim.note_write("mode", sim.mode)
            self._json({"ok": True})
        else:
            self._send(404, '{"error":"not found"}\n')


class ClosedHandler(BaseMinerHandler):
    """Stock Bitmain-style firmware: a web page and nothing useful."""

    def do_GET(self) -> None:  # noqa: N802
        if self.path.split("?", 1)[0] in ("/", "/index.html"):
            page = (
                "<!doctype html><html><head><title>Antminer S19 Pro</title></head>"
                "<body><h1>Bitmain Antminer</h1>"
                "<p>Please log in to the Antminer management interface.</p></body></html>"
            )
            self._send(200, page, "text/html")
        else:
            self._send(404, "not found", "text/plain")


HANDLERS = {
    "axeos": AxeOSHandler,
    "braiinsos": BraiinsHandler,
    "closed": ClosedHandler,
}


# -------------------------------------------------------------------- CGMiner
CGMINER_SUMMARY = {
    "SUMMARY": [{
        "Elapsed": 3600,
        "MHS av": 1400.0,
        "MHS 1m": 1412.0,
        "Accepted": 4210,
        "Rejected": 12,
        "Hardware Errors": 3,
        "Utility": 4.1,
        "Type": "Generic SHA-256 miner",
        "Description": "cgminer 4.11.1",
    }],
    "STATUS": [{"STATUS": "S", "Msg": "Summary", "Description": "cgminer 4.11.1"}],
    "id": 1,
}

CGMINER_STATS = {
    "STATS": [{
        "Elapsed": 3600,
        "Type": "Generic SHA-256 miner",
        "Description": "cgminer 4.11.1",
        "temperature1": 61,
        "fan1": 3200,
        "power": 1350,
    }],
    "STATUS": [{"STATUS": "S", "Msg": "Stats", "Description": "cgminer 4.11.1"}],
    "id": 1,
}


class CGMinerServer(socketserver.ThreadingTCPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, address, verbose: bool = False):
        self.verbose = verbose
        super().__init__(address, CGMinerHandler)


class CGMinerHandler(socketserver.StreamRequestHandler):
    def handle(self) -> None:
        try:
            line = self.rfile.readline(4096)
        except OSError:
            return
        if not line:
            return
        try:
            request = json.loads(line.decode("utf-8", "ignore"))
        except ValueError:
            request = {}
        command = str(request.get("command") or "summary").lower()
        payload = CGMINER_STATS if command.startswith("stats") else CGMINER_SUMMARY
        try:
            self.wfile.write((json.dumps(payload) + "\n").encode("utf-8"))
        except OSError:
            pass


# ----------------------------------------------------------------------- entry
def start_http(mode: str, host: str = "127.0.0.1", port: int = 0,
               sim: Optional[Sim] = None, auth: Optional[str] = None,
               verbose: bool = False) -> Tuple[Any, threading.Thread, Sim]:
    if mode not in HANDLERS:
        raise SystemExit(f"unknown mode {mode!r}; choose from {', '.join(HANDLERS)}")
    sim = sim or Sim()
    if mode == "braiinsos" and sim.scale == 1.0:
        sim.scale = 60.0
        sim.rated_w = 3600.0
    credentials = None
    if auth:
        user, _, password = auth.partition(":")
        credentials = (user or "root", password)
    server = MinerHTTPServer((host, port), HANDLERS[mode], sim, mode, credentials, verbose)
    thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
    thread.start()
    return server, thread, sim


def start_cgminer(host: str = "127.0.0.1", port: int = 0,
                  verbose: bool = False) -> Tuple[Any, threading.Thread]:
    server = CGMinerServer((host, port), verbose)
    thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
    thread.start()
    return server, thread


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Fake miner for testing the sweet-spot finder.")
    parser.add_argument("--mode", default="axeos", choices=sorted(HANDLERS) + ["cgminer"])
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=0, help="0 picks a free port")
    parser.add_argument("--frequency", type=float, default=500.0)
    parser.add_argument("--voltage", type=float, default=1100.0)
    parser.add_argument("--power-target", type=float, default=1200.0)
    parser.add_argument("--auth", help="require basic auth, e.g. root:example")
    parser.add_argument("--drop-at", type=int, help="return 503 after this many writes")
    parser.add_argument("--drop-seconds", type=float, default=5.0)
    parser.add_argument("--overclock-disabled", action="store_true",
                        help="report overclockEnabled = 0, like a firmware lock")
    parser.add_argument("--omit", default="",
                        help="comma-separated telemetry keys to leave out (e.g. temp,power)")
    parser.add_argument("--fault", default="",
                        help="comma-separated faults to flag: overheat,power,hardware")
    parser.add_argument("--verbose", action="store_true")
    args = parser.parse_args(argv)

    sim = Sim(args.frequency, args.voltage,
              args.power_target if args.mode == "braiinsos" else 0.0)
    sim.arm_drop(args.drop_at, args.drop_seconds)
    sim.overclock_enabled = not args.overclock_disabled
    sim.omit = {item.strip() for item in args.omit.split(",") if item.strip()}
    faults = {item.strip() for item in args.fault.split(",") if item.strip()}
    sim.overheat = "overheat" in faults
    sim.power_fault = 1 if "power" in faults else 0
    sim.hardware_fault = 1 if "hardware" in faults else 0

    if args.mode == "cgminer":
        server, _ = start_cgminer(args.host, args.port, args.verbose)
        address = server.server_address
        print(f"mock cgminer listening on tcp://{address[0]}:{address[1]}")
        print(f"  try: python sweetspot.py scan {address[0]}:{address[1]}")
    else:
        server, _, _ = start_http(args.mode, args.host, args.port, sim, args.auth, args.verbose)
        address = server.server_address
        print(f"mock {args.mode} miner listening on http://{address[0]}:{address[1]}")
        print(f"  try: python sweetspot.py scan {address[0]}:{address[1]}")
        print(f"       python sweetspot.py run  {address[0]}:{address[1]}")
        print(f"  frequency {args.frequency:g} MHz, voltage {args.voltage:g} mV, "
              f"power target {args.power_target:g} W")
    print("ctrl+c to stop")
    try:
        while True:
            time.sleep(0.5)
    except KeyboardInterrupt:
        print("\nstopping")
        server.shutdown()
        server.server_close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
