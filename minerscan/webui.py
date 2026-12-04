"""Web console for the universal sweet-spot tool.

Two pages, no build step, standard library only:

``GET /network``
    Streams the ``network-report.html`` that ``discover`` already wrote.  The
    page is never modified or regenerated here.

``GET /miner/<ip>``
    Builds one sweet-spot page for that miner from the same pieces the CLI
    uses: ``detect()``, the firmware adapter's ``read()``, the sweep planner
    and the stored ``runs/<ip>_*/run.json``.

Starting a sweep is the one action that writes to a miner.  It never does so
in-process: ``POST /start`` spawns ``sweetspot.py run`` in the background,
without opening a console window, with the CLI's own confirmation bypassed
only because the browser button already asked.  That process snapshots,
guards and restores the original settings exactly as a manual run does.
Saving a winning point is a separate action: ``POST /save`` spawns
``sweetspot.py save`` only for a run that finished cleanly with verified
originals, and only after the page asks again.  No run ever saves
automatically.
``POST /stop`` drops a stop file that the engine checks on every point, settle
tick and measurement sample, so the normal interrupt/restore path still runs.
A persistent ``console.log`` per run feeds the browser's Sweet Spot run log.

Live numbers and the firmware log are separate read-only channels:
``GET /live?ip=`` re-reads the adapter, and ``GET /minerlog/<ip>`` /
``/minerlog/<ip>/stream`` follow the miner's own WebSocket log stream.
"""

from __future__ import annotations

import html
import http.client
import ipaddress
import json
import os
import re
import secrets
import socket
import subprocess
import sys
import threading
import time
import webbrowser
from datetime import datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Callable, Dict, List, Optional, Tuple
from urllib.parse import parse_qs, urlsplit

from . import brand
from . import console_state
from . import detect as detect_mod
from . import minerlog
from . import qr as qr_mod
from . import report as report_mod
from . import sweep
from .settings import axeos_limits
from .util import num

HERE = os.path.dirname(os.path.abspath(__file__))
#: Read-only bundled data (PyInstaller extraction dir); equals HERE when running
#: from source.  ``SWEETSPOT_HOME`` is set by ``sweetspot.py`` so that a frozen
#: build keeps runs/, devices/ and the report next to the EXE, not in the
#: temporary extraction folder.
BUNDLE = getattr(sys, "_MEIPASS", "")
ROOT = os.environ.get("SWEETSPOT_HOME") or os.path.dirname(HERE)

DEFAULT_HOST = "127.0.0.1"
DEFAULT_PORT = 8765
#: The console owns miner-control routes, so it must never listen on a network
#: interface.  The server is AF_INET, so only these two IPv4 loopback names are
#: accepted; IPv6 and other 127/8 addresses are refused rather than bound with
#: the wrong socket family or rejected by the origin guard after binding.
LOOPBACK_HOSTS = ("127.0.0.1", "localhost")
#: The interface and port ``serve()`` actually bound to.  Pages use these, not
#: the requested port, so every generated link follows a fallback port.
BOUND_HOST = DEFAULT_HOST
BOUND_PORT = 0
#: Number of consecutive ports tried before the OS-assigned port 0.  This is a
#: module value for tests and can be overridden per process with the
#: ``SWEETSPOT_PORT_FALLBACK_COUNT`` environment variable.
PORT_FALLBACK_COUNT = 8
SERVER_IDENTITY = "SweetspotConsole/1.0"
#: Optional hook set by ``sweetspot.py`` so a frozen EXE can show a message box
#: when no console window is available.
startup_error_hook: Optional[Callable[[str], None]] = None
REPORT_NAME = "network-report.html"
RUNS_DIR = os.path.join(ROOT, "runs")
DEVICES_DIR = os.path.join(ROOT, "devices")

#: The 480x480 animation from the Desktop, used unmodified.  The 64x64 copy
#: inside the project is only a fallback for when the Desktop file is gone.
DESKTOP_GIF = os.path.join(
    os.path.expanduser("~"), "OneDrive", "Desktop", brand.GIF_NAME
)

_gif_cache: Dict[str, Any] = {}
_gif_lock = threading.Lock()

#: The looping header clip that replaces the "Universal Miner / Sweet-Spot
#: Console" text on the miner pages.  A copy lives next to the tool so the
#: console keeps working if the original Desktop file is moved.
VIDEO_NAME = "brand.mp4"
VIDEO_CANDIDATES = (
    os.path.join(ROOT, VIDEO_NAME),
    os.path.join(ROOT, "assets", VIDEO_NAME),
    os.path.join(HERE, VIDEO_NAME),
    os.path.join(BUNDLE, VIDEO_NAME) if BUNDLE else "",
)
_video_cache: Dict[str, Any] = {}
_video_lock = threading.Lock()

RUN_PY = os.path.join(ROOT, "sweetspot.py")
LOG_NAME = "console.log"
STOP_NAME = "stop.request"
ANSI_RE = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]")
START_TOKEN = secrets.token_urlsafe(18)
_start_lock = threading.Lock()

#: Discovery is slow (port scan + firmware probes + two API calls), so the
#: console reuses a recent result for its fast /live polling.  A live reading
#: is never taken from this cache - only the adapter/capabilities are reused,
#: and every number still comes from a fresh firmware API call.
DETECT_CACHE_SECONDS = 20.0
_detect_cache: Dict[str, Dict[str, Any]] = {}
_detect_lock = threading.Lock()
_ip_locks: Dict[str, threading.Lock] = {}


def invalidate_detection(ip: str) -> None:
    with _detect_lock:
        _detect_cache.pop(ip, None)


def read_lock(ip: str) -> threading.Lock:
    with _detect_lock:
        lock = _ip_locks.get(ip)
        if lock is None:
            lock = _ip_locks[ip] = threading.Lock()
        return lock


def detection_for(ip: str, settings: Dict[str, Any], timeout: float = 4.0,
                  max_age: float = DETECT_CACHE_SECONDS, force: bool = False) -> Any:
    """``detect()`` with a short cache, so /live does not rescan every 2 s."""
    now = time.time()
    if not force:
        with _detect_lock:
            hit = _detect_cache.get(ip)
        if hit and (now - float(hit.get("at") or 0)) < max_age:
            return hit["detection"]
    detection = detect_mod.detect(ip, settings=settings, verbose=False, timeout=timeout)
    with _detect_lock:
        _detect_cache[ip] = {"detection": detection, "at": time.time()}
        while len(_detect_cache) > 48:
            oldest = min(_detect_cache, key=lambda key: _detect_cache[key]["at"])
            if oldest == ip:
                break
            _detect_cache.pop(oldest, None)
    return detection


# --------------------------------------------------------------------- helpers
def _load_json(path: str) -> Optional[Dict[str, Any]]:
    try:
        with open(path, "r", encoding="utf-8") as handle:
            data = json.load(handle)
        return data if isinstance(data, dict) else None
    except (OSError, ValueError):
        return None


def _short(text: Any, limit: int = 220) -> str:
    value = " ".join(str(text or "").split())
    return value if len(value) <= limit else value[: limit - 1] + "\u2026"


def esc(value: Any) -> str:
    return html.escape(str(value if value is not None else ""))


def fmt(value: Any, digits: int = 1) -> str:
    number = num(value, None) if value is not None else None
    if number is None:
        return "\u2014"
    return f"{number:,.{digits}f}"


def _big_num(value: Any) -> str:
    """Compact 54.6 G / 1.2 T form for the share and difficulty chips."""
    number = num(value, None)
    if number is None:
        return "\u2014"
    size = abs(number)
    if size >= 1e12:
        return f"{number / 1e12:.2f} T"
    if size >= 1e9:
        return f"{number / 1e9:.1f} G"
    if size >= 1e6:
        return f"{number / 1e6:.1f} M"
    if size >= 1e3:
        return f"{number / 1e3:.1f} k"
    return str(int(number))


def _lan_ip() -> str:
    """Best-effort LAN address of this machine, without DNS traffic.

    Connecting a UDP socket only asks the routing table which local address
    would reach the internet; it sends no packet.  Fall back to the hostname
    when there is no route (fully offline machine).
    """
    try:
        probe = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            probe.connect(("8.8.8.8", 80))
            address = str(probe.getsockname()[0])
        finally:
            probe.close()
        if address and not address.startswith("127.") and not address.startswith("169.254."):
            return address
    except OSError:
        pass
    try:
        address = socket.gethostbyname(socket.gethostname())
        if address and not address.startswith("127."):
            return address
    except OSError:
        pass
    return ""


_WIFI_CACHE: Dict[str, Any] = {"value": None, "at": 0.0}


def _wifi_name() -> str:
    """The Windows Wi-Fi SSID for the phone card, cached for two minutes."""
    if _WIFI_CACHE["value"] is not None and time.time() - float(_WIFI_CACHE["at"]) < 120.0:
        return str(_WIFI_CACHE["value"])
    name = ""
    if os.name == "nt":
        try:
            out = subprocess.run(
                ["netsh", "wlan", "show", "interfaces"],
                capture_output=True, text=True, errors="replace", timeout=2.0,
                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
            ).stdout
            for line in out.splitlines():
                if "SSID" in line and "BSSID" not in line:
                    name = line.split(":", 1)[-1].strip()
                    break
        except (OSError, subprocess.SubprocessError):
            name = ""
    _WIFI_CACHE["value"] = name
    _WIFI_CACHE["at"] = time.time()
    return name


def _qr_svg(text: str) -> str:
    """Inline SVG QR code, built with no third-party packages.

    The encoder lives in ``minerscan.qr`` so it also works in the frozen
    EXE, where OpenCV is not bundled.  Returns an empty string only if the
    text is too long to fit a QR code; the phone card still shows the link.
    """
    try:
        matrix = qr_mod.matrix_for(text)
    except Exception:
        return ""
    if not matrix:
        return ""
    rows, cols = len(matrix), len(matrix[0])
    cells: List[str] = []
    for y, row in enumerate(matrix):
        for x, dark in enumerate(row):
            if dark:
                cells.append(f"M{x} {y}h1v1h-1z")
    if not cells:
        return ""
    return (
        f'<svg class="pc-qr-svg" viewBox="0 0 {cols} {rows}" role="img" '
        f'aria-label="QR code for {esc(text)}" shape-rendering="crispEdges">'
        f'<rect width="{cols}" height="{rows}" fill="#fff"></rect>'
        f'<path d="{"".join(cells)}" fill="#04121f"></path></svg>'
    )


def knob_of(caps: Any, key: str) -> Any:
    try:
        return caps.knob(key) if caps is not None else None
    except Exception:
        return None


def offset(ip: str) -> Optional[Dict[str, Any]]:
    """Stored detection for an offline miner, if one was saved before."""
    if not os.path.isdir(DEVICES_DIR):
        return None
    for name in (f"{ip}_80.json", f"{ip}.json"):
        data = _load_json(os.path.join(DEVICES_DIR, name))
        if not data:
            continue
        detection = data.get("detection")
        if isinstance(detection, dict):
            return detection
    return None


def latest_run(ip: str) -> Optional[Dict[str, Any]]:
    """Newest saved run for this miner, with the CLI's own recommendation."""
    if not os.path.isdir(RUNS_DIR):
        return None
    best: Optional[Tuple[Tuple[str, float], str, Dict[str, Any]]] = None
    for name in os.listdir(RUNS_DIR):
        if not name.startswith(f"{ip}_"):
            continue
        path = os.path.join(RUNS_DIR, name, "run.json")
        if not os.path.isfile(path):
            continue
        data = _load_json(path)
        if not data:
            continue
        key = (str(data.get("started") or ""), os.path.getmtime(path))
        if best is None or key > best[0]:
            best = (key, path, data)
    if best is None:
        return None
    _, path, data = best
    results = [row for row in (data.get("results") or []) if isinstance(row, dict)]
    recommendation = None
    try:
        recommendation = report_mod.recommendations(results)
    except Exception:
        recommendation = None
    status = str(data.get("status") or "unknown")
    stale = False
    # A console start records a lock while the child is alive. If that lock is
    # gone and the file has not been touched for a while, "running" is a
    # crashed run rather than a live one. Give a CLI-started run 90 s of grace
    # before calling it stale.
    if status == "running" and not active_run(ip):
        try:
            age = time.time() - os.path.getmtime(path)
        except OSError:
            age = 0.0
        if age > 90:
            status, stale = "interrupted", True
    return {
        "folder": os.path.basename(os.path.dirname(path)),
        "path": os.path.relpath(os.path.dirname(path), ROOT),
        "status": status,
        "stale": stale,
        "started": str(data.get("started") or ""),
        "updated": str(data.get("updated") or ""),
        "restored": data.get("restored"),
        "restore_error": _short(data.get("restore_error"), 160),
        "saved_label": str(data.get("saved_label") or ""),
        "save_error": _short(data.get("save_error"), 200),
        "stop_reason": _short(data.get("stop_reason"), 200),
        "original": data.get("original") or {},
        "results": results,
        "recommendation": recommendation,
    }


# ------------------------------------------------------------------ live runs
def _safe_name(text: Any) -> str:
    cleaned = [c if (c.isalnum() or c in "-_.") else "_" for c in str(text)]
    return "".join(cleaned).strip("_") or "device"


def _active_path(ip: str) -> str:
    return os.path.join(RUNS_DIR, f".active-{ip}.json")


def _read_active(ip: str) -> Optional[Dict[str, Any]]:
    return _load_json(_active_path(ip))


def _pid_alive(pid: Any) -> bool:
    try:
        number = int(pid)
    except (TypeError, ValueError):
        return False
    if number <= 0:
        return False
    if os.name == "nt":
        try:
            import ctypes

            handle = ctypes.windll.kernel32.OpenProcess(0x1000, False, number)
            if handle:
                ctypes.windll.kernel32.CloseHandle(handle)
                return True
            return False
        except Exception:
            return False
    try:
        os.kill(number, 0)
    except OSError:
        return False
    return True


def active_run(ip: str) -> Optional[Dict[str, Any]]:
    """The lock created by ``POST /start``, if that process is still alive."""
    data = _read_active(ip)
    if not data:
        return None
    if _pid_alive(data.get("pid")):
        return data
    try:
        os.remove(_active_path(ip))
    except OSError:
        pass
    return None


def run_folder(ip: str) -> Optional[str]:
    """Newest ``runs/<ip>_*`` folder, whether finished or still writing."""
    if not os.path.isdir(RUNS_DIR):
        return None
    best: Optional[Tuple[float, str]] = None
    for name in os.listdir(RUNS_DIR):
        if not name.startswith(f"{ip}_"):
            continue
        folder = os.path.join(RUNS_DIR, name)
        path = os.path.join(folder, "run.json")
        if not os.path.isfile(path):
            continue
        try:
            key = (os.path.getmtime(path), folder)
        except OSError:
            continue
        if best is None or key > best:
            best = key
    return best[1] if best else None


def report_folder(ip: str) -> Optional[str]:
    """Newest ``runs/<ip>_*`` folder that actually contains a report."""
    if not os.path.isdir(RUNS_DIR):
        return None
    best: Optional[Tuple[float, str]] = None
    for name in os.listdir(RUNS_DIR):
        if not name.startswith(f"{ip}_"):
            continue
        folder = os.path.join(RUNS_DIR, name)
        path = os.path.join(folder, "report.html")
        if not os.path.isfile(path):
            continue
        try:
            key = (os.path.getmtime(path), folder)
        except OSError:
            continue
        if best is None or key > best:
            best = key
    return best[1] if best else None


ACTIVITY_LABELS = {
    "running": "test in progress",
    "stopping": "stop requested, finishing the current step safely",
    "done": "test finished",
    "failed": "test failed",
    "stopped": "test stopped",
    "waiting": "waiting to be tested",
}


def activity_state(state: Dict[str, Any]) -> str:
    """One of running/stopping/done/failed/stopped/waiting.

    This is the only mapping used by the miner page, the network page and
    ``/status``, so the indicator always follows the real run lifecycle (the
    run lock, the stop file, run.json) instead of a page-local timer.
    """
    if state.get("running"):
        return "stopping" if state.get("stopping") else "running"
    status = str(state.get("status") or "")
    stop = str(state.get("stop_reason") or "")
    if status in ("error", "aborted"):
        return "failed"
    if status == "finished":
        if stop:
            return "stopped"
        return "done" if int(state.get("usable") or 0) > 0 else "failed"
    if status == "interrupted":
        return "stopped"
    return "waiting"


#: The status indicator is a small building-blocks animation: four little cubes
#: gather into one block, hold, then repeat.  It is drawn beside the IP in the
#: miner page header and beside every miner IP in `/network`.  Each tuple is
#: (start x, start y, block x, block y, start rotation) in the 26 px box; the
#: four block positions sit flush as an 18 px square.
_BLOCKS = (
    (-4, -4, 4, 4, -24),
    (21, -4, 13, 4, 20),
    (21, 21, 13, 13, 26),
    (-4, 21, 4, 13, -18),
)


def blocks_markup() -> str:
    """The four cubes that build one block.

    One source of truth for both pages: the miner page renders it into the
    header, and the network page's script inserts the same markup beside every
    miner IP, so the two never drift apart.
    """
    cubes = "".join(
        f'<b style="--i:{index};--sx:{sx}px;--sy:{sy}px;'
        f'--tx:{tx}px;--ty:{ty}px;--sr:{sr}deg"></b>'
        for index, (sx, sy, tx, ty, sr) in enumerate(_BLOCKS)
    )
    return f'<span class="ul-blocks" aria-hidden="true">{cubes}</span>'


def activity(ip: str, state: str = "waiting") -> str:
    """The compact indicator shown beside a miner's IP address."""
    label = ACTIVITY_LABELS.get(state, state)
    return (
        f'<span class="ul-status is-{esc(state)}" data-ul-ip="{esc(ip)}"'
        f' role="img" aria-label="{esc(label)}">{blocks_markup()}</span>'
    )


def run_state(ip: str) -> Dict[str, Any]:
    """Everything the live-log poller needs. Reads local files only."""
    active = active_run(ip)
    folder = (active or {}).get("outdir") or run_folder(ip)
    data = _load_json(os.path.join(folder, "run.json")) if folder else None
    results = [row for row in ((data or {}).get("results") or []) if isinstance(row, dict)]
    # While a run is active only that run's own report is relevant. When idle,
    # the newest report that actually exists is the one Open report will serve.
    report = bool(folder and os.path.isfile(os.path.join(folder, "report.html")))
    if not active and not report:
        report = bool(report_folder(ip))
    log_path = (active or {}).get("log") or (
        os.path.join(folder, LOG_NAME) if folder else ""
    )
    status = str((data or {}).get("status") or "")
    running = bool(active)
    # A run.json left at "running" with no live console process is a crashed or
    # killed run, not an active one. Never present that as still running.
    stale = bool(status == "running" and not running)
    if stale:
        status = "interrupted"
    stopping = bool(running and (active or {}).get("stop") and os.path.exists((active or {}).get("stop") or ""))
    phase = "stopping" if stopping else ("running" if running else (status or "idle"))
    # A winning point can only be saved from a run that finished cleanly, left
    # verified originals in place, was not interrupted, and has a recommendation.
    try:
        has_recommendation = bool(report_mod.recommendations(results))
    except Exception:
        has_recommendation = False
    save_ready = bool(
        not running
        and not stale
        and status == "finished"
        and not str((data or {}).get("stop_reason") or "")
        and (data or {}).get("restored") is True
        and not (data or {}).get("restore_error")
        and not (data or {}).get("saved_label")
        and has_recommendation
    )
    usable = sum(
        1 for row in results
        if row.get("verdict") == "OK"
        and num(row.get("j_per_th"), 0) > 0
        and num(row.get("hashrate_th"), 0) > 0
    )
    state: Dict[str, Any] = {
        "ok": True,
        "ip": ip,
        "running": running,
        "stopping": stopping,
        "stale": stale,
        "phase": phase,
        "pid": (active or {}).get("pid"),
        "folder": os.path.basename(folder) if folder else "",
        "status": status or ("running" if running else "idle"),
        "started": str((data or {}).get("started") or ""),
        "updated": str((data or {}).get("updated") or ""),
        "stop_reason": _short((data or {}).get("stop_reason"), 240),
        "restored": (data or {}).get("restored"),
        "restore_error": _short((data or {}).get("restore_error"), 160),
        "saved_point": (data or {}).get("saved_point"),
        "saved_label": str((data or {}).get("saved_label") or ""),
        "save_error": _short((data or {}).get("save_error"), 200),
        "save_ready": save_ready,
        "points": len(results),
        "usable": usable,
        "report": report,
        "has_log": bool(log_path and os.path.isfile(log_path)),
        "log": log_path,
    }
    state["activity"] = activity_state(state)
    state["activity_label"] = ACTIVITY_LABELS.get(state["activity"], state["activity"])
    return state


def tail_log(path: str, limit: int = 400) -> List[str]:
    if not path or not os.path.isfile(path):
        return []
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as handle:
            lines = handle.readlines()
    except OSError:
        return []
    cleaned = [ANSI_RE.sub("", line.rstrip("\r\n")) for line in lines[-limit:]]
    return cleaned


def overclock_disabled(detection: Any) -> bool:
    """True when AxeOS reports ``overclockEnabled = 0``.

    A zero flag is a firmware lock. The adapter refuses to expose writable
    frequency/voltage knobs and refuses every write while it is set, and the
    console uses this to block Start with an explicit reason. It is never
    treated as an overridable hint.
    """
    info = getattr(getattr(detection, "adapter", None), "info", None) or {}
    value = info.get("overclockEnabled")
    if value is not None:
        try:
            return float(value) == 0
        except (TypeError, ValueError):
            return str(value).strip().lower() in ("0", "false", "off", "no")
    for item in list(getattr(getattr(detection, "info", None), "notes", []) or []):
        if "overclockEnabled = 0" in str(item):
            return True
    return False


def start_block_reason(c: Dict[str, Any]) -> str:
    """Why Start must stay disabled for this snapshot (empty means allowed)."""
    if not c.get("reachable"):
        return "The miner is not answering, so a run cannot be started."
    if c.get("auth_required"):
        return "The firmware needs a login. Start from the CLI with --user/--password."
    support = c.get("support") or {}
    if support and not support.get("allowed"):
        return ("This exact device/firmware is not verified for tuning, so it is "
                "read-only: " + str(support.get("reason") or "no verified identity"))
    if c.get("overclock_disabled"):
        return ("The firmware reports overclockEnabled = 0. All frequency/voltage "
                "sweeps are refused; firmware restrictions are never overridden.")
    reasons = [str(item) for item in (c.get("refusal_reasons") or []) if item]
    if reasons:
        return reasons[0]
    if c.get("programmable") is False:
        return "This device did not pass the safety checks, so a run cannot be started."
    caps = c.get("caps")
    if caps is None or not getattr(caps, "writable_knobs", []):
        return "This firmware exposes no writable frequency, voltage or power knob."
    if c.get("plan_error"):
        return f"The sweep plan could not be generated: {c['plan_error']}"
    preview = (c.get("plan") or {}).get("preview") or {}
    if not preview.get("points"):
        limits = axeos_limits(c.get("settings") or {})
        return ("The planner found no testable point at or above the "
                f"{limits['frequency_floor']:g} MHz / {limits['voltage_floor']:g} mV "
                "hard safety floor.")
    return ""


def run_controls(c: Dict[str, Any], ip: str) -> str:
    reason = start_block_reason(c)
    running = active_run(ip)
    blocked = reason or ("A run is already active for this miner." if running else "")
    start_attr = (
        f' aria-disabled="true" data-block="{esc(blocked)}" title="{esc(blocked)}"'
        if blocked else ' aria-disabled="false"'
    )
    stop_attr = (
        ' aria-disabled="false" title="Stop the active run and restore the original settings."'
        if running else
        ' aria-disabled="true" title="No run is active. Start one first."'
    )
    report = c.get("run") or {}
    if running:
        report_exists = bool(
            running.get("outdir")
            and os.path.isfile(os.path.join(str(running["outdir"]), "report.html"))
        )
    else:
        report_exists = bool(report_folder(ip))
    plan = (c.get("plan") or {}).get("preview") or {}
    points = plan.get("points")
    save_ready = bool(
        not running
        and report_exists
        and str(report.get("status") or "") == "finished"
        and not report.get("stop_reason")
        and report.get("restored") is True
        and not report.get("restore_error")
        and not report.get("saved_label")
        and report.get("recommendation")
        and (report.get("results") or [])
    )
    if reason:
        hint = reason
    elif running:
        hint = "A run is already active for this miner. Use Stop to end it and restore the originals."
    else:
        hint = (
            f"The CLI will test {points} planned point(s), write them one at a time, "
            "restore the original settings, and stop there. Saving a winner is a "
            "separate, confirmed step. Its output appears in the Sweet Spot run log below."
            if points else
            "The CLI writes each planned point and restores the original settings. "
            "Saving a winner is a separate, confirmed step."
        )
        if report.get("saved_label"):
            hint = (f"Saved to the miner: {report['saved_label']} (most efficient point, confirmed). "
                    + hint)
        elif report.get("save_error"):
            hint = (f"The last run could not save its best point ({report['save_error']}); "
                    "the original settings are still in place. " + hint)
    report_href = f'/report/{esc(ip)}'
    report_tip = (
        "Open the latest report for this miner."
        if report_exists else
        "No report exists yet. Open to see what is missing."
    )
    report_class = "btn ghost" + ("" if report_exists else " missing")
    warn_html = (
        f'<div class="runwarn" id="runWarn" role="alert"><b>Start is blocked.</b> {esc(reason)}</div>'
        if reason else ""
    )
    return (
        warn_html +
        f'<div class="runbar" id="runbar" data-ip="{esc(ip)}" data-token="{esc(START_TOKEN)}"'
        f' data-can-start="{0 if reason else 1}" data-block-reason="{esc(reason)}"'
        f' data-running="{1 if running else 0}">'
        '<div class="runbar-main">'
        f'<button class="btn primary" id="startBtn" type="button"{start_attr}>Start Sweet Spot</button>'
        f'<button class="btn danger" id="stopBtn" type="button"{stop_attr}>Stop</button>'
        '<button class="btn" id="saveBtn" type="button" style="display:none"'
        ' title="Save the winning point of the last finished run. Asks again before writing.">'
        'Save best point</button>'
        f'<a class="{report_class}" id="reportBtn" href="{report_href}" target="_blank" rel="noopener"'
        f' title="{esc(report_tip)}">Open report</a>'
        '<span class="runstate" id="runState">checking run status\u2026</span>'
        "</div>"
        f'<div class="runhint" id="runHint">{esc(hint)}</div>'
        "</div>"
    )


def _setting_label(row: Dict[str, Any]) -> str:
    parts: List[str] = []
    for key, unit in (("frequency", "MHz"), ("coreVoltage", "mV"), ("power_target", "W")):
        value = row.get(key)
        if value is None:
            continue
        try:
            parts.append(f"{float(value):,.0f} {unit}")
        except (TypeError, ValueError):
            continue
    return " @ ".join(parts)


def run_log_card(c: Dict[str, Any], ip: str) -> str:
    report = c.get("run") or {}
    rows: List[str] = []
    if report:
        rec = report.get("recommendation") or {}
        best = rec.get("efficiency") or rec.get("balanced") or {}
        folder = report.get("folder") or "—"
        rows.append(
            f'<div class="runrow"><span>Last run</span><b>{esc(folder)}</b></div>'
            f'<div class="runrow"><span>Status</span><b>{esc(report.get("status") or "unknown")}</b></div>'
            f'<div class="runrow"><span>Points tested</span><b>{esc(len(report.get("results") or []))}</b></div>'
        )
        if best:
            detail = _setting_label(best)
            if detail:
                rows.append(
                    f'<div class="runrow"><span>Best efficiency</span><b>{esc(detail)}</b></div>'
                )
        if report.get("stop_reason"):
            rows.append(
                f'<div class="runrow"><span>Stop reason</span><b>{esc(report.get("stop_reason"))}</b></div>'
            )
        if report.get("saved_label"):
            rows.append(
                f'<div class="runrow"><span>Saved to miner</span><b>{esc(report.get("saved_label"))}</b></div>'
            )
        elif report.get("save_error"):
            rows.append(
                f'<div class="runrow"><span>Not saved</span><b>{esc(report.get("save_error"))}</b></div>'
            )
        rows.append(
            f'<div class="runrow"><span>Restored</span><b>{esc("yes" if report.get("restored") else "no")}</b></div>'
        )
    summary = "".join(rows) or '<div class="runrow"><span>Last run</span><b>none yet</b></div>'
    return (
        '<div class="card logcard"><div class="card-head"><div>'
        '<div class="card-title">Sweet Spot run log</div>'
        '<div class="card-sub">output of the sweep CLI, from runs/&lt;ip&gt;_*/console.log</div></div>'
        f'<div class="chips" id="runChips">{chip("idle", "slate")}</div></div>'
        f'<div class="runsum" id="runSummary">{summary}</div>'
        f'<pre class="log" id="runLog" data-ip="{esc(ip)}">waiting for a run\u2026</pre>'
        "</div>"
    )


def miner_log_card(c: Dict[str, Any], ip: str) -> str:
    """The firmware's own log, streamed from the miner, labelled separately."""
    source = c.get("telemetry") or {}
    supported = bool(source.get("log_supported"))
    endpoint = str(source.get("log_url") or "")
    note = str(source.get("log_note") or "")
    if supported:
        sub = f'live firmware stream from <code>{esc(endpoint)}</code>'
        placeholder = "connecting to the firmware log stream\u2026"
        foot = ("Lines appear here only when the firmware sends them. Reconnecting is automatic; "
                "the buffer is cleared when the console restarts.")
        state_text = "connecting"
    else:
        sub = "this firmware exposes no live log stream"
        placeholder = "No live firmware log endpoint is known for this firmware."
        foot = note or ("The Sweet Spot run log above is this tool's own output, not the firmware log.")
        state_text = "unavailable"
    return (
        f'<div class="card logcard" id="minerLogCard" data-log-supported="{"1" if supported else "0"}" '
        f'data-log-url="{esc(endpoint)}" data-ip="{esc(ip)}"><div class="card-head"><div>'
        '<div class="card-title">Miner Logs</div>'
        f'<div class="card-sub">{sub}</div></div>'
        f'<div class="chips"><span id="minerLogState" class="chip slate">{state_text}</span>'
        '<span id="minerLogCount" class="chip slate">0 lines</span></div></div>'
        f'<pre class="log minerlog" id="minerLog" aria-live="polite">{esc(placeholder)}</pre>'
        f'<div class="card-foot" id="minerLogFoot">{esc(foot)}</div>'
        "</div>"
    )


def log_cards(c: Dict[str, Any], ip: str) -> str:
    return run_log_card(c, ip) + miner_log_card(c, ip)


# ------------------------------------------------------------------ collection
def _console_dict(ip: str, settings: Dict[str, Any], started: float, **values: Any) -> Dict[str, Any]:
    data: Dict[str, Any] = {
        "ip": ip,
        "target": f"{ip}:80",
        "reachable": False,
        "open_ports": [],
        "auth_required": False,
        "error": "",
        "warnings": [],
        "summary": {},
        "firmware": {},
        "caps": None,
        "overclock_disabled": False,
        "reading": None,
        "read_error": "",
        "read_at": None,
        "telemetry": {},
        "plan": None,
        "plan_error": "",
        "run": latest_run(ip),
        "stored": offset(ip),
        "settings": settings,
        "captured": datetime.now(),
        "elapsed": max(0.0, time.time() - started),
    }
    data.update(values)
    return data


def collect(ip: str, settings: Dict[str, Any], timeout: float = 4.0,
            detection: Any = None) -> Dict[str, Any]:
    """One read-only snapshot of everything the console will show."""
    started = time.time()
    try:
        if detection is None:
            detection = detection_for(ip, settings, timeout=timeout)
    except Exception as exc:  # a half-open port can raise deep inside urllib
        return _console_dict(
            ip,
            settings,
            started,
            error=f"the probe failed before the firmware could be identified: {_short(exc, 240)}",
        )
    summary = detect_mod.detection_summary(detection)
    caps = detection.capabilities
    telemetry = {}
    adapter = getattr(detection, "adapter", None)
    if adapter is not None:
        try:
            telemetry = adapter.telemetry_source()
        except Exception:
            telemetry = {}

    read: Any = None
    read_error = ""
    read_at: Optional[float] = None
    if adapter is not None and detection.open_ports:
        try:
            with read_lock(ip):
                read = adapter.read()
            read_at = time.time()
        except Exception as exc:  # adapter already raises typed errors; be safe
            read_error = _short(exc)
            invalidate_detection(ip)

    plan: Optional[Dict[str, Any]] = None
    plan_error = ""
    if caps is not None and caps.writable_knobs:
        try:
            planner = sweep.make_planner(caps, settings)
            plan = {
                "mode": planner.mode,
                "label": planner.label,
                "preview": planner.preview(),
                "initial": planner.initial(),
            }
        except Exception as exc:
            plan_error = _short(exc)

    return _console_dict(
        ip,
        settings,
        started,
        target=getattr(detection, "target", f"{ip}:80"),
        reachable=bool(detection.open_ports),
        open_ports=list(detection.open_ports),
        auth_required=bool(detection.auth_required),
        error=_short(detection.error, 300),
        warnings=[_short(item, 220) for item in detection.warnings],
        summary=summary,
        firmware=summary.get("firmware") or {},
        programmable=bool(getattr(detection, "programmable", False)),
        support=summary.get("support") or {},
        refusal_reasons=[
            _short(item, 240)
            for item in (getattr(detection, "refusal_reasons", None) or [])
        ],
        caps=caps,
        overclock_disabled=overclock_disabled(detection),
        reading=read,
        read_error=read_error,
        read_at=read_at,
        telemetry=telemetry,
        plan=plan,
        plan_error=plan_error,
        stored=None if detection.open_ports else offset(ip),
    )


# ----------------------------------------------------------------------- style
CSS = """
:root{
  --bg:#05080f;--panel:#0b1220;--line:rgba(126,164,214,.14);--line-soft:rgba(126,164,214,.07);
  --text:#e7eefc;--muted:#8aa0bf;--dim:#657c9c;--cyan:#22d3ee;--violet:#a78bfa;
  --green:#34d399;--amber:#fbbf24;--rose:#fb7185;
  --mono:"Cascadia Mono","JetBrains Mono",Consolas,"Liberation Mono",monospace;
  --sans:"Segoe UI Variable Display","Segoe UI",Inter,system-ui,-apple-system,sans-serif;
  --radius:18px;--shadow:0 24px 60px -34px rgba(0,0,0,.95);
}
*{box-sizing:border-box}
html{scroll-behavior:smooth}
body{margin:0;background:var(--bg);color:var(--text);font-family:var(--sans);-webkit-font-smoothing:antialiased;min-height:100vh;overflow-x:hidden}
body::before{content:"";position:fixed;inset:0;z-index:-3;pointer-events:none;background:
  radial-gradient(900px 520px at 12% -8%,rgba(34,211,238,.16),transparent 62%),
  radial-gradient(820px 560px at 88% 4%,rgba(168,85,247,.15),transparent 62%),
  radial-gradient(760px 560px at 62% 92%,rgba(232,121,249,.09),transparent 65%),
  linear-gradient(180deg,#060b15 0%,#05080f 48%,#04070d 100%)}
body::after{content:"";position:fixed;inset:0;z-index:-2;pointer-events:none;opacity:.5;background-image:
  linear-gradient(rgba(126,164,214,.045) 1px,transparent 1px),
  linear-gradient(90deg,rgba(126,164,214,.045) 1px,transparent 1px);
  background-size:64px 64px;mask-image:radial-gradient(1200px 700px at 50% 0%,#000 0%,transparent 78%)}
a{color:inherit}
.wrap{max-width:1320px;margin:0 auto;padding:0 28px}
.strip{background:linear-gradient(90deg,rgba(34,211,238,.13),rgba(167,139,250,.12));border-bottom:1px solid rgba(34,211,238,.18);
  font:10px/1.4 var(--mono);letter-spacing:.11em;text-transform:uppercase;color:#c8e9f2}
.strip .wrap{display:flex;justify-content:space-between;gap:16px;padding-top:7px;padding-bottom:7px}
.strip b{color:#fff;font-weight:600}
.strip .right{color:#9fc4d0;white-space:nowrap}
.top{position:sticky;top:0;z-index:30;background:rgba(5,9,17,.78);backdrop-filter:blur(18px);-webkit-backdrop-filter:blur(18px);border-bottom:1px solid var(--line)}
.top .wrap{display:flex;align-items:center;gap:18px;height:70px}
.brand{display:flex;align-items:center;gap:12px;text-decoration:none;min-width:0}
.brand img{width:40px;height:40px;border-radius:11px;object-fit:cover;border:1px solid rgba(34,211,238,.3);background:#07101d;
  box-shadow:0 0 22px -6px rgba(34,211,238,.45)}
.brand video{height:52px;width:400px;max-width:calc(100vw - 240px);display:block;border-radius:11px;object-fit:cover;
  border:1px solid rgba(34,211,238,.3);background:#07101d;box-shadow:0 0 22px -6px rgba(34,211,238,.45)}
.brand .name{display:flex;flex-direction:column;gap:3px;line-height:1}
.brand .name b{font-size:14.5px;font-weight:650;letter-spacing:-.01em;white-space:nowrap}
.brand .name span{font:9px var(--mono);letter-spacing:.2em;color:var(--dim);text-transform:uppercase;white-space:nowrap}
.top .spacer{margin-left:auto}
.btn{display:inline-flex;align-items:center;gap:7px;border-radius:10px;padding:8px 13px;border:1px solid var(--line);
  background:rgba(255,255,255,.03);color:var(--text);font:600 10.5px var(--mono);letter-spacing:.07em;text-transform:uppercase;
  text-decoration:none;cursor:pointer;transition:.18s;white-space:nowrap}
.btn:hover{border-color:rgba(34,211,238,.4);background:rgba(34,211,238,.06)}
.btn.ghost{background:rgba(255,255,255,.02)}
.btn.primary{border-color:rgba(34,211,238,.45);background:linear-gradient(180deg,rgba(34,211,238,.18),rgba(34,211,238,.07));color:#dffaff}
.btn.primary:hover{border-color:rgba(34,211,238,.7);background:rgba(34,211,238,.16)}
.btn.danger{border-color:rgba(251,113,133,.4);background:rgba(251,113,133,.07);color:#ffd6dc}
.btn.danger:hover{border-color:rgba(251,113,133,.65);background:rgba(251,113,133,.13)}
.btn:disabled,.btn[disabled]{opacity:.45;cursor:not-allowed;border-color:var(--line);background:rgba(255,255,255,.02);color:var(--muted)}
.btn[aria-disabled="true"]{opacity:.62;border-color:var(--line);background:rgba(255,255,255,.025);color:var(--muted);cursor:pointer}
.btn[aria-disabled="true"]:hover{border-color:rgba(126,164,214,.3);background:rgba(255,255,255,.04)}
.btn.missing{opacity:.8;border-style:dashed}
.runwarn{margin:0 0 10px;border:1px solid rgba(251,191,36,.34);background:rgba(251,191,36,.09);
  color:#ffe2a8;border-radius:12px;padding:10px 13px;font-size:11.5px;line-height:1.5}
.runwarn b{color:#fff}
.runbar{display:flex;flex-direction:column;gap:7px;margin:0 0 14px;padding:12px 14px;border-radius:13px;
  border:1px solid var(--line);background:rgba(255,255,255,.025)}
.runbar-main{display:flex;align-items:center;gap:9px;flex-wrap:wrap}
.runhint{font-size:10.5px;line-height:1.5;color:var(--dim)}
.runstate{font:9.5px var(--mono);letter-spacing:.08em;text-transform:uppercase;color:var(--muted);margin-left:4px}
.runstate.bad{color:#ffb0bc}
.runstate.ok{color:#7ce7c1}
.runstate.busy{color:#8ee9f7}
.logcard{margin-bottom:14px}
pre.log{margin:0;max-height:290px;overflow:auto;padding:13px 14px;border-radius:11px;border:1px solid var(--line-soft);
  background:rgba(3,7,14,.72);font:10.5px/1.65 var(--mono);color:#b9d2ee;white-space:pre-wrap;word-break:break-word}
pre.log.minerlog{color:#c6f2de;border-color:rgba(52,211,153,.16)}
.logcard .card-foot{margin-top:9px;padding-top:9px}
#minerLogState.live{color:#7ce7c1;border-color:rgba(52,211,153,.3);background:rgba(52,211,153,.07)}
#minerLogState.bad{color:#ffb0bc;border-color:rgba(251,113,133,.32);background:rgba(251,113,133,.08)}
.stamp .age{color:#9fc4d0}
.stamp .age.bad{color:#ffb0bc}
.runsum{display:grid;gap:5px;margin-bottom:11px}
.runrow{display:flex;justify-content:space-between;gap:16px;font-size:10px;color:var(--dim)}
.runrow b{font:500 10px var(--mono);color:#a9bfd9;text-align:right;word-break:break-word}
main{padding-bottom:8px}
.eyebrow{display:flex;align-items:center;gap:9px;font:10px/1 var(--mono);letter-spacing:.17em;text-transform:uppercase;color:var(--cyan)}
.dot{width:7px;height:7px;border-radius:50%;background:var(--green);box-shadow:0 0 0 0 rgba(52,211,153,.55)}
.chip{display:inline-flex;align-items:center;gap:6px;padding:3px 9px;border-radius:99px;border:1px solid var(--line);
  background:rgba(255,255,255,.025);font:9.5px/1.6 var(--mono);letter-spacing:.09em;text-transform:uppercase;color:var(--muted);white-space:nowrap}
.chip.cyan{color:#8ee9f7;border-color:rgba(34,211,238,.3);background:rgba(34,211,238,.07)}
.chip.green{color:#7ce7c1;border-color:rgba(52,211,153,.3);background:rgba(52,211,153,.07)}
.chip.violet{color:#c8b8ff;border-color:rgba(167,139,250,.3);background:rgba(167,139,250,.08)}
.chip.amber{color:#f6d58a;border-color:rgba(251,191,36,.3);background:rgba(251,191,36,.07)}
.chip.rose{color:#ffb0bc;border-color:rgba(251,113,133,.32);background:rgba(251,113,133,.08)}
.chip.slate{color:#a8bad4;border-color:rgba(148,163,184,.22);background:rgba(148,163,184,.06)}
.back{display:inline-flex;align-items:center;gap:7px;margin:24px 0 2px;font:10px var(--mono);letter-spacing:.1em;
  text-transform:uppercase;color:var(--muted);text-decoration:none}
.back:hover{color:#fff}
.head{display:flex;justify-content:space-between;align-items:flex-end;gap:26px;padding:12px 0 22px;flex-wrap:wrap}
.head h1{margin:11px 0 7px;font-size:clamp(32px,4vw,50px);font-weight:650;letter-spacing:-.035em;line-height:1.03}
.head h1 .ip{color:var(--cyan);font-family:var(--mono);font-size:.62em;letter-spacing:-.02em;vertical-align:middle;margin-left:10px}
.head .sub{font-size:12.5px;color:var(--muted)}
.head .sub code{font:11px var(--mono);color:#c2d5ee}
.head .chips{display:flex;gap:5px;flex-wrap:wrap;margin-top:12px}
.head .side{display:flex;flex-direction:column;align-items:flex-end;gap:9px;flex:0 0 auto}
.stamp{display:flex;flex-wrap:wrap;align-items:center;justify-content:flex-end;gap:6px;font:9px var(--mono);
  letter-spacing:.1em;text-transform:uppercase;color:var(--dim)}
.stamp b{color:#cfe2f8;font-weight:600}
.banner{display:flex;gap:12px;padding:13px 15px;border-radius:13px;border:1px solid var(--line);margin-bottom:14px;
  font-size:12.5px;line-height:1.55;background:rgba(255,255,255,.02)}
.banner b{font-weight:650;color:#fff}
.banner ul{margin:5px 0 0;padding-left:16px}
.banner li{margin:2px 0}
.banner.info{background:rgba(34,211,238,.055);border-color:rgba(34,211,238,.24);color:#c7edf6}
.banner.warn{background:rgba(251,191,36,.055);border-color:rgba(251,191,36,.26);color:#f3e1b4}
.banner.bad{background:rgba(251,113,133,.06);border-color:rgba(251,113,133,.3);color:#ffd0d8}
.banner.limited{background:rgba(148,163,184,.055);border-color:rgba(148,163,184,.24);color:#c9d6e8}
.tiles{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:10px;margin-bottom:14px}
.tile{position:relative;overflow:hidden;border-radius:14px;border:1px solid var(--line);
  background:linear-gradient(165deg,rgba(17,28,49,.78),rgba(7,12,23,.86));padding:14px 16px 12px;box-shadow:var(--shadow)}
.tile .lab{font:9px var(--mono);letter-spacing:.12em;text-transform:uppercase;color:var(--dim)}
.tile .val{display:flex;align-items:baseline;gap:4px;margin-top:9px;font:600 27px/1 var(--mono);letter-spacing:-.04em;color:#fff}
.tile .val small{font:10px var(--mono);color:var(--dim)}
.tile .sub{margin-top:7px;font-size:10.5px;color:var(--dim);white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.tile.warn .val{color:#ffd784}
.tile.bad .val{color:#ff9fae}
.tile.dim .val{color:var(--dim)}
.tiles.stale .val{opacity:.35}
.liveissues{margin:0 0 14px;border:1px solid rgba(251,191,36,.34);background:rgba(251,191,36,.09);
  color:#ffe2a8;border-radius:12px;padding:10px 14px;font-size:11.5px;line-height:1.55}
.liveissues b{color:#fff}
.liveissues ul{margin:7px 0 0;padding-left:18px}
.prov-row.dim{opacity:.5}
.grid2{display:grid;grid-template-columns:minmax(0,1.5fr) minmax(310px,.85fr);gap:13px;margin-bottom:13px}
.card{position:relative;border-radius:var(--radius);border:1px solid var(--line);
  background:linear-gradient(165deg,rgba(17,28,49,.72),rgba(7,12,23,.86));box-shadow:var(--shadow);padding:19px 20px}
.card-head{display:flex;justify-content:space-between;align-items:center;gap:12px;margin-bottom:14px;flex-wrap:wrap}
.card-title{font-size:14px;font-weight:650;letter-spacing:-.01em}
.card-sub{font:9px var(--mono);letter-spacing:.11em;text-transform:uppercase;color:var(--dim);margin-top:3px}
.card-head .chips{display:flex;gap:5px;flex-wrap:wrap;justify-content:flex-end}
.chart{border-radius:11px;overflow:hidden;border:1px solid var(--line-soft);background:rgba(4,9,17,.35)}
.chart svg{display:block;width:100%;height:auto}
.chart table{padding:2px 12px}
.legend{display:flex;flex-wrap:wrap;gap:12px;margin-top:10px;font-size:10px;color:var(--dim)}
.legend span{display:inline-flex;align-items:center;gap:6px}
.legend i{width:8px;height:8px;border-radius:50%;display:inline-block}
.note{margin:10px 0 0;font-size:10.5px;line-height:1.55;color:var(--dim)}
.note b{color:#f0cd8a;font-weight:600}
.gauges{display:grid;gap:13px}
.g-head{display:flex;justify-content:space-between;gap:10px;align-items:baseline;font-size:11.5px;color:var(--muted)}
.g-head b{font:600 11px var(--mono);color:#dbe9fa}
.g-track{height:6px;margin-top:7px;border-radius:99px;background:rgba(255,255,255,.055);overflow:hidden}
.g-track i{display:block;height:100%;border-radius:99px;background:linear-gradient(90deg,#22d3ee,#3b82f6)}
.gauge.warn .g-track i{background:linear-gradient(90deg,#fbbf24,#f59e0b)}
.gauge.bad .g-track i{background:linear-gradient(90deg,#fb7185,#ef4444)}
.gauge.na .g-track i{width:0}
.g-foot{margin-top:5px;font:9px var(--mono);color:var(--dim)}
.gauge.bad .g-foot{color:#ff9fae}
.gauge.warn .g-foot{color:#f4cf86}
.card-foot{margin-top:14px;padding-top:11px;border-top:1px solid var(--line);font:9px/1.6 var(--mono);color:var(--dim)}
.plan-stats{display:flex;gap:26px;padding:0 0 14px;border-bottom:1px solid var(--line);margin-bottom:15px;flex-wrap:wrap}
.plan-stat b{display:block;font:600 23px/1 var(--mono);letter-spacing:-.03em;color:#fff}
.plan-stat span{display:block;margin-top:5px;font:9px var(--mono);letter-spacing:.1em;text-transform:uppercase;color:var(--dim)}
.stage{display:grid;grid-template-columns:30px 1fr;gap:11px;position:relative;padding-bottom:14px}
.stage::before{content:"";position:absolute;left:14px;top:31px;bottom:0;width:1px;background:var(--line)}
.stage:last-of-type::before{display:none}
.stage-no{width:30px;height:30px;border-radius:9px;display:grid;place-items:center;background:rgba(34,211,238,.075);
  border:1px solid rgba(34,211,238,.24);color:#a5effa;font:600 10.5px var(--mono)}
.stage b{display:block;font-size:12.5px;font-weight:600;line-height:1.35;padding-top:1px}
.stage span{display:block;margin-top:3px;font:9.5px var(--mono);color:var(--dim)}
.vals{display:flex;flex-wrap:wrap;gap:5px;margin-top:7px}
.vals span{font:9.5px var(--mono);padding:2px 6px;border-radius:5px;border:1px solid var(--line);color:#9fb4d0;background:rgba(255,255,255,.02)}
.safety{display:flex;flex-wrap:wrap;gap:5px;margin-top:13px;padding-top:13px;border-top:1px solid var(--line)}
.state{display:flex;gap:11px;align-items:flex-start;padding:12px 13px;border-radius:11px;
  border:1px solid rgba(251,191,36,.24);background:rgba(251,191,36,.05);margin-bottom:13px}
.state b{display:block;font-size:12.5px;font-weight:650;color:#ffe6af}
.state p{margin:4px 0 0;font-size:10.5px;line-height:1.5;color:#cbb98f}
.state.green{border-color:rgba(52,211,153,.26);background:rgba(52,211,153,.055)}
.state.green b{color:#a7f3d0}
.state.green p{color:#93c9b3}
.state.limited{border-color:rgba(148,163,184,.24);background:rgba(148,163,184,.05)}
.state.limited b{color:#d8e4f4}
.state.limited p{color:#93a8c2}
table.compare{width:100%;border-collapse:collapse}
table.compare th{text-align:left;padding:0 0 8px;border-bottom:1px solid var(--line);font:8.5px var(--mono);
  letter-spacing:.11em;text-transform:uppercase;color:var(--dim);font-weight:500}
table.compare th:last-child,table.compare td:last-child{text-align:right}
table.compare td{padding:8px 0;border-bottom:1px solid var(--line-soft);font-size:11px;color:var(--muted);vertical-align:top}
table.compare td:nth-child(2){font-family:var(--mono);color:#dce9fb;font-size:10.5px}
table.compare td:last-child{font-family:var(--mono);color:#fff;font-size:10.5px;white-space:nowrap}
table.compare tr:last-child td{border-bottom:0}
table.telemetry th:last-child,table.telemetry td:last-child{text-align:left;white-space:normal}
.compare-note{margin-top:11px;padding-top:10px;border-top:1px solid var(--line);font-size:10.5px;line-height:1.55;color:var(--dim)}
.compare-note b{color:#c8dcf5;font-weight:600}
.empty{display:flex;gap:11px;align-items:flex-start;padding:13px;border-radius:11px;border:1px dashed rgba(148,163,184,.26);background:rgba(148,163,184,.035)}
.empty b{display:block;font-size:12.5px;color:#dbe7f7;font-weight:650}
.empty p{margin:4px 0 0;font-size:10.5px;line-height:1.55;color:var(--dim)}
.limits{margin:13px 0 0;padding:0;list-style:none;display:grid;gap:7px}
.limits li{position:relative;padding-left:17px;font-size:11px;line-height:1.5;color:var(--muted)}
.limits li::before{content:"";position:absolute;left:0;top:6px;width:6px;height:6px;border-radius:2px;background:rgba(251,113,133,.7)}
.notes{margin:0;padding:0;list-style:none;display:grid;gap:8px}
.notes li{position:relative;padding-left:16px;font-size:11.5px;line-height:1.55;color:var(--muted)}
.notes li::before{content:"";position:absolute;left:0;top:6px;width:5px;height:5px;border-radius:50%;background:rgba(34,211,238,.65)}
.prov-grid{display:grid;grid-template-columns:minmax(0,1.3fr) minmax(230px,.7fr);gap:22px}
.prov{display:grid;gap:6px;align-content:start}
.prov-row{display:flex;justify-content:space-between;gap:16px;font-size:10px;color:var(--dim)}
.prov-row b{font:500 10px var(--mono);color:#a9bfd9;text-align:right;word-break:break-word}
footer{border-top:1px solid var(--line);margin-top:26px;padding:18px 0 24px;color:var(--dim);font-size:10px;line-height:1.6}
footer .wrap{display:flex;justify-content:space-between;gap:18px;flex-wrap:wrap}
footer b{color:var(--muted);font-weight:500}
.fatal{max-width:680px;margin:12vh auto;padding:26px;border-radius:var(--radius);border:1px solid var(--line);
  background:linear-gradient(165deg,rgba(17,28,49,.8),rgba(7,12,23,.9));box-shadow:var(--shadow)}
.fatal h1{margin:8px 0 10px;font-size:26px;letter-spacing:-.02em}
.fatal p{color:var(--muted);font-size:13px;line-height:1.6}
.fatal code{font:11.5px var(--mono);color:#a9e9f4;background:rgba(34,211,238,.08);padding:2px 5px;border-radius:4px}
@media (max-width:1100px){
  .grid2{grid-template-columns:1fr}
  .tiles{grid-template-columns:repeat(2,minmax(0,1fr))}
  .prov-grid{grid-template-columns:1fr}
  .head .side{align-items:flex-start}
  .stamp{justify-content:flex-start}
}
@media (max-width:720px){
  .wrap{padding:0 16px}
  .top .wrap{height:64px}
  .tiles{grid-template-columns:repeat(2,minmax(0,1fr))}
  .head h1{font-size:32px}
  .head h1 .ip{display:block;margin:6px 0 0}
  .strip .right{display:none}
  .chart{overflow-x:auto}
  .chart svg{min-width:600px}
  .plan-stats{gap:18px}
  .brand .name span{display:none}
}
@media (prefers-reduced-motion:reduce){*{transition-duration:.001ms!important;animation-duration:.001ms!important}}
"""

#: The one status indicator element shown beside a miner's IP address: its
#: colour per state and the small static dot used when nothing is running.
#: Appended to the console CSS and also injected into the served network
#: report, which ``discover`` writes and this console never modifies on disk.
ACTIVITY_CSS = """
.ul-status{display:inline-flex;align-items:center;justify-content:center;width:14px;height:14px;
  margin-left:7px;vertical-align:-2px;flex:0 0 auto;color:#8aa0bf}
.ul-status.is-running{color:#22d3ee}
.ul-status.is-stopping{color:#fbbf24}
.ul-status:not(.is-running)::before{content:"";width:6px;height:6px;border-radius:50%;
  background:currentColor;opacity:.65}
.ul-status.is-waiting{color:#657c9c}
.ul-status.is-done{color:#34d399}
.ul-status.is-failed{color:#fb7185}
.ul-status.is-stopped{color:#fbbf24}
"""

#: The building-blocks animation: four small cubes move together into one
#: block, hold for a beat, then build again.  Shared by the miner page header
#: and by every miner IP in the served `/network` report, so both pages show
#: the same artwork; only the header rows keep the larger 26 px size.
BLOCKS_CSS = """
.head h1 .ul-status{width:26px;height:26px;margin-left:12px;vertical-align:text-bottom}
.ul-status .ul-blocks{display:none;position:relative;width:26px;height:26px}
.ul-status.is-running .ul-blocks{display:block}
.ul-status .ul-blocks b{position:absolute;top:0;left:0;width:9px;height:9px;border-radius:2px;
  background:currentColor;opacity:0;
  transform:translate(var(--sx),var(--sy)) rotate(var(--sr)) scale(.65);
  animation:ul-bb-build 1.8s ease-in-out infinite;animation-delay:calc(var(--i) * .045s)}
@keyframes ul-bb-build{
  0%{opacity:0;transform:translate(var(--sx),var(--sy)) rotate(var(--sr)) scale(.65)}
  14%{opacity:.55}
  58%{opacity:1;transform:translate(var(--tx),var(--ty)) rotate(0deg) scale(1)}
  80%{opacity:1;transform:translate(var(--tx),var(--ty)) rotate(0deg) scale(1)}
  92%,100%{opacity:0;transform:translate(var(--tx),var(--ty)) rotate(0deg) scale(.92)}
}
@media (prefers-reduced-motion:reduce){
  .ul-status .ul-blocks b{animation:none;opacity:1;
    transform:translate(var(--tx),var(--ty)) rotate(0deg) scale(1)}
}
"""
CSS += ACTIVITY_CSS + BLOCKS_CSS

#: The real-time performance card that replaced the eight metric tiles.  It
#: sits directly under the run bar and carries every value the firmware
#: reports, so the page has one place for live readings instead of two.
RT_CSS = """
.rt-card{padding:0;overflow:hidden;margin-bottom:14px}
.rt-head{display:flex;justify-content:space-between;align-items:flex-start;gap:16px;flex-wrap:wrap;
  padding:15px 16px 12px;border-bottom:1px solid var(--line-soft);
  background:linear-gradient(180deg,rgba(34,211,238,.055),rgba(34,211,238,0))}
.rt-eyebrow{display:flex;align-items:center;gap:8px;font:9px var(--mono);letter-spacing:.16em;text-transform:uppercase;color:var(--cyan)}
.rt-title{margin:6px 0 0;font-size:17px;font-weight:650;letter-spacing:-.02em}
.rt-sub{margin-top:5px;font:9px/1.5 var(--mono);letter-spacing:.08em;text-transform:uppercase;color:var(--dim)}
.rt-sub code{font:9px var(--mono);color:#bcd6f2;text-transform:none;letter-spacing:0}
.rt-tools{display:flex;align-items:center;gap:8px;flex-wrap:wrap}
.rt-seg{display:flex;border:1px solid var(--line);border-radius:9px;overflow:hidden;background:rgba(255,255,255,.02)}
.rt-seg button{appearance:none;border:0;background:transparent;color:var(--muted);font:600 9px var(--mono);
  letter-spacing:.09em;text-transform:uppercase;padding:7px 10px;cursor:pointer;transition:.15s}
.rt-seg button+button{border-left:1px solid var(--line-soft)}
.rt-seg button:hover{color:#fff;background:rgba(34,211,238,.07)}
.rt-seg button.on{color:#dffaff;background:rgba(34,211,238,.16)}
.rt-updated{font:9px var(--mono);letter-spacing:.08em;text-transform:uppercase;color:var(--dim);min-width:126px;text-align:right}
.rt-updated.bad{color:#ffb0bc}
.rt-live{display:inline-flex;align-items:center;gap:6px;padding:3px 9px;border-radius:99px;
  border:1px solid rgba(52,211,153,.3);background:rgba(52,211,153,.07);
  font:9px/1.6 var(--mono);letter-spacing:.1em;text-transform:uppercase;color:#7ce7c1}
.rt-live .pulse{width:6px;height:6px;border-radius:50%;background:#34d399;animation:rtpulse 2s infinite}
.rt-live.paused{border-color:rgba(251,191,36,.34);background:rgba(251,191,36,.08);color:#f6d58a}
.rt-live.paused .pulse{background:#fbbf24;animation:none}
@keyframes rtpulse{0%{box-shadow:0 0 0 0 rgba(52,211,153,.55)}70%{box-shadow:0 0 0 7px rgba(52,211,153,0)}100%{box-shadow:0 0 0 0 rgba(52,211,153,0)}}
.rt-now{display:grid;grid-template-columns:repeat(6,minmax(0,1fr));border-bottom:1px solid var(--line-soft);background:rgba(3,7,14,.35)}
.rt-now>div{padding:11px 14px;border-left:1px solid var(--line-soft);min-width:0}
.rt-now>div:first-child{border-left:0}
.rt-now .k{font:8px var(--mono);letter-spacing:.12em;text-transform:uppercase;color:var(--dim);white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.rt-now .v{margin-top:5px;font:600 18px/1 var(--mono);letter-spacing:-.03em;color:#fff;display:flex;align-items:baseline;gap:3px;white-space:nowrap}
.rt-now .v small{font:9px var(--mono);color:var(--dim);letter-spacing:0}
.rt-now .v.warn{color:#ffd784}
.rt-now .v.bad{color:#ff9fae}
.rt-grid{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:10px;padding:14px 16px 0}
.rt-grid.small{grid-template-columns:repeat(4,minmax(0,1fr));padding-top:4px}
.rt-chart{border:1px solid var(--line-soft);border-radius:12px;background:rgba(3,7,14,.42);padding:10px 11px 8px;min-width:0;transition:border-color .15s}
.rt-chart:hover{border-color:rgba(34,211,238,.22)}
.rt-chart-head{display:flex;justify-content:space-between;align-items:baseline;gap:8px}
.rt-chart-label{font:17px var(--mono);letter-spacing:.11em;text-transform:uppercase;color:var(--muted);white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.rt-chart-val{white-space:nowrap}
.rt-chart-val b{font:600 15px var(--mono);letter-spacing:-.03em;color:#fff}
.rt-chart-val small{font:8.5px var(--mono);color:var(--dim);margin-left:3px}
.rt-cv{position:relative;margin-top:6px}
.rt-cv canvas{display:block;width:100%;height:112px}
.rt-grid.small .rt-cv canvas{height:80px}
.rt-tip{position:absolute;top:0;left:0;pointer-events:none;background:rgba(5,9,17,.97);
  border:1px solid rgba(34,211,238,.3);border-radius:8px;padding:6px 8px;font:9px/1.55 var(--mono);
  color:#dbe4f0;white-space:nowrap;box-shadow:0 10px 26px -14px #000;z-index:5}
.rt-tip b{color:#fff}
.rt-tip .tt-time{color:#8ee9f7;letter-spacing:.08em;text-transform:uppercase;font-size:8px;margin-bottom:3px}
.rt-tip span{display:block}
.rt-tip i{display:inline-block;width:7px;height:2px;border-radius:2px;background:var(--c);margin-right:4px;vertical-align:middle}
.rt-chart-foot{display:flex;justify-content:space-between;gap:8px;margin-top:7px;font:8px var(--mono);color:var(--dim);letter-spacing:.03em;flex-wrap:wrap}
.rt-chart-legend{display:flex;gap:9px;flex-wrap:wrap}
.rt-chart-legend span{display:inline-flex;align-items:center;gap:4px}
.rt-chart-legend i{width:8px;height:2px;border-radius:2px;background:var(--c)}
.rt-range{color:#5f7796;white-space:nowrap}
.rt-subhead{display:flex;align-items:center;gap:10px;padding:16px 16px 8px;font:8.5px var(--mono);letter-spacing:.14em;text-transform:uppercase;color:var(--dim)}
.rt-subhead::after{content:"";flex:1;height:1px;background:var(--line-soft)}
.rt-foot{padding:12px 16px 14px;border-top:1px solid var(--line-soft);margin-top:14px;font:8.5px/1.75 var(--mono);color:var(--dim)}
.rt-foot b{color:#a9bfd9;font-weight:500}
.rt-foot .missing{color:#f6d58a}
.rt-foot code{font:8.5px var(--mono);color:#bcd6f2}
.rt-morechips{display:flex;gap:5px;flex-wrap:wrap;padding:10px 16px 0}
@media(max-width:1180px){
  .rt-grid{grid-template-columns:repeat(2,minmax(0,1fr))}
  .rt-grid.small{grid-template-columns:repeat(3,minmax(0,1fr))}
  .rt-now{grid-template-columns:repeat(3,minmax(0,1fr))}
  .rt-now>div:nth-child(4){border-left:0}
}
@media(max-width:760px){
  .rt-grid,.rt-grid.small{grid-template-columns:1fr}
  .rt-now{grid-template-columns:repeat(2,minmax(0,1fr))}
  .rt-now>div:nth-child(odd){border-left:0}
}
"""

#: The "same Wi-Fi" join card.  It carries the LAN address of this miner page,
#: a scannable code and the network name, so a phone can open the console the
#: same way a Wi-Fi app joins a network.
PHONE_CSS = """
.phonecard{position:relative;display:grid;grid-template-columns:auto minmax(0,1fr);
  gap:12px;align-items:center;width:fit-content;max-width:100%;margin:18px 0 4px;
  padding:11px 13px 11px 11px;border-radius:14px;overflow:hidden;
  border:1px solid rgba(34,211,238,.3);
  background:
    radial-gradient(420px 160px at 4% -60%,rgba(34,211,238,.2),transparent 68%),
    linear-gradient(160deg,rgba(15,28,48,.94),rgba(6,11,21,.94));
  box-shadow:0 20px 46px -34px rgba(34,211,238,.6),inset 0 1px 0 rgba(255,255,255,.07)}
.phonecard::before{content:"";position:absolute;inset:0;pointer-events:none;
  background:linear-gradient(115deg,transparent 30%,rgba(255,255,255,.09) 46%,transparent 60%);
  transform:translateX(-120%);animation:pc-shine 8s ease-in-out infinite}
@keyframes pc-shine{0%,60%{transform:translateX(-120%)}86%,100%{transform:translateX(120%)}}
.pc-eyebrow{display:flex;align-items:center;gap:7px;flex-wrap:wrap;font:8.5px var(--mono);
  letter-spacing:.12em;text-transform:uppercase;color:var(--cyan)}
.pc-eyebrow .pc-dot{width:5px;height:5px;border-radius:50%;background:#34d399;
  box-shadow:0 0 0 3px rgba(52,211,153,.12)}
.pc-ssid{padding:1px 7px;border-radius:99px;border:1px solid rgba(34,211,238,.26);
  background:rgba(34,211,238,.1);color:#dffaff;letter-spacing:.07em}
.pc-url{display:inline-block;max-width:100%;margin-top:6px;font:600 11px/1.4 var(--mono);
  letter-spacing:-.01em;color:#dffaff;text-decoration:none;padding:4px 8px;border-radius:7px;
  word-break:break-all;border:1px solid rgba(34,211,238,.3);background:rgba(4,12,22,.6);
  box-shadow:inset 0 1px 0 rgba(255,255,255,.05);
  transition:border-color .18s,box-shadow .18s,color .18s}
.pc-url:hover{color:#fff;border-color:rgba(34,211,238,.7);
  box-shadow:0 0 20px -8px rgba(34,211,238,.8)}
.pc-hint{margin-top:6px;max-width:250px;font-size:9.5px;line-height:1.45;color:var(--muted)}
.pc-hint code,.pc-warn code{font:9px var(--mono);color:#bcd6f2}
.pc-qr{width:92px;height:92px;padding:5px;border-radius:10px;background:#fff;
  box-shadow:0 0 0 1px rgba(255,255,255,.2),0 14px 30px -20px #000}
.pc-qr svg{display:block;width:100%;height:100%}
.pc-qr.empty{display:grid;place-items:center;padding:9px;color:#04121f;
  font:600 8.5px var(--mono);text-align:center}
.pc-copy{font-size:8.5px;padding:4px 9px}
.pc-actions{display:flex;align-items:center;gap:8px;margin-top:7px}
.pc-copied{font:8px var(--mono);letter-spacing:.1em;text-transform:uppercase;color:#7ce7c1}
.phonecard.off{border-color:rgba(251,191,36,.32);background:
    radial-gradient(420px 160px at 4% -60%,rgba(251,191,36,.15),transparent 68%),
    linear-gradient(160deg,rgba(30,27,18,.94),rgba(8,11,18,.94))}
.phonecard.off .pc-eyebrow .pc-dot{background:#fbbf24;box-shadow:0 0 0 3px rgba(251,191,36,.14)}
.pc-warn{margin-top:5px;max-width:250px;font-size:9px;line-height:1.45;color:#f3e1b4}
@media(max-width:560px){
  .phonecard{grid-template-columns:1fr;width:100%}
  .pc-qr{width:84px;height:84px}
}
@media(prefers-reduced-motion:reduce){.phonecard::before{animation:none;display:none}}
"""
CSS += RT_CSS + PHONE_CSS


# ------------------------------------------------------------------ view model
def metrics(c: Dict[str, Any]) -> Dict[str, Any]:
    """Numbers the page is allowed to show, with 'unknown' kept as None.

    ``Reading.present`` separates "the firmware reported 0" from "the
    firmware did not report this field".  A real zero stays a zero; a missing
    field stays unavailable instead of being rendered as 0.
    """
    reading = c["reading"]
    caps = c["caps"]
    safe = c["settings"].get("safety") or {}

    def has(key: str, value: Any, positive: bool = False) -> bool:
        if reading is None or value is None:
            return False
        present = getattr(reading, "present", None) or {}
        if key in present:
            return bool(present[key])
        return num(value) > 0 if positive else True

    raw_ghs = num(reading.hashrate_ghs) if reading else None
    raw_power = num(reading.power_w) if reading else None
    hashrate = reading.hashrate_th if has(("hashrate"), raw_ghs, positive=True) else None
    power = reading.power_w if has("power", raw_power, positive=True) else None
    jth = (power / hashrate) if (power is not None and hashrate) else None
    temp = num(reading.temp_c, None) if has("temp", reading.temp_c if reading else None) else None
    vr = num(reading.vr_temp_c, None) if has("vr_temp", reading.vr_temp_c if reading else None) else None
    errors = num(reading.error_pct, None) if has("error", reading.error_pct if reading else None) else None
    fan = num(reading.fan_rpm, None) if has("fan", reading.fan_rpm if reading else None) else None
    accepted = num(reading.shares_accepted, None) if has("accepted", reading.shares_accepted if reading else None) else None
    rejected = num(reading.shares_rejected, None) if has("rejected", reading.shares_rejected if reading else None) else None

    freq = num(reading.applied.get("frequency"), None) if has(
        "frequency", (reading.applied or {}).get("frequency") if reading else None) else None
    volt = num(reading.applied.get("coreVoltage"), None) if has(
        "voltage", (reading.applied or {}).get("coreVoltage") if reading else None) else None
    actual_freq = num(reading.extra.get("actual_frequency"), None) if has(
        "actual_frequency", (reading.extra or {}).get("actual_frequency") if reading else None) else None
    actual_volt = num(reading.extra.get("actual_voltage"), None) if has(
        "actual_voltage", (reading.extra or {}).get("actual_voltage") if reading else None) else None

    def extra_th(key: str, extra_key: str) -> Optional[float]:
        if reading is None:
            return None
        value = (reading.extra or {}).get(extra_key)
        if not has(key, value):
            return None
        return num(value) / 1000.0

    def extra_num(key: str, extra_key: str) -> Optional[float]:
        if reading is None:
            return None
        value = (reading.extra or {}).get(extra_key)
        return num(value, None) if has(key, value) else None

    freq_knob = knob_of(caps, "frequency")
    volt_knob = knob_of(caps, "coreVoltage")
    power_cap = num(getattr(caps, "max_power_w", None), None)
    max_power = extra_num("max_power", "max_power")
    if power_cap is None and max_power is not None:
        power_cap = max_power

    outside: List[str] = []
    if freq is not None and freq_knob is not None and freq_knob.maximum is not None:
        if freq > float(freq_knob.maximum):
            outside.append(f"{fmt(freq, 0)} MHz is above the allowed maximum of {fmt(freq_knob.maximum, 0)} MHz")
        elif freq_knob.minimum is not None and freq < float(freq_knob.minimum):
            outside.append(f"{fmt(freq, 0)} MHz is below the {fmt(freq_knob.minimum, 0)} MHz safety minimum")
    if volt is not None and volt_knob is not None and volt_knob.maximum is not None:
        if volt > float(volt_knob.maximum):
            outside.append(f"{fmt(volt, 0)} mV is above the allowed maximum of {fmt(volt_knob.maximum, 0)} mV")
        elif volt_knob.minimum is not None and volt < float(volt_knob.minimum):
            outside.append(f"{fmt(volt, 0)} mV is below the {fmt(volt_knob.minimum, 0)} mV safety minimum")

    limits = {
        "temp": num(safe.get("max_asic_temp_c"), 75) or 75,
        "vr": num(safe.get("max_vr_temp_c"), 87) or 87,
        "err": num(safe.get("max_error_pct"), 2.0) or 2.0,
    }
    return {
        "hashrate": hashrate,
        "hashrate_ghs": raw_ghs if has("hashrate", raw_ghs, positive=True) else None,
        "power": power,
        "jth": jth,
        "temp": temp,
        "vr": vr,
        "errors": errors,
        "fan": fan,
        "fan_pct": extra_num("fan_pct", "fan_pct"),
        "accepted": accepted,
        "rejected": rejected,
        "freq": freq,
        "volt": volt,
        "actual_freq": actual_freq,
        "actual_volt": actual_volt,
        "hashrate_1m": extra_th("hashrate_1m", "hashrate_1m"),
        "hashrate_10m": extra_th("hashrate_10m", "hashrate_10m"),
        "hashrate_1h": extra_th("hashrate_1h", "hashrate_1h"),
        "hashrate_1d": extra_th("hashrate_1d", "hashrate_1d"),
        "fan2": extra_num("fan_rpm2", "fan_rpm2"),
        "fan_pct2": extra_num("fan_pct2", "fan_pct2"),
        "pool_ping": extra_num("pool_ping", "pool_ping_ms"),
        "best_diff": extra_num("best_diff", "best_diff"),
        "best_session_diff": extra_num("best_session_diff", "best_session_diff"),
        "pool_difficulty": extra_num("pool_difficulty", "pool_difficulty"),
        "expected": extra_th("expected_hashrate", "expected_hashrate"),
        "max_power": max_power,
        "input_volt": (num(reading.extra.get("input_voltage_mv")) / 1000.0
                       if reading and reading.extra.get("input_voltage_mv") is not None else None),
        "input_current": (num(reading.extra.get("input_current_ma")) / 1000.0
                          if reading and reading.extra.get("input_current_ma") is not None else None),
        "uptime": (num(reading.extra.get("uptime_seconds"), None)
                   if reading and reading.extra.get("uptime_seconds") is not None else None),
        "wifi": (num(reading.extra.get("wifi_rssi"), None)
                 if reading and reading.extra.get("wifi_rssi") is not None else None),
        "freq_knob": freq_knob,
        "volt_knob": volt_knob,
        "power_cap": power_cap,
        "outside": outside,
        "limits": limits,
        "faults": {
            key: value
            for key, value in (reading.extra.items() if reading else [])
            if key in ("overheat_mode", "power_fault", "hardware_fault") and value not in (None, 0, False)
        },
    }


def issues(c: Dict[str, Any], m: Dict[str, Any]) -> List[str]:
    """Everything the page must not hide, worst first."""
    found: List[str] = []
    if m["outside"]:
        found.append(
            "Live setting is outside the tool's safe window: "
            + "; ".join(m["outside"])
            + ". A sweep only visits values inside that window, so this point cannot be tested as it stands."
        )
    if m["power"] is not None and m["power_cap"] and m["power"] > m["power_cap"]:
        found.append(
            f"Drawing {fmt(m['power'], 0)} W against a declared {fmt(m['power_cap'], 0)} W cap"
            f" ({m['power'] / m['power_cap'] * 100:.0f} %)."
        )
    if m["vr"] is not None and m["vr"] >= m["limits"]["vr"] - 8:
        gap = m["limits"]["vr"] - m["vr"]
        found.append(
            f"VR temperature {fmt(m['vr'], 1)} \u00b0C \u2014 "
            + (f"{fmt(gap, 1)} \u00b0C below the {fmt(m['limits']['vr'], 0)} \u00b0C guard."
               if gap >= 0 else
               f"{fmt(-gap, 1)} \u00b0C over the {fmt(m['limits']['vr'], 0)} \u00b0C guard.")
        )
    if m["errors"] is not None and m["errors"] > m["limits"]["err"]:
        found.append(
            f"Hardware error rate {fmt(m['errors'], 2)} % is over the {fmt(m['limits']['err'], 1)} % guard."
        )
    if m["temp"] is not None and m["temp"] >= m["limits"]["temp"] - 5:
        gap = m["limits"]["temp"] - m["temp"]
        found.append(
            f"ASIC temperature {fmt(m['temp'], 1)} \u00b0C \u2014 "
            + (f"{fmt(gap, 1)} \u00b0C below the {fmt(m['limits']['temp'], 0)} \u00b0C guard."
               if gap >= 0 else
               f"{fmt(-gap, 1)} \u00b0C over the {fmt(m['limits']['temp'], 0)} \u00b0C guard.")
        )
    for key, label in (("overheat_mode", "Firmware reports overheat mode"),
                       ("power_fault", "Firmware reports a power fault"),
                       ("hardware_fault", "Firmware reports a hardware fault")):
        if key in m["faults"]:
            found.append(label + ".")
    return found


# --------------------------------------------------------------------- pieces
def chip(text: str, tone: str = "") -> str:
    return f'<span class="chip {tone}">{esc(text)}</span>'


def tile(key: str, label: str, value: str, unit: str, sub: str, tone: str = "",
         available: bool = True) -> str:
    small = f"<small>{esc(unit)}</small>" if unit and value != "\u2014" else ""
    value_html = f'<span data-live="{esc(key)}">{value}</span>'
    # The unit is only rendered while there is a real number next to it, and it
    # is created on the fly if a later live read makes the tile available again.
    unit_html = (f'<small data-live-unit="{esc(key)}">{esc(unit)}</small>'
                 if small else "")
    return (
        f'<div class="tile {tone}" data-metric="{esc(key)}" data-live-available="{"1" if available else "0"}">'
        f'<div class="lab">{esc(label)}</div>'
        f'<div class="val">{value_html}{unit_html}</div>'
        f'<div class="sub" data-live-sub="{esc(key)}">{esc(sub)}</div></div>'
    )


def _hashrate_text(ghs: Optional[float]) -> tuple:
    """Use TH/s for real miners, GH/s for a slow board, never a fake unit."""
    if ghs is None:
        return "\u2014", "TH/s"
    if ghs >= 1000.0:
        return fmt(ghs / 1000.0, 2), "TH/s"
    return fmt(ghs, 0), "GH/s"


def tile_specs(c: Dict[str, Any], m: Dict[str, Any]) -> List[Dict[str, Any]]:
    """The eight headline readings, shared by the HTML and the /live JSON."""
    reachable = bool(c.get("reachable"))
    read_error = str(c.get("read_error") or "")
    missing = ("read failed" if read_error else
               "miner not answering" if not reachable else "not reported by the firmware")
    source = str((c.get("telemetry") or {}).get("read_path") or "")
    live_sub = f"live from {source}" if source else "live adapter read"

    hash_value, hash_unit = _hashrate_text(m["hashrate_ghs"])
    hash_ok = m["hashrate"] is not None
    spec: List[Dict[str, Any]] = [
        {
            "key": "hashrate", "label": "Hashrate", "value": hash_value, "unit": hash_unit,
            "sub": live_sub if hash_ok else missing, "available": hash_ok,
            "tone": "" if hash_ok else "dim",
        },
        {
            "key": "power", "label": "Power",
            "value": fmt(m["power"], 1) if m["power"] is not None else "\u2014",
            "unit": "W",
            "sub": (f"{m['power'] / m['power_cap'] * 100:.0f} % of the {fmt(m['power_cap'], 0)} W declared cap"
                    if m["power_cap"] else "live reading") if m["power"] is not None else missing,
            "available": m["power"] is not None,
            "tone": ("warn" if (m["power"] is not None and m["power_cap"] and m["power"] > m["power_cap"])
                     else ("dim" if m["power"] is None else "")),
        },
        {
            "key": "efficiency", "label": "Efficiency",
            "value": fmt(m["jth"], 2) if m["jth"] is not None else "\u2014",
            "unit": "J/TH",
            "sub": "power \u00f7 hashrate, live" if m["jth"] is not None
                   else "needs reliable power and hashrate",
            "available": m["jth"] is not None,
            "tone": "" if m["jth"] is not None else "dim",
        },
        {
            "key": "temp", "label": "ASIC temp",
            "value": fmt(m["temp"], 1) if m["temp"] is not None else "\u2014", "unit": "\u00b0C",
            "sub": (f"{fmt(m['limits']['temp'] - m['temp'], 1)} \u00b0C below the "
                    f"{fmt(m['limits']['temp'], 0)} \u00b0C guard")
                   if m["temp"] is not None else missing,
            "available": m["temp"] is not None,
            "tone": "dim" if m["temp"] is None else (
                "bad" if m["temp"] >= m["limits"]["temp"]
                else ("warn" if m["temp"] >= m["limits"]["temp"] - 5 else "")),
        },
        {
            "key": "vr", "label": "VR temp",
            "value": fmt(m["vr"], 1) if m["vr"] is not None else "\u2014", "unit": "\u00b0C",
            "sub": (f"{fmt(m['limits']['vr'] - m['vr'], 1)} \u00b0C below the "
                    f"{fmt(m['limits']['vr'], 0)} \u00b0C guard")
                   if m["vr"] is not None else missing,
            "available": m["vr"] is not None,
            "tone": "dim" if m["vr"] is None else (
                "bad" if m["vr"] >= m["limits"]["vr"]
                else ("warn" if m["vr"] >= m["limits"]["vr"] - 8 else "")),
        },
        {
            "key": "errors", "label": "Hardware errors",
            "value": fmt(m["errors"], 2) if m["errors"] is not None else "\u2014", "unit": "%",
            "sub": ("within the guard" if m["errors"] is not None and m["errors"] <= m["limits"]["err"]
                    else ("over the guard" if m["errors"] is not None else missing)),
            "available": m["errors"] is not None,
            "tone": "dim" if m["errors"] is None else (
                "bad" if m["errors"] > m["limits"]["err"]
                else ("warn" if m["errors"] > m["limits"]["err"] * 0.75 else "")),
        },
        {
            "key": "frequency",
            "label": "Frequency",
            "value": fmt(m["freq"], 0) if m["freq"] is not None else "\u2014", "unit": "MHz",
            "sub": ("outside the safe window" if m["outside"] else "inside the safe window")
                   if m["freq"] is not None else missing,
            "available": m["freq"] is not None,
            "tone": "dim" if m["freq"] is None else ("warn" if m["outside"] else ""),
        },
        {
            "key": "voltage",
            "label": "Core voltage",
            "value": fmt(m["volt"], 0) if m["volt"] is not None else "\u2014", "unit": "mV",
            "sub": (f"actual {fmt(m['actual_volt'], 0)} mV" if m["actual_volt"] is not None
                    else "set point") if m["volt"] is not None else missing,
            "available": m["volt"] is not None,
            "tone": "dim" if m["volt"] is None else "",
        },
    ]
    return spec


def metric_tiles(c: Dict[str, Any], m: Dict[str, Any]) -> str:
    return '<div class="tiles">' + "".join(
        tile(item["key"], item["label"], item["value"], item["unit"], item["sub"],
             item["tone"], item["available"])
        for item in tile_specs(c, m)
    ) + "</div>"


def rt_card(c: Dict[str, Any], m: Dict[str, Any]) -> str:
    """The real-time graph card that replaced the eight metric tiles.

    The markup is server-rendered with the same fresh values the rest of the
    page uses; the browser only appends the rolling history from the existing
    two-second ``/live`` poll, so nothing here invents a reading.
    """
    source = c.get("telemetry") or {}
    endpoint = str(source.get("read_path") or source.get("read_url") or "the live read")
    fan_text = (f'{fmt(m["fan"], 0)} / {fmt(m["fan2"], 0)}'
                if (m["fan"] is not None or m["fan2"] is not None) else "\u2014")
    input_text = (f'{fmt(m["input_volt"], 2)} V / {fmt(m["input_current"], 2)} A'
                  if (m["input_volt"] is not None or m["input_current"] is not None)
                  else "\u2014")
    ping_text = f'{fmt(m["pool_ping"], 2)} ms' if m["pool_ping"] is not None else "\u2014"
    wifi_text = f'{fmt(m["wifi"], 0)} dBm' if m["wifi"] is not None else "\u2014"
    shares_text = (f'{fmt(m["accepted"], 0)} / {fmt(m["rejected"], 0)}'
                   if (m["accepted"] is not None or m["rejected"] is not None) else "\u2014")
    uptime_text = (human_time(m["uptime"] / 60.0)
                   if m["uptime"] is not None else "\u2014")
    cap_text = (f'{fmt(m["power_cap"], 0)} W declared cap'
                if m["power_cap"] else "no declared cap")

    def window(label: str, seconds: int, on: bool = False) -> str:
        pressed = "true" if on else "false"
        cls = " class=\"on\"" if on else ""
        return (f'<button type="button" data-window="{seconds}" aria-pressed="{pressed}"'
                f' aria-label="{label} window"{cls}>{label}</button>')

    def chip(key: str, label: str, value: str) -> str:
        return (f'<span class="chip slate">{esc(label)} '
                f'<b id="{esc(key)}" style="color:#cfe2f8">{esc(value)}</b></span>')

    return (
        '<section class="card rt-card" id="rtCard" aria-label="Real-time performance">'
        '<div class="rt-head"><div>'
        '<div class="rt-eyebrow"><span class="rt-live" id="rtLive">'
        '<i class="pulse"></i> live</span><span>polled every 2 s</span></div>'
        '<h2 class="rt-title" id="rtTitle">Real-time performance</h2>'
        '<div class="rt-sub">Rolling history of every value the miner reports &middot; '
        f'source <code>GET {esc(endpoint)}</code> (the console&rsquo;s existing '
        '<code>/live</code> poll)</div></div>'
        '<div class="rt-tools">'
        '<div class="rt-seg" role="group" aria-label="Time window">'
        + window("1 m", 60) + window("5 m", 300, on=True)
        + window("15 m", 900) + window("1 h", 3600) +
        '</div>'
        '<button class="btn ghost" id="rtPause" type="button" aria-pressed="false">Pause</button>'
        '<span class="rt-updated" id="rtUpdated" role="status">waiting for data</span>'
        '</div></div>'
        '<div class="rt-now" id="rtNow">'
        f'<div><div class="k">Hashrate</div><div class="v"><span id="rt-hr">{esc(fmt(m["hashrate"], 2))}</span><small>TH/s</small></div></div>'
        f'<div><div class="k">Power</div><div class="v"><span id="rt-p">{esc(fmt(m["power"], 1))}</span><small>W</small></div></div>'
        f'<div><div class="k">Efficiency</div><div class="v"><span id="rt-j">{esc(fmt(m["jth"], 2))}</span><small>J/TH</small></div></div>'
        f'<div><div class="k">ASIC temperature</div><div class="v"><span id="rt-temp">{esc(fmt(m["temp"], 1))}</span><small>&deg;C</small></div></div>'
        f'<div><div class="k">VR temperature</div><div class="v"><span id="rt-vr">{esc(fmt(m["vr"], 1))}</span><small>&deg;C</small></div></div>'
        f'<div><div class="k">Fan speed</div><div class="v"><span id="rt-fan">{esc(fan_text)}</span><small>rpm</small></div></div>'
        '</div>'
        '<div class="rt-morechips" id="rtChips">'
        + chip("rt-up", "uptime", uptime_text)
        + chip("rt-best", "best diff", _big_num(m["best_diff"]))
        + chip("rt-sess", "session best", _big_num(m["best_session_diff"]))
        + chip("rt-pdiff", "pool diff", _big_num(m["pool_difficulty"]))
        + chip("rt-shares", "shares", shares_text)
        + chip("rt-ping", "pool ping", ping_text)
        + chip("rt-wifi", "Wi-Fi", wifi_text)
        + chip("rt-in", "input", input_text) +
        '</div>'
        '<div class="rt-grid" id="rtMain"></div>'
        '<div class="rt-subhead">More live signals</div>'
        '<div class="rt-grid small" id="rtMore"></div>'
        '<div class="rt-foot">'
        '<b>What is plotted:</b> hashrate (live + 10 m average, with 1 m / 1 h / 1 d '
        'in the legend), power against the declared cap, efficiency J/TH, ASIC temperature '
        'and VR temperature against their guards, both fans, hardware error rate, frequency, '
        'core voltage (set + actual), input voltage, input current, Wi-Fi signal, pool ping, '
        'share rate.<br>'
        f'<b>Guards:</b> {esc(fmt(m["limits"]["temp"], 0))} &deg;C ASIC &middot; '
        f'{esc(fmt(m["limits"]["vr"], 0))} &deg;C VR &middot; '
        f'{esc(fmt(m["limits"]["err"], 0))} % errors &middot; {esc(cap_text)}.<br>'
        'Every line is drawn from a real firmware field; a missing field stays empty rather '
        'than showing a guessed value. History is buffered in this browser tab, so the '
        'graphs start empty after a reload and fill in from the live polls.'
        '</div>'
        '</section>'
    )


def detail_specs(m: Dict[str, Any]) -> List[Dict[str, Any]]:
    """Secondary live readings, all taken from the same fresh adapter read."""
    def rate(value: Optional[float]) -> Dict[str, Any]:
        if value is None:
            return {"value": "\u2014", "unit": "TH/s", "available": False}
        text, unit = _hashrate_text(value * 1000.0)
        return {"value": text, "unit": unit, "available": True}

    rows: List[Dict[str, Any]] = [
        {"key": "actual_frequency", "label": "Actual frequency",
         "value": fmt(m["actual_freq"], 0) if m["actual_freq"] is not None else "\u2014",
         "unit": "MHz", "available": m["actual_freq"] is not None},
        {"key": "actual_voltage", "label": "Actual core voltage",
         "value": fmt(m["actual_volt"], 0) if m["actual_volt"] is not None else "\u2014",
         "unit": "mV", "available": m["actual_volt"] is not None},
        {"key": "hashrate_1m", "label": "Hashrate (1 m)",
         **rate(m["hashrate_1m"])},
        {"key": "hashrate_10m", "label": "Hashrate (10 m)",
         **rate(m["hashrate_10m"])},
        {"key": "hashrate_1h", "label": "Hashrate (1 h)",
         **rate(m["hashrate_1h"])},
        {"key": "expected", "label": "Expected hashrate",
         **rate(m["expected"])},
        {"key": "fan", "label": "Fan",
         "value": fmt(m["fan"], 0) if m["fan"] is not None else "\u2014",
         "unit": "rpm", "available": m["fan"] is not None},
        {"key": "fan_pct", "label": "Fan setting",
         "value": fmt(m["fan_pct"], 0) if m["fan_pct"] is not None else "\u2014",
         "unit": "%", "available": m["fan_pct"] is not None},
        {"key": "accepted", "label": "Shares accepted",
         "value": fmt(m["accepted"], 0) if m["accepted"] is not None else "\u2014",
         "unit": "", "available": m["accepted"] is not None},
        {"key": "rejected", "label": "Shares rejected",
         "value": fmt(m["rejected"], 0) if m["rejected"] is not None else "\u2014",
         "unit": "", "available": m["rejected"] is not None},
        {"key": "max_power", "label": "Declared power cap",
         "value": fmt(m["max_power"], 0) if m["max_power"] is not None else "\u2014",
         "unit": "W", "available": m["max_power"] is not None},
        {"key": "input_volt", "label": "Input voltage",
         "value": fmt(m["input_volt"], 2) if m["input_volt"] is not None else "\u2014",
         "unit": "V", "available": m["input_volt"] is not None},
        {"key": "input_current", "label": "Input current",
         "value": fmt(m["input_current"], 2) if m["input_current"] is not None else "\u2014",
         "unit": "A", "available": m["input_current"] is not None},
        {"key": "uptime", "label": "Uptime",
         "value": human_time(m["uptime"] / 60.0) if m["uptime"] is not None else "\u2014",
         "unit": "", "available": m["uptime"] is not None},
        {"key": "wifi", "label": "Wi-Fi signal",
         "value": fmt(m["wifi"], 0) if m["wifi"] is not None else "\u2014",
         "unit": "dBm", "available": m["wifi"] is not None},
    ]
    return rows


def live_detail_card(c: Dict[str, Any], m: Dict[str, Any]) -> str:
    rows = detail_specs(m)
    body = "".join(
        '<div class="prov-row" data-detail-row="' + esc(row["key"]) + '">'
        f'<span>{esc(row["label"])}</span>'
        f'<b><span data-live-detail="{esc(row["key"])}">{esc(row["value"])}</span>'
        + (f' <small>{esc(row["unit"])}</small>' if row["unit"] else "")
        + "</b></div>"
        for row in rows
    )
    source = c.get("telemetry") or {}
    endpoint = str(source.get("read_url") or source.get("read_path") or "adapter read")
    note = str(source.get("log_note") or "")
    return (
        '<div class="card"><div class="card-head"><div><div class="card-title">Live readings</div>'
        f'<div class="card-sub">every value below is read from <code>{esc(endpoint)}</code> '
        'and refreshed automatically</div></div>'
        f'{chip("firmware API", "cyan")}</div>'
        f'<div class="prov">{body}</div>'
        + (f'<p class="note">{esc(note)}</p>' if note else "")
        + "</div>"
    )


def series_payload(m: Dict[str, Any]) -> Dict[str, Any]:
    """Raw numeric values for the real-time charts.

    Every key is either the real firmware value or ``None``.  Nothing here is
    clamped, guessed or back-filled: a field the firmware does not report
    stays empty in the chart instead of being drawn as a fake number.
    """
    return {
        "hashrate": m["hashrate"],
        "hashrate_1m": m["hashrate_1m"],
        "hashrate_10m": m["hashrate_10m"],
        "hashrate_1h": m["hashrate_1h"],
        "hashrate_1d": m["hashrate_1d"],
        "expected": m["expected"],
        "power": m["power"],
        "efficiency": m["jth"],
        "temp": m["temp"],
        "vr": m["vr"],
        "errors": m["errors"],
        "fan": m["fan"],
        "fan_pct": m["fan_pct"],
        "fan2": m["fan2"],
        "fan_pct2": m["fan_pct2"],
        "frequency": m["freq"],
        "actual_frequency": m["actual_freq"],
        "voltage": m["volt"],
        "actual_voltage": m["actual_volt"],
        "input_volt": m["input_volt"],
        "input_current": m["input_current"],
        "wifi": m["wifi"],
        "pool_ping": m["pool_ping"],
        "accepted": m["accepted"],
        "rejected": m["rejected"],
        "uptime": m["uptime"],
        "best_diff": m["best_diff"],
        "best_session_diff": m["best_session_diff"],
        "pool_difficulty": m["pool_difficulty"],
        "max_power": m["max_power"],
        "guards": {
            "temp": m["limits"]["temp"],
            "vr": m["limits"]["vr"],
            "errors": m["limits"]["err"],
        },
    }


def live_payload(c: Dict[str, Any]) -> Dict[str, Any]:
    """The JSON contract the page polls; the same numbers the HTML shows."""
    m = metrics(c)
    read_at = c.get("read_at")
    if read_at is None:
        read_at = c["captured"].timestamp()
    telemetry = c.get("telemetry") or {}
    values = {
        item["key"]: {
            "value": item["value"],
            "unit": item["unit"],
            "sub": item["sub"],
            "tone": item["tone"],
            "available": item["available"],
        }
        for item in tile_specs(c, m)
    }
    details = {
        row["key"]: {
            "value": row["value"],
            "unit": row["unit"],
            "available": row["available"],
        }
        for row in detail_specs(m)
    }
    readable = c["reachable"] and c["reading"] is not None
    return {
        "ok": bool(readable),
        "ip": c["ip"],
        "target": c["target"],
        "reachable": bool(c["reachable"]),
        "error": str(c.get("read_error") or c.get("error") or ""),
        "read_at": datetime.fromtimestamp(float(read_at)).isoformat(timespec="seconds"),
        "read_at_epoch": float(read_at),
        "age_seconds": round(max(0.0, time.time() - float(read_at)), 1),
        "server_time": datetime.now().isoformat(timespec="seconds"),
        "source": {
            "family": telemetry.get("family", ""),
            "read_url": telemetry.get("read_url", ""),
            "read_path": telemetry.get("read_path", ""),
            "log_url": telemetry.get("log_url", ""),
            "log_path": telemetry.get("log_path", ""),
            "log_supported": bool(telemetry.get("log_supported")),
        },
        "values": values,
        "details": details,
        "series": series_payload(m),
        "gauges": {item["key"]: item for item in gauge_specs(m)},
        "issues": issues(c, m),
        "faults": m["faults"],
    }


def gauge_specs(m: Dict[str, Any]) -> List[Dict[str, Any]]:
    def one(key: str, label: str, value: Optional[float], limit: float,
            unit: str, digits: int = 1) -> Dict[str, Any]:
        if value is None:
            return {
                "key": key, "label": label, "available": False, "tone": "na",
                "text": "\u2014", "pct": 0.0, "foot": "not reported by this firmware",
            }
        pct = max(0.0, min(100.0, value / limit * 100.0)) if limit else 0.0
        tone = "bad" if limit and value >= limit else ("warn" if pct >= 90 else "")
        gap = limit - value
        foot = (f"{fmt(gap, digits)} {unit} below the {fmt(limit, 0)} {unit} guard" if gap >= 0
                else f"{fmt(-gap, digits)} {unit} over the {fmt(limit, 0)} {unit} guard")
        return {
            "key": key, "label": label, "available": True, "tone": tone,
            "text": f"{fmt(value, digits)} / {fmt(limit, 0)} {unit}",
            "pct": round(pct, 1), "foot": foot,
        }

    return [
        one("temp", "ASIC temperature", m["temp"], m["limits"]["temp"], "\u00b0C"),
        one("vr", "VR temperature", m["vr"], m["limits"]["vr"], "\u00b0C"),
        one("errors", "Hardware errors", m["errors"], m["limits"]["err"], "%", 2),
        one("power_gauge", "Power vs declared cap", m["power"], m["power_cap"] or 0, "W", 1),
    ]


def guard_card(c: Dict[str, Any], m: Dict[str, Any]) -> str:
    active = c["caps"] is not None and bool(getattr(c["caps"], "writable_knobs", []))
    head = (
        '<div class="card-head"><div><div class="card-title">Guardrails</div>'
        f'<div class="card-sub">{"safety limits before any write" if active else "live telemetry only"}</div></div>'
        + (chip("read-only device", "green") if not active else
           chip(f"{fmt(m['limits']['temp'], 0)} \u00b0C / {fmt(m['limits']['vr'], 0)} \u00b0C / {fmt(m['limits']['err'], 1)} %", "cyan"))
        + "</div>"
    )

    def gauge(item: Dict[str, Any]) -> str:
        tone = item["tone"] if item["tone"] != "na" else "na"
        return (f'<div class="gauge {tone}" data-gauge="{esc(item["key"])}">'
                f'<div class="g-head"><span>{esc(item["label"])}</span>'
                f'<b data-live-gauge="{esc(item["key"])}">{esc(item["text"])}</b></div>'
                f'<div class="g-track"><i data-live-bar="{esc(item["key"])}" '
                f'style="width:{item["pct"]:.1f}%"></i></div>'
                f'<div class="g-foot" data-live-gfoot="{esc(item["key"])}">{esc(item["foot"])}</div></div>')

    if not c["reachable"]:
        body = (
            '<div class="empty"><div><b>No live values</b><p>The miner did not answer, so there is nothing to '
            "compare against the guards. Nothing here is estimated.</p></div></div>"
        )
    else:
        body = '<div class="gauges">' + "".join(gauge(item) for item in gauge_specs(m)) + "</div>"

    shares = ""
    if m["accepted"] is not None or m["rejected"] is not None:
        shares = (f"Shares {fmt(m['accepted'], 0)} accepted \u00b7 {fmt(m['rejected'], 0)} rejected<br>")
    foot = (
        f'<div class="card-foot">{shares}'
        + ("Thresholds come from config.json; a sweep stops at them rather than relaxing firmware limits."
           if active else "No writable knob exists, so no sweep guardrail can be applied.")
        + "</div>"
    )
    return f'<div class="card">{head}{body}{foot}</div>'


# --------------------------------------------------------------------- envelope
def envelope_svg(c: Dict[str, Any], m: Dict[str, Any]) -> str:
    freq_knob = m["freq_knob"]
    volt_knob = m["volt_knob"]
    if freq_knob is None or volt_knob is None or not freq_knob.values or not volt_knob.values:
        return ""
    freqs = [float(v) for v in freq_knob.values]
    volts = [float(v) for v in volt_knob.values]
    W, H, L, R, T, B = 740, 340, 58, 22, 26, 44

    xs = freqs + ([m["freq"]] if m["freq"] is not None else [])
    ys = volts + ([m["volt"]] if m["volt"] is not None else [])
    x0, x1 = min(xs), max(xs)
    y0, y1 = min(ys), max(ys)
    px = (x1 - x0) * 0.08 or 40.0
    py = (y1 - y0) * 0.11 or 40.0
    x0, x1, y0, y1 = x0 - px, x1 + px, y0 - py, y1 + py

    def X(value: float) -> float:
        return L + (value - x0) / (x1 - x0) * (W - L - R)

    def Y(value: float) -> float:
        return H - B - (value - y0) / (y1 - y0) * (H - T - B)

    mono = 'font-family="Cascadia Mono,Consolas,monospace"'
    parts = [
        f'<svg viewBox="0 0 {W} {H}" role="img" aria-label="Allowed frequency and voltage window with the live point">',
        '<defs><linearGradient id="env" x1="0" y1="0" x2="1" y2="1">'
        '<stop offset="0" stop-color="#22d3ee" stop-opacity=".13"/>'
        '<stop offset="1" stop-color="#a78bfa" stop-opacity=".05"/></linearGradient>'
        '<filter id="glow"><feGaussianBlur stdDeviation="4" result="b"/><feMerge>'
        '<feMergeNode in="b"/><feMergeNode in="SourceGraphic"/></feMerge></filter></defs>',
        f'<rect x="0" y="0" width="{W}" height="{H}" rx="11" fill="#050a14" fill-opacity=".55"/>',
    ]

    for volt in volts:
        y = Y(volt)
        parts.append(f'<line x1="{L}" y1="{y:.1f}" x2="{W - R}" y2="{y:.1f}" stroke="#7ea4d6" stroke-opacity=".08"/>')
        parts.append(f'<text x="{L - 9}" y="{y + 3.2:.1f}" text-anchor="end" {mono} font-size="9" fill="#657c9c">{volt:g}</text>')
    for freq in freqs:
        x = X(freq)
        parts.append(f'<line x1="{x:.1f}" y1="{T}" x2="{x:.1f}" y2="{H - B}" stroke="#7ea4d6" stroke-opacity=".07"/>')
        parts.append(f'<text x="{x:.1f}" y="{H - B + 17}" text-anchor="middle" {mono} font-size="9" fill="#657c9c">{freq:g}</text>')

    lo_f, hi_f = float(freq_knob.minimum if freq_knob.minimum is not None else min(freqs)), float(
        freq_knob.maximum if freq_knob.maximum is not None else max(freqs))
    lo_v, hi_v = float(volt_knob.minimum if volt_knob.minimum is not None else min(volts)), float(
        volt_knob.maximum if volt_knob.maximum is not None else max(volts))
    ex, ey = X(lo_f), Y(hi_v)
    ew, eh = X(hi_f) - X(lo_f), Y(lo_v) - Y(hi_v)
    parts.append(
        f'<rect x="{ex:.1f}" y="{ey:.1f}" width="{ew:.1f}" height="{eh:.1f}" rx="4" fill="url(#env)" '
        'stroke="#22d3ee" stroke-opacity=".38" stroke-dasharray="5 5"/>'
    )
    parts.append(f'<text x="{ex + 7:.1f}" y="{ey + 14:.1f}" {mono} font-size="8.5" fill="#7adceb" letter-spacing="1.2">SAFE WINDOW</text>')

    for freq in freqs:
        for volt in volts:
            parts.append(
                f'<circle cx="{X(freq):.1f}" cy="{Y(volt):.1f}" r="2.1" fill="#9fb4d0" fill-opacity=".42">'
                f"<title>{freq:g} MHz \u00b7 {volt:g} mV (allowed option)</title></circle>"
            )

    plan = c["plan"]
    if plan and plan["mode"] == "auto" and plan["initial"]:
        ladder = [float(point["coreVoltage"]) for point in plan["initial"] if point.get("coreVoltage") is not None]
        ref = plan["initial"][0].get("frequency")
        if ladder and ref is not None:
            x = X(float(ref))
            parts.append(
                f'<line x1="{x:.1f}" y1="{Y(lo_v):.1f}" x2="{x:.1f}" y2="{Y(hi_v):.1f}" '
                'stroke="#a78bfa" stroke-opacity=".55" stroke-dasharray="3 4"/>'
            )
            parts.append(f'<text x="{x:.1f}" y="{T + 12}" text-anchor="middle" {mono} font-size="8" fill="#c8b8ff" letter-spacing="1">STAGE 1</text>')
            for volt in ladder:
                parts.append(
                    f'<circle cx="{x:.1f}" cy="{Y(volt):.1f}" r="5" fill="#0b1220" stroke="#a78bfa" stroke-width="1.4">'
                    f"<title>Stage 1 \u00b7 {float(ref):g} MHz \u00b7 {volt:g} mV (planned)</title></circle>"
                )

    run = c["run"]
    if run:
        failed = [row for row in run["results"] if str(row.get("verdict")).upper() not in ("OK",)][:4]
        for row in failed:
            rf, rv = num(row.get("frequency"), None), num(row.get("coreVoltage"), None)
            if rf is None or rv is None:
                continue
            fx, fy = X(rf), Y(rv)
            parts.append(
                f'<g stroke="#fb7185" stroke-width="2" stroke-linecap="round">'
                f'<line x1="{fx - 5:.1f}" y1="{fy - 5:.1f}" x2="{fx + 5:.1f}" y2="{fy + 5:.1f}"/>'
                f'<line x1="{fx + 5:.1f}" y1="{fy - 5:.1f}" x2="{fx - 5:.1f}" y2="{fy + 5:.1f}"/></g>'
            )
        if failed:
            first = failed[0]
            rf, rv = num(first.get("frequency"), None), num(first.get("coreVoltage"), None)
            if rf is not None and rv is not None:
                parts.append(
                    f'<text x="{X(rf) + 10:.1f}" y="{Y(rv) + 13:.1f}" {mono} font-size="8.5" fill="#ffa6b4">FAILED</text>'
                )

    if m["freq"] is not None and m["volt"] is not None:
        cx, cy = X(m["freq"]), Y(m["volt"])
        color = "#fbbf24" if m["outside"] else "#22d3ee"
        anchor = "end" if cx > W * 0.7 else "start"
        dx = -13 if anchor == "end" else 13
        parts.append(
            f'<circle cx="{cx:.1f}" cy="{cy:.1f}" r="11" fill="{color}" fill-opacity=".14"/>'
            f'<circle cx="{cx:.1f}" cy="{cy:.1f}" r="4.2" fill="{color}" filter="url(#glow)"/>'
            f'<text x="{cx + dx:.1f}" y="{cy - 13:.1f}" text-anchor="{anchor}" {mono} font-size="9.5" fill="{color}">'
            f'CURRENT {m["freq"]:g} MHz \u00b7 {m["volt"]:g} mV</text>'
        )
        if m["outside"]:
            parts.append(
                f'<text x="{cx + dx:.1f}" y="{cy - 2:.1f}" text-anchor="{anchor}" {mono} font-size="8" '
                'fill="#f6d58a">outside safe window</text>'
            )

    parts.append(f'<text x="{L - 9}" y="{T - 8}" text-anchor="end" {mono} font-size="8" fill="#4f6381">mV</text>')
    parts.append(f'<text x="{W - R}" y="{H - 8}" text-anchor="end" {mono} font-size="8" fill="#4f6381">MHz</text>')
    parts.append("</svg>")
    return "".join(parts)


def envelope_card(c: Dict[str, Any], m: Dict[str, Any]) -> str:
    svg = envelope_svg(c, m)
    if not svg:
        # No writable frequency/voltage window: the live-readings card below
        # already lists every value, so there is nothing to duplicate here.
        return ""
    plan = c["plan"]
    legend = (
        '<div class="legend"><span><i style="background:#9fb4d0;opacity:.55"></i>allowed option</span>'
        + ('<span><i style="background:#a78bfa"></i>stage 1 ladder</span>' if plan else "")
        + '<span><i style="background:#22d3ee"></i>current live point</span>'
        + ('<span><i style="background:#fb7185"></i>failed point</span>' if c["run"] and c["run"]["results"] else "")
        + "</div>"
    )
    chips = chip(f"{len(m['freq_knob'].values)} \u00d7 {len(m['volt_knob'].values)} options", "cyan")
    if plan:
        chips += chip(f"{plan['preview'].get('points', 0)}-point plan", "violet")
    limits = axeos_limits(c.get("settings") or {})
    note = (
        "The dashed box is the window this tool may write to: firmware options clipped to "
        f"the {limits['frequency_floor']:g}-{limits['frequency_ceiling']:g} MHz / "
        f"{limits['voltage_floor']:g}-{limits['voltage_ceiling']:g} mV safety window. "
        "Points are allowed options, not measurements."
    )
    if m["outside"]:
        note = (
            "The live point is outside the safe window, so a sweep cannot test the current setting. "
            "The console shows the real value instead of clamping it."
        )
    return (
        f'<div class="card"><div class="card-head"><div><div class="card-title">Operating envelope</div>'
        f'<div class="card-sub">allowed by the tool \u00b7 grid, not measurements</div></div>'
        f'<div class="chips">{chips}</div></div>'
        f'<div class="chart">{svg}</div>{legend}<p class="note">{esc(note)}</p></div>'
    )


def telemetry_card(c: Dict[str, Any], m: Dict[str, Any]) -> str:
    rows = [
        ("Hashrate", f"{fmt(m['hashrate'], 2)} TH/s" if m["hashrate"] is not None else "not reported"),
        ("Power", f"{fmt(m['power'], 1)} W" if m["power"] is not None else "not exposed reliably"),
        ("Efficiency", f"{fmt(m['jth'], 2)} J/TH" if m["jth"] is not None else "cannot be calculated"),
        ("ASIC temperature", f"{fmt(m['temp'], 1)} \u00b0C" if m["temp"] is not None else "not reported"),
        ("VR temperature", f"{fmt(m['vr'], 1)} \u00b0C" if m["vr"] is not None else "not reported"),
        ("Fan", f"{fmt(m['fan'], 0)} rpm" if m["fan"] is not None else "not reported"),
        ("Frequency", f"{fmt(m['freq'], 0)} MHz" if m["freq"] is not None else "not reported by this adapter"),
        ("Core voltage", f"{fmt(m['volt'], 0)} mV" if m["volt"] is not None else "not reported by this adapter"),
        ("Hardware errors", f"{fmt(m['errors'], 2)} %" if m["errors"] is not None else "not reported"),
        ("Shares", f"{fmt(m['accepted'], 0)} accepted \u00b7 {fmt(m['rejected'], 0)} rejected"
         if m["accepted"] is not None else "not reported"),
    ]
    body = "".join(
        f"<tr><td>{esc(label)}</td><td>{esc(value)}</td></tr>" for label, value in rows
    )
    source = "Existing adapter read" if c["reachable"] else "No live read"
    return (
        f'<div class="card"><div class="card-head"><div><div class="card-title">Read-only telemetry</div>'
        f'<div class="card-sub">{esc(source)} \u00b7 no tuning interface</div></div>'
        f'{chip("no tuning interface", "slate")}</div>'
        f'<div class="chart"><table class="compare telemetry"><tr><th>Reading</th><th>Value</th></tr>{body}</table></div>'
        '<p class="note">Only fields the firmware actually answers are shown. Missing values stay missing \u2014 '
        "no voltage, power draw or sweet spot is inferred from vendor-encoded data.</p></div>"
    )


# ---------------------------------------------------------------- plan + truth
def human_time(minutes: float) -> str:
    total = int(round(minutes))
    hours, mins = divmod(max(0, total), 60)
    return (f"{hours} h {mins} m" if hours and mins else
            (f"{hours} h" if hours else f"{mins} m"))


def plan_card(c: Dict[str, Any]) -> str:
    plan = c["plan"]
    caps = c["caps"]
    if plan is None:
        reasons = list(getattr(caps, "notes", []) or []) if caps is not None else []
        reasons.append("A sweep needs a writable frequency, voltage or power knob.")
        if c["plan_error"]:
            reasons.append(c["plan_error"])
        items = "".join(f"<li>{esc(reason)}</li>" for reason in reasons[:4])
        return (
            '<div class="card"><div class="card-head"><div><div class="card-title">Sweep plan</div>'
            '<div class="card-sub">not available for this firmware</div></div>'
            + chip("no writable knob", "slate")
            + "</div>"
            '<div class="empty"><div><b>No sweep can be planned here</b><p>The engine refuses this device '
            "instead of guessing a setting. The console keeps monitoring it read-only.</p></div></div>"
            f'<ul class="limits">{items}</ul>'
            '<div class="safety">' + chip("read-only", "slate") + chip("stats only", "slate")
            + chip("nothing written", "green") + "</div></div>"
        )

    preview = plan["preview"]
    points = int(num(preview.get("points"), 0))
    timing = c["settings"].get("timing") or {}
    settle = num(timing.get("settle_time_seconds"), 150)
    measure = num(timing.get("measure_time_seconds"), 300)
    minutes = (points * (settle + measure) + 30) / 60.0

    stages: List[str] = []
    initial = plan.get("initial") or []
    for index, stage in enumerate(preview.get("stages") or [], 1):
        if "what" in stage:
            title = str(stage.get("what") or "")
            detail = f"{int(num(stage.get('points'), 0))} points"
            values: List[str] = []
            if index == 1 and initial:
                values = [f"{num(p.get('coreVoltage'), 0):g} mV" for p in initial if p.get("coreVoltage") is not None]
                if values:
                    detail = f"{len(values)} allowed voltages \u00b7 start with the lowest"
        else:
            title = str(stage.get("knob") or "")
            values = [f"{num(v, 0):g}" for v in (stage.get("values") or [])]
            detail = f"{len(values)} allowed values"
        chips_html = ""
        if values:
            shown = values[:12]
            extra = "" if len(values) <= 12 else f'<span>+{len(values) - 12} more</span>'
            chips_html = '<div class="vals">' + "".join(f"<span>{esc(v)}</span>" for v in shown) + extra + "</div>"
        stages.append(
            f'<div class="stage"><div class="stage-no">{index}</div><div>'
            f"<b>{esc(title.title() if title.islower() else title)}</b>"
            f"<span>{esc(detail)}</span>{chips_html}</div></div>"
        )

    safety = c["settings"].get("safety") or {}
    limits = axeos_limits(c["settings"])
    safety_chips = "".join([
        chip(f">= {fmt(limits['frequency_floor'], 0)} MHz", "green"),
        chip(f">= {fmt(limits['voltage_floor'], 0)} mV", "green"),
        chip(f"{fmt(num(safety.get('max_asic_temp_c'), 75), 0)} \u00b0C ASIC"),
        chip(f"{fmt(num(safety.get('max_vr_temp_c'), 87), 0)} \u00b0C VR"),
        chip(f"{fmt(num(safety.get('max_error_pct'), 2), 1)} % errors"),
        chip(f"{fmt(num(safety.get('max_offline_points'), 2), 0)} offline points"),
        chip("restore originals", "green"),
    ])

    return (
        '<div class="card"><div class="card-head"><div><div class="card-title">Sweep plan</div>'
        f'<div class="card-sub">{esc(plan["label"])} \u00b7 generated inside the safety floor</div></div>'
        '<div class="chips">' + chip(plan["mode"], "cyan") + chip("dry run", "violet") + "</div></div>"
        '<div class="plan-stats">'
        f'<div class="plan-stat"><b>{points}</b><span>points</span></div>'
        f'<div class="plan-stat"><b>~{human_time(minutes)}</b><span>estimated</span></div>'
        f'<div class="plan-stat"><b>{settle:g} + {measure:g} s</b><span>settle + measure</span></div>'
        "</div>"
        + "".join(stages)
        + f'<div class="safety">{safety_chips}</div>'
        '<div class="card-foot">Starting this plan writes frequency and voltage to the miner. '
        "Use <b>Start Sweet Spot</b> above: it asks for confirmation, runs the CLI in the background, "
        "writes its output to the Sweet Spot run log, "
        "and the engine restores the original setting when it finishes or you press Stop. "
        "Nothing is saved automatically: use <b>Save best point</b> afterwards and confirm again.</div></div>"
    )


def verification(c: Dict[str, Any], m: Dict[str, Any]) -> Dict[str, Any]:
    run = c["run"]
    caps = c["caps"]
    writable = caps is not None and bool(getattr(caps, "writable_knobs", []))
    best = None
    if run and run.get("recommendation"):
        best = run["recommendation"].get("efficiency")
    points = len(run["results"]) if run else 0

    rows: List[Tuple[str, str, str]] = []
    rows.append((
        "Current live",
        f"{fmt(m['freq'], 0)} MHz \u00b7 {fmt(m['volt'], 0)} mV" if m["freq"] is not None and m["volt"] is not None
        else ("live read only" if c["reachable"] else "not answering"),
        f"{fmt(m['jth'], 2)} J/TH" if m["jth"] is not None else "\u2014",
    ))
    rows.append((
        "Best verified",
        f"{fmt(best.get('frequency'), 0)} MHz \u00b7 {fmt(best.get('coreVoltage'), 0)} mV" if best else "\u2014",
        f"{fmt(best.get('j_per_th'), 2)} J/TH" if best else "no valid measured point",
    ))
    rows.append((
        "Last run",
        f"{run['started'].replace('T', ' ')}" if run and run["started"] else "\u2014",
        f"{run['status']} \u00b7 {points} point{'s' if points != 1 else ''}" if run else "never run by this tool",
    ))
    restored = None if not run else run.get("restored")
    rows.append((
        "Settings restored",
        "yes" if restored is True else ("no" if restored is False else ("not recorded" if run else "\u2014")),
        ("original setting back" if restored is True else
         ("needs a check" if restored is False else ("unknown" if run else "nothing to restore"))),
    ))

    if not writable:
        state = ("limited", "No sweet spot is measurable",
                 "This firmware has no writable tuning knob, so there is nothing to sweep and nothing to "
                 "recommend. Efficiency is shown only when the firmware reports power.")
    elif not c["reachable"]:
        state = ("", "Cannot verify an offline miner",
                 "The miner is not answering. The stored run below is historical and is not presented as current.")
    elif best is None:
        title = "No verified sweet spot yet" if not run else "No verified sweet spot"
        text = ("This miner has no saved run. The efficiency above is a live snapshot; it has not been tested "
                "against neighbouring voltage and frequency points.") if not run else (
                f"The saved run is marked {run['status']}"
                + (f" and stopped with: {run['stop_reason']}" if run.get("stop_reason") else "")
                + ". It produced no measured point that passed the guards, so nothing is recommended.")
        state = ("", title, text)
    else:
        state = ("green", "Measured recommendation available",
                 f"The saved run produced {points} point{'s' if points != 1 else ''} and one of them passed every "
                 "guard. That point is never saved automatically: use Save best point (with its own "
                 "confirmation) to write it to the miner.")

    if best is not None:
        note = (f"Best verified point: {fmt(best.get('frequency'), 0)} MHz / {fmt(best.get('coreVoltage'), 0)} mV "
                f"at {fmt(best.get('j_per_th'), 2)} J/TH and {fmt(best.get('hashrate_th'), 2)} TH/s, "
                f"measured {run['started'].replace('T', ' ')}.")
    elif m["jth"] is not None:
        note = ("The J/TH above is power \u00f7 hashrate from one live read. It is not a verified optimum and "
                "must not be treated as one.")
    else:
        note = ("Without a reliable power figure there is no J/TH and therefore no sweet spot to state. "
                "The console leaves the value empty.")
    return {"tone": state[0], "title": state[1], "text": state[2], "rows": rows, "note": note,
            "badge": "measured" if best else ("not measurable" if not writable else "unverified")}


def verify_card(c: Dict[str, Any], m: Dict[str, Any]) -> str:
    v = verification(c, m)
    tone = "green" if v["tone"] == "green" else ("" if v["tone"] != "limited" else "limited")
    badge_tone = "green" if v["badge"] == "measured" else ("slate" if v["badge"] == "not measurable" else "amber")
    rows = "".join(
        f"<tr><td>{esc(a)}</td><td>{esc(b)}</td><td>{esc(d)}</td></tr>" for a, b, d in v["rows"]
    )
    return (
        '<div class="card"><div class="card-head"><div><div class="card-title">Sweet-spot status</div>'
        '<div class="card-sub">verified against measured points</div></div>'
        + chip(v["badge"], badge_tone)
        + "</div>"
        f'<div class="state {tone}"><div><b>{esc(v["title"])}</b><p>{esc(v["text"])}</p></div></div>'
        f'<table class="compare"><tr><th>Check</th><th>Setting</th><th>Efficiency</th></tr>{rows}</table>'
        f'<div class="compare-note">{esc(v["note"])}</div></div>'
    )


def provenance_card(c: Dict[str, Any]) -> str:
    firmware = c["firmware"] or {}
    run = c["run"]
    telemetry = c.get("telemetry") or {}
    evidence = "; ".join(str(item) for item in (firmware.get("evidence") or [])[:2]) or "\u2014"
    rows = [
        ("Target", c["target"]),
        ("Telemetry endpoint", telemetry.get("read_url") or telemetry.get("read_path") or "adapter read"),
        ("Firmware log", telemetry.get("log_url") or "not exposed by this firmware"),
        ("Firmware", f"{firmware.get('label') or 'unknown'} \u00b7 {firmware.get('version') or 'unknown'}"),
        ("Detection evidence", evidence),
        ("Read at", c["captured"].strftime("%Y-%m-%d %H:%M:%S")),
        ("Read duration", f"{c['elapsed']:.1f} s"),
        ("Stored run", run["path"] if run else "none"),
        ("Writes performed", "none \u2014 this page only reads; controls spawn a confirmed run"),
    ]
    if c["stored"] and not c["reachable"]:
        rows.insert(1, ("Last known", "devices/ snapshot, shown because the miner is offline"))
    prov = "".join(
        f'<div class="prov-row"><span>{esc(a)}</span><b>{esc(b)}</b></div>' for a, b in rows
    )

    notes: List[str] = []
    for source in (firmware.get("notes") or [], getattr(c["caps"], "notes", []) or [],
                   c["warnings"], [c["read_error"]] if c["read_error"] else []):
        for item in source:
            text = str(item or "").strip()
            if text and text not in notes:
                notes.append(text)
    notes_html = "".join(f"<li>{esc(item)}</li>" for item in notes[:10]) or "<li>Nothing extra to report.</li>"
    return (
        '<div class="card"><div class="card-head"><div><div class="card-title">Notes &amp; provenance</div>'
        '<div class="card-sub">where every number came from</div></div>'
        + chip("read-only view", "green") + "</div>"
        f'<div class="prov-grid"><ul class="notes">{notes_html}</ul><div class="prov">{prov}</div></div></div>'
    )


# --------------------------------------------------------------------- banner
def banner(tone: str, title: str, text: str, items: Optional[List[str]] = None) -> str:
    extra = "".join(f"<li>{esc(item)}</li>" for item in items or [])
    list_html = f"<ul>{extra}</ul>" if extra else ""
    return (
        f'<div class="banner {tone}"><div><b>{esc(title)}</b>'
        f"<div>{esc(text)}</div>{list_html}</div></div>"
    )


def status_banner(c: Dict[str, Any], m: Dict[str, Any]) -> str:
    firmware = c["firmware"] or {}
    caps = c["caps"]
    writable = caps is not None and bool(getattr(caps, "writable_knobs", []))

    if not c["reachable"]:
        text = c["error"] or "No port answered on the last probe."
        stored = c["stored"]
        if isinstance(stored, dict):
            last = stored.get("firmware") or {}
            text += (f" Last stored identity: {last.get('label') or 'unknown firmware'}"
                     f" / {last.get('model') or 'unknown model'} / {last.get('version') or 'unknown version'}.")
        return banner("bad", f"{c['ip']} is not answering", text
                      + " No live hashrate, temperature or power can be shown, and none is estimated.")

    if c["auth_required"]:
        return banner(
            "limited", "This firmware wants a login",
            "The API answered but it is protected. The console does not send credentials, so nothing was read "
            "and nothing was changed.",
        )

    if c.get("read_error"):
        return banner(
            "bad", "The firmware answered, but the live read failed",
            "Detection worked, yet the telemetry call returned an error. No number is filled in for this: "
            "the readings stay unavailable until the miner answers again.",
            [str(c["read_error"])],
        )

    if not writable:
        if firmware.get("open_source"):
            title = "Open firmware with no writable tuning knob"
            text = ("The firmware is open source, but it exposes no frequency, voltage or power setting that "
                    "can be swept. The console will not write to this device.")
        else:
            title = "Closed firmware, statistics only"
            text = ("The console can monitor this miner, but it cannot test or claim a sweet spot. "
                    "No frequency, voltage or power control is exposed, and the engine refuses it by design.")
        extra = []
        if m["power"] is None:
            extra.append("Power is not reported reliably, so efficiency stays blank instead of being guessed.")
        return banner("limited", title, text, extra)

    problems = issues(c, m)
    if problems:
        return banner(
            "warn", "The live read needs attention",
            "Nothing here is hidden or clamped: the real value is shown and flagged. A sweep would stop at "
            "these guards.",
            problems,
        )
    return banner(
        "info", "Live read is inside every guard",
        "Hashrate, temperatures and power come from the firmware API and refresh automatically every couple of "
        "seconds. The numbers are measurements, not a verified optimum.",
    )


# ----------------------------------------------------------------------- page
def gif_available() -> bool:
    for path in (DESKTOP_GIF, brand.gif_path()):
        if path and os.path.isfile(path):
            return True
    return False


def video_path() -> Optional[str]:
    for path in VIDEO_CANDIDATES:
        if os.path.isfile(path):
            return path
    return None


def video_available() -> bool:
    return video_path() is not None


def page(title: str, body: str, *, strip: str = "", refresh: str = "") -> str:
    mark = '<img src="/brand.gif" alt="Royal R" width="40" height="40">' if gif_available() else ""
    if video_available():
        brand_mark = (
            '<video class="brand-video" src="/brand.mp4" muted autoplay loop playsinline '
            'preload="auto" title="Universal Miner Sweet-Spot Console" '
            'aria-label="Universal Miner Sweet-Spot Console"></video>'
        )
    else:
        brand_mark = ('<span class="name"><b>Universal Miner</b>'
                      '<span>Sweet-Spot Console</span></span>')
    actions = ""
    if refresh:
        actions += f'<a class="btn ghost" href="{esc(refresh)}">Refresh</a>'
    actions += '<a class="btn ghost" href="/network">All miners</a>'
    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{esc(title)}</title>
<style>{CSS}</style>
</head><body>
<div class="strip"><div class="wrap">
  <div><b>Live console</b> &middot; starting a sweep writes settings and restores them afterwards</div>
  <div class="right">{esc(strip) or "auto-refreshing live data"}</div>
</div></div>
<header class="top"><div class="wrap">
  <a class="brand" href="/network">{mark}{brand_mark}</a>
  <div class="spacer"></div>{actions}
</div></header>
<main><div class="wrap">{body}</div></main>
<footer><div class="wrap">
  <div><b>Universal Miner Sweet-Spot</b> &middot; web console</div>
  <div>Start and Save run the proven CLI in the background: snapshot, guards, restore. Saving is always a separate confirmation.</div>
</div></footer>
</body></html>"""


def run_script() -> str:
    return r"""<script>
(function () {
  "use strict";
  var bar = document.getElementById("runbar");
  if (!bar) return;
  var ip = bar.dataset.ip;
  var token = bar.dataset.token;
  var canStart = bar.dataset.canStart === "1";
  var blockReason = bar.dataset.blockReason || "";
  var running = bar.dataset.running === "1";
  var stopping = false;
  var startBtn = document.getElementById("startBtn");
  var stopBtn = document.getElementById("stopBtn");
  var saveBtn = document.getElementById("saveBtn");
  var reportBtn = document.getElementById("reportBtn");
  var state = document.getElementById("runState");
  var hint = document.getElementById("runHint");
  var chips = document.getElementById("runChips");
  var logEl = document.getElementById("runLog");
  var blockHint = canStart ? "" : (blockReason || hint.textContent);
  var timer = null;
  var autoOpened = "";
  var activityEl = document.querySelector(".head h1 .ul-status[data-ul-ip]");

  function say(tone, text) {
    state.className = "runstate" + (tone ? " " + tone : "");
    state.textContent = text;
  }

  function setActivity(name, label) {
    if (!activityEl) return;
    activityEl.className = "ul-status is-" + name;
    activityEl.setAttribute("role", "img");
    activityEl.setAttribute("aria-label", label || name);
  }

  function lock(button, blocked) {
    if (!button) return;
    if (blocked) button.setAttribute("aria-disabled", "true");
    else button.removeAttribute("aria-disabled");
  }

  function showReport(show) {
    if (!reportBtn) return;
    reportBtn.hidden = false;
    reportBtn.href = "/report/" + encodeURIComponent(ip);
    reportBtn.className = "btn ghost" + (show ? "" : " missing");
    reportBtn.title = show
      ? "Open the latest report for this miner."
      : "No report exists yet. Open to see what is missing.";
  }

  function updateSave(d) {
    if (!saveBtn) return;
    var ready = !!d.save_ready && !d.running;
    saveBtn.style.display = ready ? "" : "none";
    saveBtn.disabled = !ready;
  }

  function paint(d) {
    var wasRunning = running;
    running = !!d.running;
    stopping = !!d.stopping;
    updateSave(d);
    setActivity(d.activity || (running ? "running" : "waiting"), d.activity_label);
    if (running) {
      lock(startBtn, true);
      startBtn.title = "A run is already active for this miner.";
      lock(stopBtn, stopping);
      stopBtn.title = stopping ? "Stop already requested - restoring." : "Stop the active run and restore the original settings.";
      showReport(!!d.report);
      say("busy", stopping ? "stop requested - restoring" : "run active");
      hint.textContent = "points recorded: " + d.points + (d.folder ? " \u00b7 " + d.folder : "");
      if (chips) chips.innerHTML = '<span class="chip cyan">run active</span>';
    } else {
      lock(startBtn, !canStart);
      startBtn.title = canStart ? "Start the sweep." : blockHint;
      lock(stopBtn, true);
      stopBtn.title = "No run is active. Start one first.";
      showReport(!!d.report);
      var bits = [];
      if (d.status && d.status !== "idle") bits.push(d.status);
      if (d.points) bits.push(d.points + " point(s)");
      if (d.restored === true) bits.push("settings restored");
      if (d.restore_error) bits.push("restore error: " + d.restore_error);
      if (d.saved_label) bits.push("saved " + d.saved_label);
      else if (d.save_error) bits.push("not saved: " + d.save_error);
      say((d.status === "finished" || d.restored === true) ? "ok" : (d.stale ? "bad" : ""),
          bits.join(" \u00b7 ") || "idle");
      if (canStart) {
        hint.textContent = d.saved_label
          ? "Saved to the miner: " + d.saved_label + " (most efficient point, confirmed). Start again any time."
          : (d.save_ready
              ? "The last run finished cleanly. Use Save best point to write its winner (you will be asked again)."
              : "Ready. Start writes each planned point and restores the originals. Saving a winner is a separate step.");
      } else {
        hint.textContent = blockHint;
      }
      if (chips) chips.innerHTML = '<span class="chip slate">' + (d.stale ? "interrupted" : "idle") + '</span>';
      // A run that finished on its own left the originals in place; open its
      // report once so the result is right in front of you.
      if (wasRunning && !d.stale && !d.stop_reason && d.status === "finished" && d.report) {
        openReportOnce(d.folder || ip);
      }
    }
  }

  function openReportOnce(key) {
    if (!key || autoOpened === key) return;
    autoOpened = key;
    var url = "/report/" + encodeURIComponent(ip);
    var win = null;
    try { win = window.open(url, "_blank"); } catch (exc) { win = null; }
    if (!win) location.href = url;
  }

  function schedule(ms) {
    if (timer) clearTimeout(timer);
    timer = setTimeout(poll, ms);
  }

  async function poll() {
    try {
      var response = await fetch("/status?ip=" + encodeURIComponent(ip), { cache: "no-store" });
      var data = await response.json();
      if (!response.ok || data.ok === false) {
        throw new Error(data.message || ("HTTP " + response.status));
      }
      paint(data);
      var logResponse = await fetch("/log/" + encodeURIComponent(ip), { cache: "no-store" });
      var logData = await logResponse.json();
      if (logData && logData.lines && logData.lines.length) {
        var stick = logEl.scrollTop + logEl.clientHeight >= logEl.scrollHeight - 28;
        logEl.textContent = logData.lines.join("\n");
        if (stick || data.running) logEl.scrollTop = logEl.scrollHeight;
      } else if (!data.has_log && !data.running) {
        logEl.textContent = "no run log for this miner yet.";
      }
      schedule(data.running ? 2000 : 8000);
    } catch (exc) {
      say("bad", "status unavailable: " + (exc.message || "request failed"));
      schedule(8000);
    }
  }

  async function post(url, fields) {
    var response = await fetch(url, {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams(fields).toString()
    });
    var data = {};
    try { data = await response.json(); } catch (exc) { data = {}; }
    if (!response.ok || data.ok === false) {
      throw new Error(data.message || ("HTTP " + response.status));
    }
    return data;
  }

  startBtn.addEventListener("click", async function () {
    if (running) {
      say("bad", "run already active");
      hint.textContent = "A run is already active for " + ip + ". Use Stop to end it and restore the originals.";
      return;
    }
    if (!canStart) {
      say("bad", "cannot start");
      hint.textContent = blockHint;
      return;
    }
    var accepted = confirm(
      "Start a Sweet Spot sweep on " + ip + "?\n\n" +
      "This writes frequency/voltage (or power) settings to the miner, measures each point, " +
      "and restores the original values when it finishes or you press Stop.\n\n" +
      "When it finishes, the original settings stay in place and its report opens. " +
      "Saving a winning point is a separate step that asks you again.\n\n" +
      "The run happens in the background; its output streams to the Sweet Spot run log, " +
      "while the firmware's own log stays in the Miner Logs panel."
    );
    if (!accepted) return;
    lock(startBtn, true);
    say("busy", "starting...");
    hint.textContent = "Reading the miner first; the run starts only if the safety checks pass.";
    try {
      var data = await post("/start", { ip: ip, token: token });
      setActivity("running", "test in progress");
      hint.textContent = data.message || "run started";
      poll();
    } catch (exc) {
      lock(startBtn, !canStart);
      say("bad", "could not start");
      hint.textContent = exc.message || "could not start";
    }
  });

  stopBtn.addEventListener("click", async function () {
    if (!running) {
      say("bad", "no active run");
      hint.textContent = "No run is active for " + ip + ". Start a run before using Stop.";
      return;
    }
    if (stopping) {
      say("busy", "stop already requested - restoring");
      return;
    }
    var accepted = confirm(
      "Stop the active run on " + ip + "?\n\n" +
      "The current step will finish, the original settings will be restored, and the report will be written. " +
      "The most efficient point is not saved when you stop early."
    );
    if (!accepted) return;
    stopping = true;
    lock(stopBtn, true);
    setActivity("stopping", "stop requested, finishing the current step safely");
    say("busy", "stop requested...");
    hint.textContent = "Waiting for the current step, then the originals are restored.";
    try {
      var data = await post("/stop", { ip: ip, token: token });
      hint.textContent = data.message || "stop requested";
    } catch (exc) {
      stopping = false;
      lock(stopBtn, false);
      say("bad", "could not stop");
      hint.textContent = exc.message || "could not stop";
    }
    poll();
  });

  if (saveBtn) saveBtn.addEventListener("click", async function () {
    if (running) {
      say("bad", "run already active");
      return;
    }
    var accepted = confirm(
      "Save the winning point to " + ip + "?\n\n" +
      "This writes the most efficient point measured by the last finished run and reads it back. " +
      "If the write cannot be confirmed, the original settings are restored again.\n\n" +
      "Nothing is saved automatically, and a run that stopped early can never be saved."
    );
    if (!accepted) return;
    saveBtn.disabled = true;
    say("busy", "saving...");
    hint.textContent = "Writing the winning point and reading it back.";
    try {
      var data = await post("/save", { ip: ip, token: token });
      say("ok", "saved");
      hint.textContent = data.message || "saved and read back";
      poll();
    } catch (exc) {
      saveBtn.disabled = false;
      say("bad", "could not save");
      hint.textContent = exc.message || "could not save";
    }
  });

  if (logEl) logEl.scrollTop = logEl.scrollHeight;
  poll();
})();
</script>"""


def rt_script() -> str:
    """Canvas charts for the real-time card, fed by the existing /live poll.

    There is no simulator here.  ``window.RT.ingest`` is called from the live
    poll's ``paint`` with the raw ``series`` block of the payload; a value the
    firmware did not report stays ``null`` and is skipped by the line drawing.
    """
    return r"""<script>
(function () {
  "use strict";
  var card = document.getElementById("rtCard");
  if (!card) return;

  var C = {
    cyan: "#22d3ee", violet: "#a78bfa", green: "#34d399", amber: "#fbbf24",
    rose: "#fb7185", blue: "#60a5fa", grid: "rgba(126,164,214,.13)",
    text: "#dbe4f0", muted: "#8aa0bf", dim: "#657c9c"
  };
  var MONO = '"Cascadia Mono","JetBrains Mono",Consolas,monospace';
  var HISTORY = 3600;

  var state = { window: 300, paused: false, points: [], updated: 0, shares: [] };

  function f(v, d) { return (v === null || v === undefined || !isFinite(v)) ? "\u2014" : v.toFixed(d); }
  function n(v) {
    if (v === null || v === undefined || v === "") return null;
    var x = Number(v);
    return isFinite(x) ? x : null;
  }
  function group(v) { return (v === null || v === undefined) ? "\u2014" : Math.round(v).toLocaleString(); }
  function clamp(v, a, b) { return Math.max(a, Math.min(b, v)); }

  function pointFrom(s, t) {
    var g = s.guards || {};
    return {
      t: t,
      hr: n(s.hashrate), h1: n(s.hashrate_1m), h10: n(s.hashrate_10m),
      h1h: n(s.hashrate_1h), h1d: n(s.hashrate_1d),
      p: n(s.power), j: n(s.efficiency), temp: n(s.temp), vr: n(s.vr),
      f2: n(s.fan), f1: n(s.fan2), f2p: n(s.fan_pct), f1p: n(s.fan_pct2),
      err: n(s.errors), iv: n(s.input_volt), ia: n(s.input_current),
      wifi: n(s.wifi), ping: n(s.pool_ping),
      freq: n(s.frequency), afreq: n(s.actual_frequency),
      volt: n(s.voltage), avolt: n(s.actual_voltage),
      acc: n(s.accepted), rej: n(s.rejected), sr: null,
      up: n(s.uptime), best: n(s.best_diff), sess: n(s.best_session_diff),
      pdiff: n(s.pool_difficulty), maxp: n(s.max_power),
      lim: { temp: n(g.temp), vr: n(g.vr), err: n(g.errors) }
    };
  }

  function last() { return state.points[state.points.length - 1] || null; }

  function trim() {
    if (!state.points.length) return;
    var cut = state.points[state.points.length - 1].t - HISTORY;
    while (state.points.length && state.points[0].t < cut) state.points.shift();
  }

  function visible() {
    var p = state.points;
    if (!p.length) return [];
    var t1 = p[p.length - 1].t, t0 = t1 - state.window, out = [];
    for (var i = 0; i < p.length; i++) if (p[i].t >= t0) out.push(p[i]);
    return out;
  }

  /* Shares per minute from the accepted counter's real change.  The first
     ~20 s after a reload has no rate yet, so the line stays empty instead of
     inventing one. */
  function updateShares(p, t) {
    if (p.acc === null) { p.sr = null; return; }
    var hist = state.shares;
    if (hist.length && p.acc < hist[hist.length - 1].acc) hist.length = 0;
    if (!hist.length || t - hist[hist.length - 1].t >= 1) hist.push({ t: t, acc: p.acc });
    while (hist.length > 1 && hist[0].t < t - 90) hist.shift();
    var ref = hist[0], span = t - ref.t;
    p.sr = (span >= 20 && p.acc >= ref.acc) ? (p.acc - ref.acc) / (span / 60) : null;
  }

  function ingest(data) {
    if (!data || data.ok !== true) { fail(data && data.error); return; }
    if (state.paused) return;
    var t = n(data.read_at_epoch);
    if (t === null) t = Date.now() / 1000;
    var p = pointFrom(data.series || {}, t);
    if (p.hr === null && p.p === null && p.temp === null) {
      fail("the live payload carried no readings");
      return;
    }
    var prev = last();
    if (prev && t > prev.t && t - prev.t > 120) {
      // A long gap is not a straight line: start a fresh, honest segment.
      state.points = [];
      state.shares = [];
      prev = null;
    }
    if (prev && t <= prev.t) t = prev.t + 0.001;
    p.t = t;
    updateShares(p, t);
    state.points.push(p);
    trim();
    state.updated = t;
    renderAll();
  }

  function fail(message) {
    var el = document.getElementById("rtUpdated");
    if (!el) return;
    el.textContent = message ? ("read failed: " + message) : "read failed";
    el.classList.add("bad");
  }

  /* ----------------------------------------------------------------- charts */
  function thresholdPack(def, p) {
    if (typeof def.thresholds === "function") return def.thresholds(p) || [];
    return def.thresholds || [];
  }

  var DEFS = [
    {
      id: "hashrate", label: "Hashrate", unit: "TH/s", big: true,
      series: [
        { key: "hr", name: "live", color: C.cyan, fill: true, digits: 2 },
        { key: "h10", name: "10 m avg", color: C.violet, dash: [5, 4], digits: 2 }
      ],
      summary: function (p) {
        return "1 m " + f(p.h1, 2) + " \u00b7 10 m " + f(p.h10, 2)
          + (p.h1h !== null ? " \u00b7 1 h " + f(p.h1h, 2) : "")
          + (p.h1d !== null ? " \u00b7 1 d " + f(p.h1d, 2) : "");
      }
    },
    {
      id: "power", label: "Power", unit: "W", big: true,
      series: [{ key: "p", name: "power", color: C.amber, fill: true, digits: 1 }],
      thresholds: function (p) {
        return p && p.maxp !== null
          ? [{ value: p.maxp, label: f(p.maxp, 0) + " W cap", color: C.rose }] : [];
      },
      summary: function (p) {
        return p.maxp !== null
          ? f(p.p / p.maxp * 100, 0) + " % of the " + f(p.maxp, 0) + " W declared cap"
          : "declared cap not reported";
      }
    },
    {
      id: "efficiency", label: "Efficiency", unit: "J/TH", big: true,
      series: [{ key: "j", name: "J/TH", color: C.green, fill: true, digits: 2 }],
      summary: function () { return "power \u00f7 hashrate, live"; }
    },
    {
      id: "temp", label: "ASIC temperature", unit: "\u00b0C", big: true,
      series: [{ key: "temp", name: "ASIC", color: C.rose, fill: true, digits: 1 }],
      thresholds: function (p) {
        return p && p.lim.temp !== null
          ? [{ value: p.lim.temp, label: f(p.lim.temp, 0) + " \u00b0C guard", color: C.rose }] : [];
      },
      summary: function (p) {
        return p.lim.temp !== null
          ? f(p.lim.temp - p.temp, 1) + " \u00b0C below the guard" : "guard not reported";
      }
    },
    {
      id: "vr", label: "VR temperature", unit: "\u00b0C", big: true,
      series: [{ key: "vr", name: "VR", color: C.violet, fill: true, digits: 1 }],
      thresholds: function (p) {
        return p && p.lim.vr !== null
          ? [{ value: p.lim.vr, label: f(p.lim.vr, 0) + " \u00b0C guard", color: C.violet }] : [];
      },
      summary: function (p) {
        return p.lim.vr !== null
          ? f(p.lim.vr - p.vr, 1) + " \u00b0C below the guard" : "guard not reported";
      }
    },
    {
      id: "fan", label: "Fan speed", unit: "rpm", big: true,
      series: [
        { key: "f2", name: "M2", color: C.cyan, digits: 0 },
        { key: "f1", name: "M1", color: C.violet, digits: 0 }
      ],
      digits: 0,
      summary: function (p) { return "M2 " + f(p.f2p, 0) + " % \u00b7 M1 " + f(p.f1p, 0) + " %"; }
    },

    {
      id: "errors", label: "Hardware errors", unit: "%", big: false,
      series: [{ key: "err", name: "errors", color: C.rose, fill: true, digits: 2 }],
      thresholds: function (p) {
        return p && p.lim.err !== null
          ? [{ value: p.lim.err, label: f(p.lim.err, 0) + " % guard", color: C.rose }] : [];
      },
      summary: function (p) {
        return p.lim.err !== null
          ? (p.err > p.lim.err ? "over the guard" : "within the guard") : "guard not reported";
      }
    },
    {
      id: "freq", label: "Frequency", unit: "MHz", big: false, step: true,
      series: [
        { key: "freq", name: "set", color: C.cyan, digits: 0 },
        { key: "afreq", name: "actual", color: C.amber, dash: [4, 4], digits: 0 }
      ],
      digits: 0,
      summary: function (p) { return "set " + f(p.freq, 0) + " / actual " + f(p.afreq, 0); }
    },
    {
      id: "volt", label: "Core voltage", unit: "mV", big: false, step: true,
      series: [
        { key: "volt", name: "set", color: C.violet, digits: 0 },
        { key: "avolt", name: "actual", color: C.amber, dash: [4, 4], digits: 0 }
      ],
      digits: 0,
      summary: function (p) { return "set " + f(p.volt, 0) + " / actual " + f(p.avolt, 0); }
    },
    {
      id: "inputv", label: "Input voltage", unit: "V", big: false,
      series: [{ key: "iv", name: "voltage", color: C.amber, fill: true, digits: 2 }],
      summary: function () { return "12 V rail at the board"; }
    },
    {
      id: "inputa", label: "Input current", unit: "A", big: false,
      series: [{ key: "ia", name: "current", color: C.cyan, fill: true, digits: 2 }],
      summary: function (p) {
        return (p.iv !== null && p.ia !== null)
          ? f(p.iv * p.ia, 1) + " W into the board" : "input not reported";
      }
    },
    {
      id: "wifi", label: "Wi-Fi signal", unit: "dBm", big: false,
      series: [{ key: "wifi", name: "RSSI", color: C.blue, fill: true, digits: 0 }],
      digits: 0,
      summary: function () { return "signal strength at the radio"; }
    },
    {
      id: "ping", label: "Pool ping", unit: "ms", big: false,
      series: [{ key: "ping", name: "RTT", color: C.green, fill: true, digits: 2 }],
      summary: function () { return "stratum round trip"; }
    },
    {
      id: "shares", label: "Share rate", unit: "/min", big: false,
      series: [{ key: "sr", name: "shares", color: C.green, fill: true, digits: 0 }],
      digits: 0,
      summary: function (p) {
        return group(p.acc) + " accepted \u00b7 " + group(p.rej) + " rejected";
      }
    }
  ];

  function agoLabel(sec) {
    if (sec >= 3600) return "\u2212" + Math.round(sec / 3600) + " h";
    if (sec >= 120) return "\u2212" + Math.round(sec / 60) + " m";
    return "\u2212" + Math.round(sec) + " s";
  }
  function tickText(v, d) {
    var a = Math.abs(v);
    if (a >= 1000000) return (v / 1000000).toFixed(1) + "M";
    if (a >= 1000) return (v / 1000).toFixed(a >= 10000 ? 0 : 1) + "k";
    return v.toFixed(d);
  }
  function bigNum(v) {
    if (v === null || v === undefined) return "\u2014";
    var a = Math.abs(v);
    if (a >= 1e12) return (v / 1e12).toFixed(2) + " T";
    if (a >= 1e9) return (v / 1e9).toFixed(1) + " G";
    if (a >= 1e6) return (v / 1e6).toFixed(1) + " M";
    if (a >= 1e3) return (v / 1e3).toFixed(1) + " k";
    return String(Math.round(v));
  }
  function humanTime(sec) {
    sec = Math.max(0, Math.floor(sec));
    var d = Math.floor(sec / 86400), h = Math.floor((sec % 86400) / 3600), m = Math.floor((sec % 3600) / 60);
    if (d) return d + "d " + h + "h";
    if (h) return h + "h " + m + "m";
    return m + "m";
  }

  var charts = [];

  function buildCharts() {
    var main = document.getElementById("rtMain");
    var more = document.getElementById("rtMore");
    if (!main || !more) return;
    DEFS.forEach(function (def) {
      var host = def.big ? main : more;
      var el = document.createElement("div");
      el.className = "rt-chart";
      el.setAttribute("data-id", def.id);

      var legend = def.series.map(function (sr) {
        return '<span><i style="--c:' + sr.color + '"></i><span data-leg="' + sr.key + '">\u2014</span></span>';
      }).join("");

      el.innerHTML =
        '<div class="rt-chart-head">' +
          '<span class="rt-chart-label">' + def.label + '</span>' +
          '<span class="rt-chart-val"><b data-cur>\u2014</b><small>' + def.unit + '</small></span>' +
        '</div>' +
        '<div class="rt-cv"><canvas></canvas><div class="rt-tip" hidden></div></div>' +
        '<div class="rt-chart-foot"><span class="rt-chart-legend">' + legend + '</span>' +
        '<span class="rt-range" data-range></span></div>';

      host.appendChild(el);
      var chart = {
        def: def, el: el,
        canvas: el.querySelector("canvas"),
        tip: el.querySelector(".rt-tip"),
        cur: el.querySelector("[data-cur]"),
        range: el.querySelector("[data-range]"),
        legs: {},
        hover: null
      };
      el.setAttribute("role", "img");
      chart.canvas.setAttribute("aria-hidden", "true");
      def.series.forEach(function (sr) {
        chart.legs[sr.key] = el.querySelector('[data-leg="' + sr.key + '"]');
      });
      chart.ctx = chart.canvas.getContext("2d");
      el.querySelector(".rt-cv").addEventListener("pointermove", function (ev) { onHover(chart, ev); });
      el.querySelector(".rt-cv").addEventListener("pointerleave", function () { onLeave(chart); });
      charts.push(chart);
    });
  }

  function onHover(chart, ev) {
    var rect = chart.canvas.getBoundingClientRect();
    chart.hover = { x: ev.clientX - rect.left, w: rect.width };
    draw(chart);
  }
  function onLeave(chart) {
    chart.hover = null;
    chart.tip.hidden = true;
    draw(chart);
  }

  function domain(chart, pts) {
    var lo = Infinity, hi = -Infinity;
    pts.forEach(function (p) {
      chart.def.series.forEach(function (sr) {
        var v = p[sr.key];
        if (v !== null && v !== undefined && isFinite(v)) {
          if (v < lo) lo = v;
          if (v > hi) hi = v;
        }
      });
    });
    thresholdPack(chart.def, pts.length ? pts[pts.length - 1] : null).forEach(function (th) {
      if (th.value < lo) lo = th.value;
      if (th.value > hi) hi = th.value;
    });
    if (!isFinite(lo) || !isFinite(hi)) return null;
    if (hi - lo < 1e-9) {
      var pad0 = Math.max(1, Math.abs(hi) * 0.01);
      lo -= pad0; hi += pad0;
    } else {
      var pad = (hi - lo) * 0.14;
      lo -= pad; hi += pad;
    }
    return [lo, hi];
  }

  function draw(chart) {
    var cv = chart.canvas, ctx = chart.ctx, def = chart.def;
    var w = cv.clientWidth || 0, h = cv.clientHeight || 0;
    if (!w || !h) return;
    var dpr = window.devicePixelRatio || 1;
    if (cv.width !== Math.round(w * dpr) || cv.height !== Math.round(h * dpr)) {
      cv.width = Math.round(w * dpr);
      cv.height = Math.round(h * dpr);
    }
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    ctx.clearRect(0, 0, w, h);

    var padL = 33, padR = 7, padT = 7, padB = 14;
    var pw = w - padL - padR, ph = h - padT - padB;
    var pts = visible();
    var d = domain(chart, pts);

    ctx.font = "8.5px " + MONO;
    ctx.textBaseline = "middle";

    if (!pts.length || !d) {
      ctx.fillStyle = C.dim;
      ctx.textAlign = "center";
      ctx.fillText("waiting for the first read\u2026", w / 2, h / 2);
      return;
    }

    var lp = pts[pts.length - 1];
    var ths = thresholdPack(def, lp);
    var t1 = lp.t, t0 = t1 - state.window;
    var lo = d[0], hi = d[1];
    function X(t) { return padL + (t - t0) / (t1 - t0) * pw; }
    function Y(v) { return padT + (1 - (v - lo) / (hi - lo)) * ph; }

    // grid + y labels
    ctx.textAlign = "right";
    for (var i = 0; i <= 2; i++) {
      var v = lo + (hi - lo) * (i / 2);
      var y = Y(v);
      ctx.strokeStyle = C.grid;
      ctx.lineWidth = 1;
      ctx.beginPath(); ctx.moveTo(padL, y + 0.5); ctx.lineTo(w - padR, y + 0.5); ctx.stroke();
      ctx.fillStyle = C.dim;
      ctx.fillText(tickText(v, def.digits != null ? def.digits : 1), padL - 6, y);
    }

    // x labels
    ctx.textAlign = "left"; ctx.fillStyle = C.dim;
    ctx.fillText(agoLabel(state.window), padL, h - 5);
    ctx.textAlign = "right";
    ctx.fillText("now", w - padR, h - 5);

    // thresholds
    ths.forEach(function (th) {
      var ty = Y(th.value);
      if (ty < padT || ty > padT + ph) return;
      ctx.save();
      ctx.setLineDash([4, 4]);
      ctx.strokeStyle = th.color;
      ctx.globalAlpha = 0.55;
      ctx.lineWidth = 1;
      ctx.beginPath(); ctx.moveTo(padL, ty); ctx.lineTo(w - padR, ty); ctx.stroke();
      ctx.restore();
      ctx.fillStyle = th.color;
      ctx.globalAlpha = 0.8;
      ctx.textAlign = "right";
      ctx.fillText(th.label, w - padR, ty - 6);
      ctx.globalAlpha = 1;
    });

    // series
    var step = Math.max(1, Math.floor(pts.length / Math.max(40, pw)));
    def.series.forEach(function (sr, si) {
      var coords = [];
      for (var k = 0; k < pts.length; k += step) {
        var p = pts[k];
        var vv = p[sr.key];
        if (vv === null || vv === undefined || !isFinite(vv)) continue;
        coords.push([X(p.t), Y(vv)]);
      }
      var lv = lp[sr.key];
      if (lv !== null && lv !== undefined && isFinite(lv)) coords.push([X(lp.t), Y(lv)]);
      if (!coords.length) return;

      if (sr.fill && def.series.length === 1) {
        var g = ctx.createLinearGradient(0, padT, 0, padT + ph);
        g.addColorStop(0, hexA(sr.color, 0.22));
        g.addColorStop(1, hexA(sr.color, 0));
        ctx.beginPath();
        ctx.moveTo(coords[0][0], padT + ph);
        coords.forEach(function (c) { ctx.lineTo(c[0], c[1]); });
        ctx.lineTo(coords[coords.length - 1][0], padT + ph);
        ctx.closePath();
        ctx.fillStyle = g;
        ctx.fill();
      }

      ctx.beginPath();
      ctx.strokeStyle = sr.color;
      ctx.lineWidth = 1.6;
      ctx.lineJoin = "round";
      ctx.setLineDash(sr.dash || []);
      if (def.step && coords.length > 1) {
        ctx.moveTo(coords[0][0], coords[0][1]);
        for (var q = 1; q < coords.length; q++) {
          ctx.lineTo(coords[q][0], coords[q - 1][1]);
          ctx.lineTo(coords[q][0], coords[q][1]);
        }
      } else {
        coords.forEach(function (c, idx) { idx ? ctx.lineTo(c[0], c[1]) : ctx.moveTo(c[0], c[1]); });
      }
      ctx.stroke();
      ctx.setLineDash([]);

      if (si === 0) {
        var lpt = coords[coords.length - 1];
        ctx.beginPath();
        ctx.fillStyle = sr.color;
        ctx.arc(lpt[0], lpt[1], 2.6, 0, Math.PI * 2);
        ctx.fill();
        ctx.beginPath();
        ctx.fillStyle = hexA(sr.color, 0.18);
        ctx.arc(lpt[0], lpt[1], 6, 0, Math.PI * 2);
        ctx.fill();
      }
    });

    // hover crosshair + tooltip
    if (chart.hover) {
      var hx = Math.max(padL, Math.min(w - padR, chart.hover.x));
      var ht = t0 + (hx - padL) / pw * (t1 - t0);
      var nearest = pts[0], best = Infinity;
      pts.forEach(function (p) {
        var diff = Math.abs(p.t - ht);
        if (diff < best) { best = diff; nearest = p; }
      });
      var nx = X(nearest.t);
      ctx.save();
      ctx.strokeStyle = "rgba(219,228,240,.25)";
      ctx.setLineDash([3, 3]);
      ctx.beginPath(); ctx.moveTo(nx, padT); ctx.lineTo(nx, padT + ph); ctx.stroke();
      ctx.restore();

      var rows = def.series.map(function (sr) {
        var v = nearest[sr.key];
        return '<span><i style="--c:' + sr.color + '"></i>' + sr.name + ' <b>' +
          (v === null || v === undefined ? "\u2014" : f(v, sr.digits)) + '</b> ' + def.unit + '</span>';
      }).join("");
      var agoSec = Math.max(0, Math.round(t1 - nearest.t));
      var agoText = agoSec === 0 ? "now"
        : agoSec < 120 ? agoSec + " s ago"
        : agoSec < 3600 ? Math.round(agoSec / 60) + " m ago"
        : (agoSec / 3600).toFixed(1) + " h ago";
      chart.tip.innerHTML = '<div class="tt-time">' + agoText + '</div>' + rows;
      chart.tip.hidden = false;
      var tw = chart.tip.offsetWidth || 120;
      var left = nx + 9;
      if (left + tw > w) left = nx - tw - 9;
      chart.tip.style.left = Math.max(0, left) + "px";
      chart.tip.style.top = Math.max(0, padT - 2) + "px";
    } else {
      chart.tip.hidden = true;
    }

    // headline value + legend + min/avg/max
    var mainV = lp[def.series[0].key];
    chart.cur.textContent = mainV === null || mainV === undefined ? "\u2014" : f(mainV, def.series[0].digits);
    def.series.forEach(function (sr) {
      var el = chart.legs[sr.key];
      var v = lp[sr.key];
      if (el) el.textContent = sr.name + " " + (v === null || v === undefined ? "\u2014" : f(v, sr.digits));
    });
    var vals = [];
    pts.forEach(function (p) {
      var v = p[def.series[0].key];
      if (v !== null && v !== undefined && isFinite(v)) vals.push(v);
    });
    if (vals.length) {
      var sum = 0;
      vals.forEach(function (x) { sum += x; });
      var dg = def.series[0].digits;
      chart.range.textContent = "min " + f(Math.min.apply(null, vals), dg) +
        " \u00b7 avg " + f(sum / vals.length, dg) +
        " \u00b7 max " + f(Math.max.apply(null, vals), dg);
    }
    // one text alternative per chart, kept in step with the drawing
    var spoken = def.label + ": " + (mainV === null || mainV === undefined
      ? "no value" : f(mainV, def.series[0].digits) + " " + def.unit);
    if (vals.length) {
      spoken += ". Min " + f(Math.min.apply(null, vals), def.series[0].digits) +
        ", max " + f(Math.max.apply(null, vals), def.series[0].digits) +
        " over the last " + (state.window >= 3600 ? "hour" : state.window / 60 + " minutes");
    }
    chart.el.setAttribute("aria-label", spoken);
  }

  function hexA(hex, a) {
    var x = parseInt(hex.slice(1), 16);
    return "rgba(" + ((x >> 16) & 255) + "," + ((x >> 8) & 255) + "," + (x & 255) + "," + a + ")";
  }

  /* ------------------------------------------------------------------- now */
  function setText(id, text) {
    var el = document.getElementById(id);
    if (el) el.textContent = text;
  }
  function tone(id, cls, on) {
    var el = document.getElementById(id);
    if (!el) return;
    var host = (el.closest && el.closest(".v")) || el;
    host.classList.toggle(cls, !!on);
  }

  function updateNow() {
    var p = last();
    if (!p) return;
    setText("rt-hr", f(p.hr, 2));
    setText("rt-p", f(p.p, 1));
    setText("rt-j", f(p.j, 2));
    setText("rt-temp", f(p.temp, 1));
    setText("rt-vr", f(p.vr, 1));
    setText("rt-fan", f(p.f2, 0) + " / " + f(p.f1, 0));

    tone("rt-p", "bad", p.maxp !== null && p.p !== null && p.p > p.maxp);
    tone("rt-temp", "warn", p.lim.temp !== null && p.temp !== null && p.temp >= p.lim.temp - 5);
    tone("rt-vr", "warn", p.lim.vr !== null && p.vr !== null && p.vr >= p.lim.vr - 8);
    tone("rt-hr", "warn", p.h10 !== null && p.hr !== null && p.hr < p.h10 * 0.9);

    setText("rt-up", p.up === null ? "\u2014" : humanTime(p.up));
    setText("rt-best", bigNum(p.best));
    setText("rt-sess", bigNum(p.sess));
    setText("rt-pdiff", bigNum(p.pdiff));
    setText("rt-shares", group(p.acc) + " / " + group(p.rej));
    setText("rt-ping", p.ping === null ? "\u2014" : f(p.ping, 2) + " ms");
    setText("rt-wifi", p.wifi === null ? "\u2014" : f(p.wifi, 0) + " dBm");
    setText("rt-in", (p.iv === null && p.ia === null) ? "\u2014"
      : f(p.iv, 2) + " V / " + f(p.ia, 2) + " A");
  }

  function setUpdated() {
    var el = document.getElementById("rtUpdated");
    if (!el) return;
    var live = document.getElementById("rtLive");
    if (state.paused) {
      el.textContent = "paused";
      el.classList.remove("bad");
      if (live) {
        live.classList.add("paused");
        live.innerHTML = '<i class="pulse"></i> paused';
      }
      return;
    }
    if (live && live.classList.contains("paused")) {
      live.classList.remove("paused");
      live.innerHTML = '<i class="pulse"></i> live';
    }
    if (!state.updated) { el.textContent = "waiting for data"; el.classList.remove("bad"); return; }
    var age = Math.max(0, Math.round(Date.now() / 1000 - state.updated));
    el.textContent = age <= 1 ? "updated just now" : "updated " + age + " s ago";
    el.classList.toggle("bad", age > 8);
  }

  function renderAll() {
    charts.forEach(draw);
    updateNow();
    setUpdated();
  }

  var pauseBtn = document.getElementById("rtPause");
  if (pauseBtn) pauseBtn.addEventListener("click", function () {
    state.paused = !state.paused;
    pauseBtn.textContent = state.paused ? "Resume" : "Pause";
    pauseBtn.setAttribute("aria-pressed", state.paused ? "true" : "false");
    if (!state.paused) {
      var p = last();
      if (p && Date.now() / 1000 - p.t > 60) {
        // Do not draw a straight line across a pause.
        state.points = [];
        state.shares = [];
        state.updated = 0;
      }
    }
    renderAll();
  });

  Array.prototype.forEach.call(document.querySelectorAll(".rt-seg button"), function (b) {
    b.addEventListener("click", function () {
      Array.prototype.forEach.call(document.querySelectorAll(".rt-seg button"), function (x) {
        x.classList.remove("on");
        x.setAttribute("aria-pressed", "false");
      });
      b.classList.add("on");
      b.setAttribute("aria-pressed", "true");
      state.window = parseInt(b.getAttribute("data-window"), 10) || 300;
      charts.forEach(function (c) { c.hover = null; });
      renderAll();
    });
  });

  var resizeTimer = 0;
  window.addEventListener("resize", function () {
    clearTimeout(resizeTimer);
    resizeTimer = setTimeout(renderAll, 120);
  });

  buildCharts();
  renderAll();
  setInterval(setUpdated, 1000);

  window.RT = { ingest: ingest, fail: fail };
})();
</script>"""


def live_script() -> str:
    return r"""<script>
(function () {
  "use strict";
  var card = document.getElementById("minerLogCard");
  var ip = card ? card.dataset.ip : "";
  var tiles = document.querySelector(".tiles");
  var stampEl = document.getElementById("liveStamp");
  var ageEl = document.getElementById("liveAge");
  var sourceEl = document.getElementById("liveSource");
  var issuesEl = document.getElementById("liveIssues");
  var busy = false;
  var lastOk = null;
  var timer = null;

  function setText(selector, text) {
    var el = document.querySelector(selector);
    if (el) el.textContent = text;
  }

  function setUnit(key, unit) {
    var valueEl = document.querySelector('[data-live="' + key + '"]');
    if (!valueEl) return;
    var el = document.querySelector('[data-live-unit="' + key + '"]');
    var hasNumber = valueEl.textContent && valueEl.textContent !== "\u2014";
    if (!unit || !hasNumber) {
      if (el && el.parentNode) el.parentNode.removeChild(el);
      return;
    }
    if (!el) {
      el = document.createElement("small");
      el.setAttribute("data-live-unit", key);
      valueEl.parentNode.appendChild(el);
    }
    el.textContent = unit;
  }

  function paintIssues(items) {
    if (!issuesEl) return;
    if (!items || !items.length) {
      issuesEl.hidden = true;
      issuesEl.innerHTML = "";
      return;
    }
    var html = "<b>Live read needs attention</b><ul>";
    for (var i = 0; i < items.length; i++) {
      var li = document.createElement("li");
      li.textContent = items[i];
      html += li.outerHTML;
    }
    issuesEl.innerHTML = html + "</ul>";
    issuesEl.hidden = false;
  }

  function paint(data) {
    var values = data.values || {};
    Object.keys(values).forEach(function (key) {
      var item = values[key];
      var tile = document.querySelector('[data-metric="' + key + '"]');
      if (tile) {
        tile.classList.remove("dim", "warn", "bad");
        if (item.tone) tile.classList.add(item.tone);
        if (!item.available) tile.classList.add("dim");
        tile.setAttribute("data-live-available", item.available ? "1" : "0");
      }
      setText('[data-live="' + key + '"]', item.value);
      setUnit(key, item.unit || "");
      setText('[data-live-sub="' + key + '"]', item.sub || "");
    });

    var details = data.details || {};
    Object.keys(details).forEach(function (key) {
      var item = details[key];
      setText('[data-live-detail="' + key + '"]', item.value);
      var row = document.querySelector('[data-detail-row="' + key + '"]');
      if (row) row.classList.toggle("dim", !item.available);
    });

    var gauges = data.gauges || {};
    Object.keys(gauges).forEach(function (key) {
      var item = gauges[key];
      var box = document.querySelector('[data-gauge="' + key + '"]');
      if (box) {
        box.classList.remove("na", "warn", "bad");
        if (item.tone) box.classList.add(item.tone);
      }
      setText('[data-live-gauge="' + key + '"]', item.text);
      var bar = document.querySelector('[data-live-bar="' + key + '"]');
      if (bar) bar.style.width = (item.pct || 0) + "%";
      setText('[data-live-gfoot="' + key + '"]', item.foot);
    });

    if (window.RT && typeof window.RT.ingest === "function") window.RT.ingest(data);

    paintIssues(data.issues || []);
    var when = (data.read_at || "").replace("T", " ");
    if (stampEl) stampEl.textContent = when || "\u2014";
    var source = (data.source || {}).read_url || (data.source || {}).read_path || "";
    if (sourceEl) {
      sourceEl.textContent = source || "no read endpoint";
      sourceEl.title = source;
    }
    if (ageEl) {
      ageEl.classList.toggle("bad", data.ok !== true);
      if (data.ok === true) {
        ageEl.textContent = "live \u00b7 updated " + Math.round(data.age_seconds || 0) + " s ago";
      } else {
        ageEl.textContent = data.error ? ("read failed: " + data.error) : "miner not answering";
      }
    }
    if (tiles) tiles.classList.remove("stale");
    if (data.ok === true) lastOk = data.read_at;
  }

  function fail(message) {
    if (ageEl) {
      ageEl.classList.add("bad");
      ageEl.textContent = "live refresh failed" + (lastOk ? " \u2014 last good read " + lastOk : "");
    }
    if (window.RT && typeof window.RT.fail === "function") window.RT.fail(message);
    if (tiles) tiles.classList.add("stale");
    if (issuesEl) {
      issuesEl.innerHTML = "";
      var box = document.createElement("b");
      box.textContent = "Live refresh failed";
      var p = document.createElement("p");
      p.textContent = (message || "request failed") + ". The dimmed numbers are the last successful read, not a live value.";
      issuesEl.appendChild(box);
      issuesEl.appendChild(p);
      issuesEl.hidden = false;
    }
  }

  function schedule(ms) {
    if (timer) clearTimeout(timer);
    timer = setTimeout(poll, ms);
  }

  async function poll() {
    if (busy || !ip) return;
    busy = true;
    try {
      var response = await fetch("/live?ip=" + encodeURIComponent(ip), { cache: "no-store" });
      var data = await response.json();
      if (!response.ok) throw new Error(data.message || ("HTTP " + response.status));
      paint(data);
    } catch (exc) {
      fail(exc && exc.message ? exc.message : "request failed");
    } finally {
      busy = false;
      schedule(document.visibilityState === "hidden" ? 10000 : 2000);
    }
  }

  document.addEventListener("visibilitychange", function () {
    if (document.visibilityState === "visible") poll();
  });

  /* ------------------------------------------------------- firmware log panel */
  var logEl = document.getElementById("minerLog");
  var logState = document.getElementById("minerLogState");
  var logCount = document.getElementById("minerLogCount");
  var logFoot = document.getElementById("minerLogFoot");
  var logSupported = !!(card && card.dataset.logSupported === "1");
  var logBuffer = [];
  var lastSeq = 0;
  var source = null;
  var pollTimer = null;

  function logTone(tone) {
    if (!logState) return;
    logState.classList.remove("slate", "cyan", "green", "rose", "live", "bad");
    logState.classList.add(tone || "slate");
  }

  function showLogState(state, detail) {
    if (!logState) return;
    if (state === "live") {
      logState.textContent = "live";
      logTone("live");
    } else if (state === "connecting") {
      logState.textContent = "connecting";
      logTone("cyan");
    } else if (state === "reconnecting") {
      logState.textContent = "reconnecting";
      logTone("bad");
    } else if (state === "stopped") {
      logState.textContent = "stopped";
      logTone("slate");
    } else {
      logState.textContent = state || "unknown";
      logTone("slate");
    }
    if (logFoot) {
      logFoot.textContent = detail || (state === "live"
        ? "Streaming the firmware's own log. Only lines the miner sends are shown."
        : "Waiting for the firmware log stream. Reconnecting is automatic.");
    }
  }

  function renderLog() {
    if (!logEl) return;
    var sticky = logEl.scrollTop + logEl.clientHeight >= logEl.scrollHeight - 26;
    logEl.textContent = logBuffer.join("\n");
    if (logCount) logCount.textContent = logBuffer.length + " lines";
    if (sticky) logEl.scrollTop = logEl.scrollHeight;
  }

  function addLine(line) {
    if (!line || typeof line.seq !== "number" || line.seq <= lastSeq) return;
    lastSeq = line.seq;
    logBuffer.push(line.text);
    while (logBuffer.length > 400) logBuffer.shift();
    renderLog();
  }

  function takeSnapshot(data) {
    lastSeq = 0;
    logBuffer = [];
    (data.lines || []).forEach(addLine);
    if (data.seq && !(data.lines || []).length) lastSeq = data.seq;
    if (!logBuffer.length && logEl) {
      logEl.textContent = "connected \u00b7 waiting for the firmware to write a log line\u2026";
    }
    showLogState(data.state || "connecting", data.error);
  }

  function startPolling() {
    if (pollTimer) return;
    pollTimer = setInterval(async function () {
      try {
        var response = await fetch("/minerlog/" + encodeURIComponent(ip) + "?since=" + lastSeq,
                                   { cache: "no-store" });
        var data = await response.json();
        if (!data.ok) {
          showLogState("reconnecting", data.error || "log stream unavailable");
          return;
        }
        if (!data.streaming && !logBuffer.length) takeSnapshot(data);
        else (data.lines || []).forEach(addLine);
        showLogState(data.state || "connecting", data.error);
      } catch (exc) {
        showLogState("reconnecting", "console request failed: " + (exc.message || "unknown"));
      }
    }, 2000);
  }

  function connectLog() {
    if (!logSupported || !ip) return;
    showLogState("connecting");
    if (window.EventSource) {
      source = new EventSource("/minerlog/" + encodeURIComponent(ip) + "/stream");
      source.addEventListener("snapshot", function (event) {
        try { takeSnapshot(JSON.parse(event.data)); } catch (exc) { /* keep going */ }
      });
      source.addEventListener("line", function (event) {
        try {
          var item = JSON.parse(event.data);
          addLine(item);
          if (logState && logState.textContent !== "live") showLogState("live");
        } catch (exc) { /* keep going */ }
      });
      source.addEventListener("status", function (event) {
        try {
          var data = JSON.parse(event.data);
          showLogState(data.state || "connecting", data.error || "");
        } catch (exc) { /* keep going */ }
      });
      source.onerror = function () {
        showLogState("reconnecting", "log stream disconnected; the browser reconnects automatically.");
      };
    } else {
      startPolling();
    }
  }

  window.addEventListener("pagehide", function () {
    if (source) source.close();
    if (pollTimer) clearInterval(pollTimer);
    if (timer) clearTimeout(timer);
  });

  connectLog();
  poll();
})();
</script>"""


def phone_card(ip: str, host_header: str = "") -> str:
    """The local-only quick-link card for the miner page.

    The console is loopback-only, so the address always points at 127.0.0.1
    and the port is the one this process actually bound.  The request Host is
    untrusted and is deliberately ignored.  No LAN address is advertised.  The
    QR code is built in-process with no third-party packages.
    """
    port = BOUND_PORT or DEFAULT_PORT
    url = f"http://{DEFAULT_HOST}:{port}/miner/{ip}"
    qr = _qr_svg(url)
    warn = (
        '<div class="pc-warn"><b>Local computer only.</b> This console is bound '
        'to the loopback interface; miner controls are not exposed to other '
        'devices on the network.</div>'
    )
    qr_html = (f'<div class="pc-qr">{qr}</div>' if qr
               else '<div class="pc-qr empty">QR unavailable</div>')
    return (
        '<section class="phonecard off" aria-label="Open this miner on this computer">'
        f'{qr_html}'
        '<div class="pc-main">'
        '<div class="pc-eyebrow"><span class="pc-dot"></span>Open on this computer</div>'
        f'<a class="pc-url" href="{esc(url)}">{esc(url)}</a>'
        '<div class="pc-hint">Copy this address into a browser on this computer.</div>'
        f'{warn}'
        '<div class="pc-actions">'
        f'<button class="btn ghost pc-copy" type="button" data-copy="{esc(url)}">Copy link</button>'
        '<span class="pc-copied" role="status" aria-live="polite"></span>'
        '</div>'
        '</div>'
        '</section>'
    )


def phone_script() -> str:
    """Clipboard support for the phone card, with an execCommand fallback."""
    return r"""<script>
(function () {
  "use strict";
  var button = document.querySelector(".pc-copy");
  if (!button) return;
  var status = document.querySelector(".pc-copied");
  function say(text) {
    if (!status) return;
    status.textContent = text;
    window.setTimeout(function () { status.textContent = ""; }, 1800);
  }
  function fallback(value) {
    var area = document.createElement("textarea");
    area.value = value;
    area.setAttribute("readonly", "");
    area.style.position = "fixed";
    area.style.left = "-9999px";
    document.body.appendChild(area);
    area.select();
    try { document.execCommand("copy"); say("copied"); }
    catch (err) { say("copy failed"); }
    document.body.removeChild(area);
  }
  button.addEventListener("click", function () {
    var value = button.getAttribute("data-copy") || "";
    if (navigator.clipboard && navigator.clipboard.writeText) {
      navigator.clipboard.writeText(value).then(function () { say("copied"); },
        function () { fallback(value); });
    } else {
      fallback(value);
    }
  });
})();
</script>"""


def render_console(c: Dict[str, Any], host_header: str = "") -> str:
    m = metrics(c)
    firmware = c["firmware"] or {}
    caps = c["caps"]
    writable = caps is not None and bool(getattr(caps, "writable_knobs", []))

    model = str(firmware.get("model") or "Unknown device")
    family = str(firmware.get("label") or firmware.get("family") or "unknown firmware")
    version = str(firmware.get("version") or "unknown")
    asic = str(firmware.get("asic") or "unknown")

    problems = issues(c, m) if c["reachable"] else []
    if not c["reachable"]:
        health = chip("offline", "rose")
    elif not writable:
        health = chip("limited", "slate")
    elif problems:
        health = chip("attention", "amber")
    else:
        health = chip("healthy", "green")

    chips = "".join([
        chip("online", "green") if c["reachable"] else chip("offline", "rose"),
        chip("open source", "violet") if firmware.get("open_source") else chip("closed source", "slate"),
        chip("programmable", "cyan") if writable else chip("read-only", "slate"),
        chip(f"firmware {version}"),
        health,
    ])

    stamp = c["captured"].strftime("%Y-%m-%d %H:%M:%S")
    side = (
        '<div class="side">'
        f'<div class="stamp"><i class="dot"></i> Live read <b id="liveStamp">{esc(stamp)}</b>'
        '<span id="liveAge" class="age">waiting for the first refresh</span>'
        f'<span id="liveSource">{esc(c["target"])}</span></div>'
        '<div class="chips">' + chip(f"{c['elapsed']:.1f} s read", "slate")
        + chip("auto-refresh 2 s", "cyan") + "</div>"
        "</div>"
    )

    bits = [esc(family)]
    if asic and asic != "unknown":
        bits.append(esc(asic))
    bits.append("firmware " + esc(version))

    envelope = envelope_card(c, m)
    guard = guard_card(c, m)
    guard_block = (f'<div class="grid2">{envelope}{guard}</div>' if envelope else guard)
    lower = (plan_card(c), verify_card(c, m))
    activity_now = activity_state(run_state(str(c["ip"])))

    body = (
        '<a class="back" href="/network">\u2190 All miners</a>'
        '<header class="head"><div>'
        '<div class="eyebrow">Sweet-spot console</div>'
        f"<h1>{esc(model)}<span class=\"ip\">{esc(c['ip'])}"
        f"{activity(str(c['ip']), activity_now)}</span></h1>"
        f'<div class="sub">{" &middot; ".join(bits)}</div>'
        f'<div class="chips">{chips}</div>'
        "</div>" + side + "</header>"
        + status_banner(c, m)
        + run_controls(c, str(c["ip"]))
        + rt_card(c, m)
        + '<div id="liveIssues" class="liveissues" hidden></div>'
        + log_cards(c, str(c["ip"]))
        + phone_card(str(c["ip"]), host_header)
        + guard_block
        + f'<div class="grid2">{lower[0]}{lower[1]}</div>'
        + live_detail_card(c, m)
        + provenance_card(c)
        + run_script()
        + rt_script()
        + live_script()
        + phone_script()
    )
    return page(f"{model} ({c['ip']}) \u00b7 sweet-spot console", body,
                strip=f"auto-refreshing live data \u00b7 run log and firmware log are separate \u00b7 {stamp}",
                refresh=f"/miner/{c['ip']}")


def render_missing_report(path: str) -> str:
    body = (
        '<div class="fatal"><div class="eyebrow">Network overview</div>'
        "<h1>No network report yet</h1>"
        f"<p><code>{esc(path)}</code> does not exist. Run <code>Find-Miners.bat</code> "
        "(or <code>python sweetspot.py discover</code>) once, then reload this page.</p>"
        '<p>The console tries one read-only scan at startup when the report is '
        'missing; if that failed, the scan above is the way to create it.</p></div>'
    )
    return page("No network report \u00b7 sweet-spot console", body)


def render_no_report(ip: str, running: bool = False) -> str:
    """Explain why a miner has no report, instead of a hidden or dead button."""
    if running:
        title = "The report is not ready yet"
        message = (
            f"A run is active for {ip}. report.html is written when the run finishes, "
            "or after Stop has interrupted it and restored the original settings."
        )
    else:
        title = "No report yet"
        message = (
            f"{ip} has no finished report.html. Start a Sweet Spot run and let it finish "
            "(or press Stop) before opening the report."
        )
    body = (
        '<div class="fatal"><div class="eyebrow">Sweet-spot report</div>'
        f"<h1>{esc(title)}</h1><p>{esc(message)}</p>"
        '<p><a class="btn ghost" href="/miner/' + esc(ip) + '">Back to the miner console</a> '
        '<a class="btn ghost" href="/network">All miners</a></p></div>'
    )
    return page(f"{title} \u00b7 sweet-spot console", body)


def render_fatal(title: str, message: str) -> str:
    body = (
        '<div class="fatal"><div class="eyebrow">Console</div>'
        f"<h1>{esc(title)}</h1><p>{esc(message)}</p>"
        '<p><a class="btn ghost" href="/network">Back to the network report</a></p></div>'
    )
    return page(f"{title} \u00b7 sweet-spot console", body)


# --------------------------------------------------------------------- server
CSP = ("default-src 'none'; style-src 'unsafe-inline'; img-src 'self' data:; "
       "media-src 'self'; script-src 'unsafe-inline'; connect-src 'self'; "
       "base-uri 'none'; form-action 'none'; frame-ancestors 'none'")
REPORT_CSP = ("default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; "
              "img-src 'self' data:; connect-src 'self'; "
              "base-uri 'none'; form-action 'none'; frame-ancestors 'none'")

#: Errors raised when the caller closes a tab or aborts a fetch while the
#: console is still writing the response.  Windows reports a browser abort as
#: ``ConnectionAbortedError`` (WinError 10053) and a reset as
#: ``ConnectionResetError`` (WinError 10054).  They mean "the client is gone",
#: not a console fault, so they must not become tracebacks or 500 responses.
CLIENT_GONE = (BrokenPipeError, ConnectionResetError, ConnectionAbortedError)


def report_path() -> str:
    return os.path.join(ROOT, REPORT_NAME)


#: A miner link written by ``discover`` into the saved report, for example
#: ``href="http://127.0.0.1:8765/miner/192.0.2.16"``.  Only ``/miner/<ip>``
#: is matched, so ``/minerlog/<ip>`` links are left alone.
_REPORT_MINER_LINK = re.compile(rb'href="(?:[^"]*?)/miner/([^"/]+)"')


def localise_report_links(data: bytes) -> bytes:
    """Point the saved report's miner links back at the console serving it.

    ``discover`` writes absolute links (``http://127.0.0.1:8765/miner/<ip>``)
    because the same file can be opened straight from disk.  When the console
    serves that file the baked-in origin can be wrong - another port
    (``web --port 8766``), another bind address, or a console that has since
    moved - so clicking a miner left the console and the switch to its
    sweet-spot page silently failed.  Rewriting the links to console-relative
    ``/miner/<ip>`` keeps every click on the console that rendered the page.
    The stored file itself is never modified.
    """

    def swap(match: "re.Match[bytes]") -> bytes:
        return b'href="/miner/' + match.group(1) + b'"'

    return _REPORT_MINER_LINK.sub(swap, data)


def _activity_script() -> str:
    """Client side of the network-page indicator.

    It finds the miner IPs in the report's own table (the one ``discover``
    wrote), puts one indicator beside each, and asks ``/status`` for that IP -
    the same endpoint the miner page polls. Nothing is animated until the
    server reports a live run for that IP, and the loop slows down when no run
    is active or the tab is hidden.
    """
    return r"""<script>
(function () {
  "use strict";
  var table = document.querySelector("table");
  if (!table) return;
  var watched = [];
  var rows = table.rows;
  for (var r = 0; r < rows.length; r++) {
    var cell = rows[r].cells[1];
    if (!cell) continue;
    var code = cell.querySelector("code");
    if (!code) continue;
    var ip = (code.textContent || "").trim();
    if (!/^\d{1,3}(\.\d{1,3}){3}$/.test(ip)) continue;
    var anchor = code.closest("a.iplink");
    var host = anchor || code;
    if (host.parentNode && host.parentNode.querySelector(".ul-status")) continue;
    var span = document.createElement("span");
    span.className = "ul-status is-waiting";
    span.setAttribute("data-ul-ip", ip);
    span.setAttribute("role", "img");
    span.setAttribute("aria-label", "waiting to be tested");
    span.innerHTML = '__UL_BLOCKS__';
    host.parentNode.insertBefore(span, host.nextSibling);
    watched.push(span);
  }
  if (!watched.length) return;

  var LABELS = {
    running: "test in progress",
    stopping: "stop requested, finishing the current step safely",
    done: "test finished",
    failed: "test failed",
    stopped: "test stopped",
    waiting: "waiting to be tested"
  };
  var timer = null;
  var busy = false;

  function paint(span, data) {
    var state = data.activity || "waiting";
    span.className = "ul-status is-" + state;
    span.setAttribute("aria-label", data.activity_label || LABELS[state] || state);
  }

  function watch(span) {
    var ip = span.getAttribute("data-ul-ip");
    var control = window.AbortController ? new AbortController() : null;
    var killer = control ? setTimeout(function () { control.abort(); }, 6000) : null;
    return fetch("/status?ip=" + encodeURIComponent(ip), {
      cache: "no-store",
      signal: control ? control.signal : undefined
    }).then(function (response) {
      return response.ok ? response.json() : null;
    }).then(function (data) {
      if (data && data.ok !== false) {
        paint(span, data);
        return !!data.running;
      }
      return false;
    }).catch(function () {
      return false;
    }).then(function (active) {
      if (killer) clearTimeout(killer);
      return active;
    });
  }

  function poll() {
    if (timer) { clearTimeout(timer); timer = null; }
    if (document.hidden) { timer = setTimeout(poll, 8000); return; }
    if (busy) return;
    busy = true;
    var left = watched.length;
    var active = false;
    watched.forEach(function (span) {
      watch(span).then(function (running) {
        if (running) active = true;
        left -= 1;
        if (left === 0) {
          busy = false;
          timer = setTimeout(poll, active ? 2500 : 8000);
        }
      });
    });
  }

  document.addEventListener("visibilitychange", function () {
    if (!document.hidden) poll();
  });
  window.addEventListener("pagehide", function () {
    if (timer) { clearTimeout(timer); timer = null; }
  });
  poll();
})();
</script>""".replace("__UL_BLOCKS__", blocks_markup())


def inject_activity(data: bytes) -> bytes:
    """Add the small activity indicator to the served network report.

    The report file itself is generated by ``discover`` and stays byte-for-byte
    untouched; the CSS and the small polling script are added to the copy that
    this console sends. Only the report's own miner table is decorated, so the
    "other devices" list keeps its plain layout.

    The indicator is the same building-blocks animation as the miner page
    header, at the header's 26 px size; ``td`` keeps it scoped to the report's
    table cell so nothing else in the console is touched.
    """
    if b"</body>" not in data or b"ul-blocks" in data:
        return data
    extra = (
        "<style>" + ACTIVITY_CSS + BLOCKS_CSS
        + "td .ul-status{width:26px;height:26px;vertical-align:middle}</style>"
        + _activity_script()
    ).encode("utf-8")
    return data.replace(b"</body>", extra + b"</body>", 1)


def gif_payload() -> Tuple[Optional[bytes], Optional[float]]:
    """Bytes of the original Desktop GIF, or the project copy as a fallback."""
    for path in (DESKTOP_GIF, brand.gif_path()):
        if not path:
            continue
        try:
            stat = os.stat(path)
        except OSError:
            continue
        stamp = (os.path.abspath(path), stat.st_mtime, stat.st_size)
        with _gif_lock:
            if _gif_cache.get("stamp") == stamp:
                return _gif_cache.get("data"), stat.st_mtime
        try:
            with open(path, "rb") as handle:
                data = handle.read()
        except OSError:
            continue
        with _gif_lock:
            _gif_cache.clear()
            _gif_cache.update(stamp=stamp, data=data)
        return data, stat.st_mtime
    return None, None


def video_payload() -> Tuple[Optional[bytes], Optional[float]]:
    """Bytes of the header clip, re-read only when the file changes on disk."""
    path = video_path()
    if not path:
        return None, None
    try:
        stat = os.stat(path)
    except OSError:
        return None, None
    stamp = (os.path.abspath(path), stat.st_mtime, stat.st_size)
    with _video_lock:
        if _video_cache.get("stamp") == stamp:
            return _video_cache.get("data"), stat.st_mtime
    try:
        with open(path, "rb") as handle:
            data = handle.read()
    except OSError:
        return None, None
    with _video_lock:
        _video_cache.clear()
        _video_cache.update(stamp=stamp, data=data)
    return data, stat.st_mtime


class ConsoleHandler(BaseHTTPRequestHandler):
    """Local console with guarded miner controls.

    ``/start``, ``/stop`` and ``/save`` are the only write routes.  They act on
    a file/spawned CLI that re-detects and validates the device rather than
    writing to a miner from this request handler.
    """

    settings: Dict[str, Any] = {}
    timeout: float = 4.0
    server_version = SERVER_IDENTITY
    protocol_version = "HTTP/1.1"
    slots = threading.BoundedSemaphore(4)

    # quieter than the default two-line stderr logging
    def log_message(self, fmt: str, *args: Any) -> None:
        print(f"  {self.address_string()} - {fmt % args}", flush=True)

    def handle(self) -> None:
        # A browser tab that closes mid-request resets or aborts its
        # keep-alive socket.  That is not a console fault, so keep
        # socketserver's traceback out of the log; real errors still surface
        # through the normal path.
        try:
            super().handle()
        except CLIENT_GONE:
            pass

    def do_GET(self) -> None:  # noqa: N802 - http.server API
        self._route(head=False)

    def do_HEAD(self) -> None:  # noqa: N802
        self._route(head=True)

    def do_POST(self) -> None:  # noqa: N802
        self._post_route()

    def do_PUT(self) -> None:  # noqa: N802
        self._not_allowed()

    def do_PATCH(self) -> None:  # noqa: N802
        self._not_allowed()

    def do_DELETE(self) -> None:  # noqa: N802
        self._not_allowed()

    # ------------------------------------------------------------------ helpers
    def _send(self, status: int, body: Any, content_type: str = "text/html; charset=utf-8",
              *, head: bool = False, cache: str = "no-store",
              csp: Optional[str] = None) -> None:
        data = body.encode("utf-8") if isinstance(body, str) else bytes(body)
        try:
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(data)))
            self.send_header("Cache-Control", cache)
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header("Content-Security-Policy", csp or CSP)
            self.end_headers()
            if not head:
                self.wfile.write(data)
        except CLIENT_GONE:
            # The tab was closed or the fetch aborted while we replied.
            pass

    def _json(self, status: int, payload: Dict[str, Any], *, head: bool = False) -> None:
        self._send(status, json.dumps(payload, default=str), "application/json; charset=utf-8",
                   head=head)

    def _redirect(self, location: str) -> None:
        self.send_response(302)
        self.send_header("Location", location)
        self.send_header("Content-Length", "0")
        self.end_headers()

    def _not_allowed(self) -> None:
        self._send(405, render_fatal("Method not allowed",
                                     "Only GET, HEAD, POST /start, POST /stop and "
                                     "POST /save are supported."))

    # ------------------------------------------------------------- write routes
    def _form(self) -> Dict[str, str]:
        try:
            length = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            length = 0
        if length <= 0:
            return {}
        if length > 8192:
            return {"__too_large__": "1"}
        body = self.rfile.read(length).decode("utf-8", "replace")
        fields = parse_qs(body, keep_blank_values=True)
        return {key: values[0] for key, values in fields.items() if values}

    def _same_origin(self) -> bool:
        """Require a loopback-only Origin and Host on every miner-control POST.

        Missing Origin used to be treated as safe, which let non-browser
        clients skip the check.  Comparing Origin's netloc with Host alone is
        also insufficient: a rebinding hostname could satisfy both headers and
        read the page token.  Only the console's loopback origins are accepted,
        with an exact scheme, host and bound port.
        """
        origin_header = (self.headers.get("Origin") or "").strip()
        host_header = (self.headers.get("Host") or "").strip()
        if not origin_header or not host_header:
            return False
        port = BOUND_PORT or DEFAULT_PORT
        allowed = LOOPBACK_HOSTS
        try:
            origin = urlsplit(origin_header)
            host = urlsplit("http://" + host_header)
            origin_port = origin.port
            host_port = host.port
        except ValueError:
            return False
        if origin.scheme != "http" or origin.username or origin.password:
            return False
        if origin.path not in ("", "/") or origin.query or origin.fragment:
            return False
        if host.username or host.password or host.path or host.query or host.fragment:
            return False
        if origin.hostname not in allowed or host.hostname not in allowed:
            return False
        if origin.hostname != host.hostname or origin_port != port or host_port != port:
            return False
        return True

    def _post_route(self) -> None:
        path = urlsplit(self.path).path
        if path not in ("/start", "/stop", "/save"):
            self._not_allowed()
            return
        if not self._same_origin():
            self._json(403, {"ok": False, "message": "Cross-origin request refused."})
            return
        fields = self._form()
        if "__too_large__" in fields:
            self._json(413, {"ok": False, "message": "That request body is too large."})
            return
        if not secrets.compare_digest(str(fields.get("token") or ""), START_TOKEN):
            self._json(403, {"ok": False, "message": "This page is stale. Reload the miner page and try again."})
            return
        try:
            ip = str(ipaddress.IPv4Address(str(fields.get("ip") or "").strip()))
        except ValueError:
            self._json(400, {"ok": False, "message": "Use a plain IPv4 miner address."})
            return
        if path == "/start":
            status, payload = self._start(ip)
        elif path == "/save":
            status, payload = self._save(ip)
        else:
            status, payload = self._stop(ip)
        self._json(status, payload)

    def _start(self, ip: str) -> Tuple[int, Dict[str, Any]]:
        with _start_lock:
            running = active_run(ip)
            if running:
                return 409, {
                    "ok": False,
                    "message": f"A run is already active for {ip} (pid {running.get('pid')}). "
                               "Stop it before starting another.",
                }
            try:
                console = collect(ip, self.settings, timeout=self.timeout)
            except Exception as exc:  # defensive: collect already catches most errors
                return 500, {"ok": False, "message": f"Could not read {ip}: {_short(exc, 180)}"}
            reason = start_block_reason(console)
            if reason:
                return 400, {"ok": False, "message": reason}

            target = str(console.get("target") or f"{ip}:80")
            points = None
            try:
                planner = sweep.make_planner(console["caps"], self.settings)
                points = planner.preview().get("points")
            except Exception:
                points = None

            stamp = datetime.now().strftime("%Y-%m-%d_%H-%M-%S")
            folder = os.path.join(RUNS_DIR, f"{_safe_name(target.replace(':', '_'))}_{stamp}")
            log_path = os.path.join(folder, LOG_NAME)
            stop_path = os.path.join(folder, STOP_NAME)
            try:
                os.makedirs(folder, exist_ok=True)
            except OSError as exc:
                return 500, {"ok": False, "message": f"Could not create {folder}: {_short(exc, 160)}"}

            # A frozen build has no sweetspot.py on disk: the EXE is the CLI.
            launcher = ([sys.executable] if getattr(sys, "frozen", False)
                        else [sys.executable, RUN_PY])
            command = launcher + [
                "run", target, "--yes", "--no-open",
                "--outdir", folder, "--log", log_path, "--stop-file", stop_path,
            ]
            env = dict(os.environ)
            env["PYTHONUNBUFFERED"] = "1"
            # CREATE_NO_WINDOW starts the CLI without a console of its own:
            # the only console is this server, and the run streams to
            # console.log, which the page reads as the Sweet Spot run log.
            flags = getattr(subprocess, "CREATE_NO_WINDOW", 0) if os.name == "nt" else 0
            try:
                process = subprocess.Popen(
                    command, cwd=ROOT, env=env, creationflags=flags,
                    stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL, close_fds=True,
                )
            except OSError as exc:
                return 500, {"ok": False, "message": f"Could not start the CLI: {_short(exc, 200)}"}

            lock = {
                "ip": ip,
                "target": target,
                "pid": process.pid,
                "outdir": folder,
                "log": log_path,
                "stop": stop_path,
                "started": datetime.now().isoformat(timespec="seconds"),
            }
            tmp = _active_path(ip) + ".tmp"
            try:
                with open(tmp, "w", encoding="utf-8") as handle:
                    json.dump(lock, handle)
                os.replace(tmp, _active_path(ip))
            except OSError as exc:
                try:
                    process.terminate()
                except OSError:
                    pass
                return 500, {"ok": False, "message": f"Could not record the run lock: {_short(exc, 160)}"}

            return 200, {
                "ok": True,
                "message": f"Run started in the background ({os.path.basename(folder)}). "
                           "Its output appears in the Sweet Spot run log.",
                "pid": process.pid,
                "folder": os.path.basename(folder),
                "points": points,
            }

    def _stop(self, ip: str) -> Tuple[int, Dict[str, Any]]:
        active = active_run(ip)
        if not active:
            return 409, {"ok": False, "message": f"No active run for {ip}."}
        stop_path = str(active.get("stop") or "")
        if not stop_path:
            return 500, {"ok": False, "message": "The active run has no stop-file path."}
        try:
            with open(stop_path, "w", encoding="utf-8") as handle:
                handle.write(datetime.now().isoformat(timespec="seconds") + "\n")
        except OSError as exc:
            return 500, {"ok": False, "message": f"Could not write the stop file: {_short(exc, 160)}"}
        return 200, {
            "ok": True,
            "message": "Stop requested. The current step finishes, then the originals are restored.",
        }

    def _save(self, ip: str) -> Tuple[int, Dict[str, Any]]:
        """Run the separate ``save`` command after an explicit page confirmation.

        Nothing here decides that a point should be saved: the button only
        appears for a clean finished run and the page asks again before the
        request.  The CLI re-checks the run and the live limits itself.
        """
        if active_run(ip):
            return 409, {"ok": False,
                         "message": f"A run is active for {ip}; stop it before saving."}
        run = latest_run(ip)
        if not run:
            return 400, {"ok": False, "message": f"No finished run for {ip} to save."}
        if (str(run.get("status") or "") != "finished"
                or run.get("stop_reason")
                or run.get("restored") is not True
                or run.get("restore_error")):
            return 400, {
                "ok": False,
                "message": "That run did not finish cleanly with the originals "
                           "restored, so it cannot be saved.",
            }
        if run.get("saved_label"):
            return 409, {"ok": False, "message": f"Already saved: {run['saved_label']}."}
        folder = os.path.join(ROOT, str(run.get("path") or ""))
        if not os.path.isfile(os.path.join(folder, "run.json")):
            return 400, {"ok": False, "message": "The run folder is missing its run.json."}

        launcher = ([sys.executable] if getattr(sys, "frozen", False)
                    else [sys.executable, RUN_PY])
        command = launcher + ["save", "--dir", folder, "--yes"]
        flags = getattr(subprocess, "CREATE_NO_WINDOW", 0) if os.name == "nt" else 0
        env = dict(os.environ)
        env["PYTHONUNBUFFERED"] = "1"
        try:
            done = subprocess.run(
                command, cwd=ROOT, env=env, creationflags=flags,
                stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT, timeout=180,
                text=True, encoding="utf-8", errors="replace",
            )
        except (OSError, subprocess.SubprocessError) as exc:
            return 500, {"ok": False,
                         "message": f"Could not run the save step: {_short(exc, 200)}"}
        output = (done.stdout or "").strip()
        if done.returncode != 0:
            tail = output.splitlines()[-1] if output else f"exit code {done.returncode}"
            return 400, {"ok": False, "message": "Not saved: " + _short(tail, 400)}
        tail = output.splitlines()[-1] if output else "saved and read back"
        return 200, {"ok": True, "message": _short(tail, 400)}

    def _live(self, *, head: bool) -> None:
        query = parse_qs(urlsplit(self.path).query)
        ip = self._as_ip(str((query.get("ip") or [""])[0]).strip())
        if ip is None:
            self._json(400, {"ok": False, "message": "Use /live?ip=<ipv4>."}, head=head)
            return
        started = time.time()
        detection: Any = None
        telemetry: Dict[str, Any] = {}
        try:
            detection = detection_for(ip, self.settings, timeout=self.timeout)
            adapter = getattr(detection, "adapter", None)
            if adapter is not None:
                try:
                    telemetry = adapter.telemetry_source()
                except Exception:
                    telemetry = {}
            if adapter is None or not detection.open_ports:
                raise RuntimeError(
                    "the firmware did not answer on any known port"
                    if not detection.open_ports else
                    "the firmware was identified but no adapter can read it"
                )
            with read_lock(ip):
                reading = adapter.read()
            summary = detect_mod.detection_summary(detection)
            console = _console_dict(
                ip, self.settings, started,
                target=getattr(detection, "target", f"{ip}:80"),
                reachable=True,
                caps=detection.capabilities,
                firmware=summary.get("firmware") or {},
                summary=summary,
                reading=reading,
                read_at=time.time(),
                telemetry=telemetry,
                open_ports=list(detection.open_ports),
            )
        except Exception as exc:
            invalidate_detection(ip)
            console = _console_dict(
                ip, self.settings, started,
                reachable=bool(getattr(detection, "open_ports", [])),
                error=f"the live read failed: {_short(exc, 240)}",
                read_error=_short(exc, 240),
                telemetry=telemetry,
            )
        self._json(200, live_payload(console), head=head)

    def _log_stream(self, ip: str) -> Optional[Any]:
        """The miner's real log source, or None when it exposes none."""
        try:
            detection = detection_for(ip, self.settings, timeout=self.timeout)
        except Exception:
            return None
        adapter = getattr(detection, "adapter", None)
        if adapter is None:
            return None
        try:
            source = adapter.telemetry_source()
        except Exception:
            return None
        if not source.get("log_supported"):
            return None
        port = int(source.get("log_port") or 80)
        path = str(source.get("log_path") or minerlog.DEFAULT_PATH)
        return minerlog.get_stream(ip, port, path, label=str(source.get("log_url") or "firmware log"))

    def _minerlog(self, raw: str, *, head: bool) -> None:
        ip = self._as_ip(raw)
        if ip is None:
            self._json(400, {"ok": False, "message": "Use /minerlog/<ipv4>."}, head=head)
            return
        stream = self._log_stream(ip)
        if stream is None:
            self._json(200, {
                "ok": False,
                "ip": ip,
                "streaming": False,
                "error": "This firmware exposes no live log stream. "
                         "The Sweet Spot run log is this tool's own output, not the firmware log.",
                "lines": [],
            }, head=head)
            return
        query = parse_qs(urlsplit(self.path).query)
        try:
            since = int((query.get("since") or ["0"])[0])
        except ValueError:
            since = 0
        snap = stream.snapshot(since=since)
        snap.update({"ok": True, "streaming": True})
        self._json(200, snap, head=head)

    def _sse(self, event: str, payload: Dict[str, Any]) -> bool:
        try:
            self.wfile.write(
                f"event: {event}\ndata: {json.dumps(payload)}\n\n".encode("utf-8")
            )
            self.wfile.flush()
            return True
        except (BrokenPipeError, ConnectionResetError, OSError):
            return False

    def _minerlog_stream(self, raw: str, *, head: bool) -> None:
        ip = self._as_ip(raw)
        if ip is None:
            self._json(400, {"ok": False, "message": "Use /minerlog/<ipv4>/stream."}, head=head)
            return
        stream = self._log_stream(ip)
        self.close_connection = True
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream; charset=utf-8")
        self.send_header("Cache-Control", "no-cache, no-store")
        self.send_header("Connection", "close")
        self.send_header("X-Accel-Buffering", "no")
        self.end_headers()
        if head:
            return
        if stream is None:
            self._sse("status", {
                "state": "unavailable",
                "error": "This firmware exposes no live log stream.",
            })
            return
        snapshot = stream.snapshot(since=0, limit=250)
        snapshot.update({"ok": True, "streaming": True})
        if not self._sse("snapshot", snapshot):
            return
        cursor = int(snapshot.get("seq") or 0)
        last_status: Any = None
        last_ping = time.time()
        deadline = time.time() + 600.0
        try:
            self.wfile.write(b"retry: 2000\n\n")
            self.wfile.flush()
        except (BrokenPipeError, ConnectionResetError, OSError):
            return
        while time.time() < deadline:
            current = stream.snapshot(since=cursor, limit=200)
            status = (current.get("state"), current.get("error"), current.get("endpoint"))
            if status != last_status:
                if not self._sse("status", {
                    "state": current.get("state"),
                    "error": current.get("error"),
                    "endpoint": current.get("endpoint"),
                    "connected": current.get("connected"),
                }):
                    return
                last_status = status
            for line in current.get("lines") or []:
                if not self._sse("line", line):
                    return
                cursor = max(cursor, int(line.get("seq") or 0))
            if time.time() - last_ping > 10.0:
                try:
                    self.wfile.write(b": keepalive\n\n")
                    self.wfile.flush()
                except (BrokenPipeError, ConnectionResetError, OSError):
                    return
                last_ping = time.time()
            time.sleep(0.5)

    def _route(self, *, head: bool) -> None:
        path = urlsplit(self.path).path
        if len(path) > 200:
            self._send(414, render_fatal("Address too long", "That request is not a miner address."), head=head)
            return
        try:
            if path in ("", "/"):
                self._redirect("/network")
                return
            if path.rstrip("/") in ("/network", ""):
                self._network(head=head)
                return
            if path == "/live":
                self._live(head=head)
                return
            if path.startswith("/minerlog/"):
                rest = path[len("/minerlog/"):].strip("/")
                if rest.endswith("/stream"):
                    self._minerlog_stream(rest[: -len("/stream")].strip("/"), head=head)
                else:
                    self._minerlog(rest, head=head)
                return
            if path.startswith("/miner/"):
                self._miner(path[len("/miner/"):].strip("/"), head=head)
                return
            if path == "/status":
                self._status(head=head)
                return
            if path.startswith("/log/"):
                self._log(path[len("/log/"):].strip("/"), head=head)
                return
            if path.startswith("/report/"):
                self._report(path[len("/report/"):].strip("/"), head=head)
                return
            if path == "/brand.gif":
                self._brand(head=head)
                return
            if path == "/brand.mp4":
                self._brand_video(head=head)
                return
            if path == "/favicon.ico":
                self._send(204, b"", "image/x-icon", head=head)
                return
            self._send(404, render_fatal(
                "Not found",
                "The console has /network, /miner/<ip>, /live?ip=, /minerlog/<ip>, "
                "/minerlog/<ip>/stream, /status, /log/<ip>, /report/<ip>, /brand.gif and /brand.mp4."),
                head=head)
        except Exception as exc:  # pragma: no cover - defensive, keep the server alive
            if isinstance(exc, CLIENT_GONE):
                return
            import traceback

            traceback.print_exc()
            self._send(500, render_fatal("The console hit an error",
                                         f"Reading {path} failed: {_short(exc, 160)}. Nothing was changed."),
                       head=head)

    # ------------------------------------------------------------------- routes
    @staticmethod
    def _as_ip(raw: str) -> Optional[str]:
        try:
            return str(ipaddress.IPv4Address(raw))
        except ValueError:
            return None

    def _status(self, *, head: bool) -> None:
        query = parse_qs(urlsplit(self.path).query)
        ip = self._as_ip(str((query.get("ip") or [""])[0]).strip())
        if ip is None:
            self._json(400, {"ok": False, "message": "Use /status?ip=<ipv4>."}, head=head)
            return
        self._json(200, run_state(ip), head=head)

    def _log(self, raw: str, *, head: bool) -> None:
        ip = self._as_ip(raw)
        if ip is None:
            self._json(400, {"ok": False, "message": "Use /log/<ipv4>."}, head=head)
            return
        state = run_state(ip)
        self._json(200, {
            "ok": True,
            "ip": ip,
            "running": state["running"],
            "status": state["status"],
            "has_log": state["has_log"],
            "lines": tail_log(state["log"]),
        }, head=head)

    def _report(self, raw: str, *, head: bool) -> None:
        ip = self._as_ip(raw)
        if ip is None:
            self._send(400, render_fatal("That is not a miner address",
                                         "Use /report/<ipv4>, for example /report/192.0.2.10."), head=head)
            return
        candidates: List[str] = []
        active = active_run(ip)
        # While a run is active, its own folder is the only report this page may
        # serve. Falling back to an older report would show the wrong run.
        folder = str(active.get("outdir") or "") if active else (report_folder(ip) or "")
        if folder:
            candidates.append(folder)
        path = ""
        for candidate in candidates:
            test = os.path.join(candidate, "report.html")
            if os.path.isfile(test):
                path = test
                break
        if not path:
            self._send(404, render_no_report(ip, bool(active)), head=head)
            return
        try:
            with open(path, "rb") as handle:
                data = handle.read()
        except OSError as exc:
            self._send(503, render_fatal("Cannot read the report", _short(exc, 200)), head=head)
            return
        self._send(200, data, "text/html; charset=utf-8", head=head, csp=REPORT_CSP)

    def _network(self, *, head: bool) -> None:
        path = report_path()
        if not os.path.isfile(path):
            self._send(404, render_missing_report(path), head=head)
            return
        try:
            with open(path, "rb") as handle:
                data = handle.read()
        except OSError as exc:
            self._send(503, render_fatal("Cannot read the network report", _short(exc, 200)), head=head)
            return
        self._send(200, inject_activity(localise_report_links(data)), head=head, cache="no-cache")

    def _brand(self, *, head: bool) -> None:
        data, mtime = gif_payload()
        if not data:
            self._send(404, b"", "image/gif", head=head)
            return
        self.send_response(200)
        self.send_header("Content-Type", "image/gif")
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "public, max-age=86400")
        if mtime:
            self.send_header("Last-Modified", self.date_time_string(int(mtime)))
        self.end_headers()
        if not head:
            try:
                self.wfile.write(data)
            except CLIENT_GONE:
                pass

    def _brand_video(self, *, head: bool) -> None:
        """The looping header clip.  Range requests are answered so the
        browser streams the first frame instead of waiting for all 9.6 MB."""
        data, mtime = video_payload()
        if not data:
            self._send(404, b"", "video/mp4", head=head)
            return
        total = len(data)
        start, end, status = 0, total - 1, 200
        requested = (self.headers.get("Range") or "").strip()
        if requested.startswith("bytes=") and "," not in requested:
            first, _, last = requested[len("bytes="):].partition("-")
            try:
                if first:
                    start = int(first)
                    end = int(last) if last else total - 1
                elif last:
                    start = max(0, total - int(last))
                end = min(end, total - 1)
            except ValueError:
                start, end = 0, total - 1
            if start > end or start >= total:
                self.send_response(416)
                self.send_header("Content-Range", f"bytes */{total}")
                self.send_header("Content-Length", "0")
                self.end_headers()
                return
            status = 206
        chunk = data[start:end + 1]
        try:
            self.send_response(status)
            self.send_header("Content-Type", "video/mp4")
            self.send_header("Content-Length", str(len(chunk)))
            self.send_header("Accept-Ranges", "bytes")
            self.send_header("Cache-Control", "public, max-age=86400")
            if status == 206:
                self.send_header("Content-Range", f"bytes {start}-{end}/{total}")
            if mtime:
                self.send_header("Last-Modified", self.date_time_string(int(mtime)))
            self.end_headers()
            if not head:
                self.wfile.write(chunk)
        except CLIENT_GONE:
            pass

    def _miner(self, raw: str, *, head: bool) -> None:
        try:
            ip = str(ipaddress.IPv4Address(raw))
        except ValueError:
            self._send(400, render_fatal("That is not a miner address",
                                         "Use /miner/<ipv4>, for example /miner/192.0.2.10."), head=head)
            return
        if not self.slots.acquire(timeout=20):
            self._send(503, render_fatal("The console is busy",
                                         "Several miners are being read at once. Try again in a moment."), head=head)
            return
        try:
            console = collect(ip, self.settings, timeout=self.timeout)
        finally:
            self.slots.release()
        self._send(200, render_console(console, self.headers.get("Host") or ""),
                   head=head, cache="no-store")


class _Tee:
    """Standard output that is also appended to a log file.

    ``Open-Console.bat`` runs the console hidden and sets
    ``SWEETSPOT_CONSOLE_LOG`` so startup lines are kept in the per-user
    ``console-startup.log``.  Without that variable nothing changes.
    """

    def __init__(self, stream: Any, path: str) -> None:
        self.stream = stream
        self._handle = open(path, "a", encoding="utf-8", errors="replace")
        self._lock = threading.Lock()

    def write(self, text: str) -> int:
        with self._lock:
            if self.stream is not None:
                try:
                    self.stream.write(text)
                except Exception:
                    pass
            try:
                self._handle.write(text)
                self._handle.flush()
            except Exception:
                pass
        return len(text)

    def flush(self) -> None:
        with self._lock:
            for target in (self.stream, self._handle):
                try:
                    if target is not None:
                        target.flush()
                except Exception:
                    pass

    def close(self) -> None:
        """Close only this tee's own file handle, never the wrapped stream."""
        with self._lock:
            try:
                self._handle.flush()
            except Exception:
                pass
            try:
                self._handle.close()
            except Exception:
                pass

    def __getattr__(self, name: str) -> Any:
        return getattr(self.stream, name)


class ConsoleHTTPServer(ThreadingHTTPServer):
    """Console server that binds first and never shares an occupied port.

    ``HTTPServer`` inherits ``allow_reuse_address = 1``.  On Windows that can
    let a second listener shadow an existing one, which is exactly how the
    browser ended up talking to a foreign program.  The console must get an
    exclusive bind or move to the next port.
    """

    allow_reuse_address = False
    daemon_threads = True

    def server_bind(self) -> None:
        """Windows: stop 0.0.0.0 from shadowing an occupied loopback port.

        A foreign listener can bind 127.0.0.1 with SO_REUSEADDR.  Without
        SO_EXCLUSIVEADDRUSE, a later 0.0.0.0 bind succeeds and the browser may
        still reach the foreign program.  Exclusive bind makes that a normal
        conflict so bind_console() moves to the next port.
        """
        option = getattr(socket, "SO_EXCLUSIVEADDRUSE", None)
        if option is not None:
            try:
                self.socket.setsockopt(socket.SOL_SOCKET, option, 1)
            except OSError:
                pass
        return super().server_bind()


def validate_bind_host(host: str) -> str:
    """Return *host* only when this AF_INET server can safely bind it.

    The web console exposes ``/start``, ``/stop`` and ``/save``.  Binding those
    routes to a LAN interface would let another device control miners, so every
    entry point funnels through this check.  Only ``127.0.0.1`` and
    ``localhost`` are accepted: wildcards, IPv6 literals, other 127/8 addresses,
    hostnames and routable addresses are refused rather than silently rewritten.
    """
    value = str(host or "").strip().strip("[]").lower()
    if value in LOOPBACK_HOSTS:
        return value
    try:
        address = ipaddress.ip_address(value)
    except ValueError:
        address = None
    if address is not None and address.is_loopback and str(address) == "127.0.0.1":
        return "127.0.0.1"
    raise ValueError(
        f"refusing to bind the web console to {host!r}: only the 127.0.0.1 and "
        "localhost IPv4 loopback addresses are allowed because this console can "
        "control miners"
    )


def browser_host(host: str) -> str:
    """Return the validated bind address for a local browser URL."""
    return validate_bind_host(host)


def open_browser_url(url: str) -> None:
    """Open *url* and record it for the launchers and tests.

    ``SWEETSPOT_NO_BROWSER=1`` is a test-only switch: the URL is still recorded
    so double-start and launcher checks work, but no Chrome/Edge tab is opened.
    """
    console_state.record_browser_url(url)
    if os.environ.get("SWEETSPOT_NO_BROWSER", "").strip() == "1":
        return
    try:
        webbrowser.open(url)
    except Exception as exc:
        print(f"could not open the browser at {url}: {exc}", flush=True)


def _console_identity(host: str, port: int, timeout: float = 1.5) -> str:
    """The ``Server`` header of whatever answers HTTP on *host:port*.

    Empty when nothing answers.  A foreign listener is no longer a reason to
    die: ``bind_console()`` keeps the socket bound on the next port instead.
    This probe is used only to recognise an existing Sweet Spot console for
    double-start and to validate the PID recorded for safe shutdown.
    """
    try:
        conn = http.client.HTTPConnection(host, port, timeout=timeout)
    except Exception:
        return ""
    try:
        conn.request("HEAD", "/")
        return str(conn.getresponse().getheader("Server") or "")
    except Exception:
        return ""
    finally:
        try:
            conn.close()
        except Exception:
            pass


def find_running_console(host: str, port: int,
                         state: Optional[Dict[str, Any]] = None,
                         timeout: float = 1.0) -> str:
    """Return the URL of an already running console, or an empty string.

    Identity comes from the HTTP ``Server`` header, never from a bare TCP
    connect and never from the state file alone.  A foreign program on the
    preferred port therefore does not look like a running console.
    """
    candidates: List[str] = []
    state = state or {}
    recorded_port = state.get("port")
    try:
        expected_port = int(recorded_port) if recorded_port else None
    except (TypeError, ValueError):
        expected_port = None
    remembered = console_state.safe_console_url(
        state.get("url") or state.get("browser_url"), expected_port
    )
    if remembered:
        candidates.append(remembered)
    if port:
        candidates.append(f"http://{browser_host(host)}:{port}")
    seen = set()
    for url in candidates:
        if url in seen:
            continue
        seen.add(url)
        parts = urlsplit(url)
        probe_host = parts.hostname or DEFAULT_HOST
        try:
            probe_port = parts.port or port
        except ValueError:
            continue
        if not probe_port:
            continue
        if _console_identity(probe_host, probe_port, timeout).startswith("SweetspotConsole"):
            path = parts.path.rstrip("/")
            return url if path else f"{url}/network"
    return ""


def bind_console(host: str, requested: int, handler: Any,
                 allow_port_zero: bool = True,
                 attempts_out: Optional[List[str]] = None) -> Tuple[ConsoleHTTPServer, int]:
    """Bind *host* on the requested port, then the next ports, then port 0.

    Every candidate is bound directly and the successful socket is returned
    still bound, so nothing can take the port between choosing it and serving.
    Foreign listeners are never stopped or modified.
    """
    host = validate_bind_host(host)
    attempts = attempts_out if attempts_out is not None else []
    raw_count = os.environ.get("SWEETSPOT_PORT_FALLBACK_COUNT", "").strip()
    try:
        count = int(raw_count) if raw_count else int(PORT_FALLBACK_COUNT)
    except ValueError:
        count = int(PORT_FALLBACK_COUNT)
    count = max(0, count)
    for candidate in range(int(requested), int(requested) + count):
        if candidate > 65535:
            break
        try:
            httpd = ConsoleHTTPServer((host, candidate), handler)
        except OSError as exc:
            attempts.append(f"{host}:{candidate} failed: {exc}")
            continue
        actual = int(httpd.server_address[1])
        attempts.append(f"{host}:{candidate} listening")
        return httpd, actual
    if (allow_port_zero
            and os.environ.get("SWEETSPOT_DISABLE_PORT_ZERO", "").strip() != "1"):
        try:
            httpd = ConsoleHTTPServer((host, 0), handler)
        except OSError as exc:
            attempts.append(f"{host}:0 failed: {exc}")
        else:
            actual = int(httpd.server_address[1])
            attempts.append(f"{host}:0 assigned port {actual}")
            return httpd, actual
    detail = "; ".join(attempts) if attempts else "no candidate ports"
    raise OSError(f"could not bind the console on {host}:{requested} - {detail}")


def serve(host: str = DEFAULT_HOST, port: int = DEFAULT_PORT,
          settings: Optional[Dict[str, Any]] = None,
          open_browser: bool = False, timeout: float = 4.0,
          on_bound: Optional[Callable[[str], None]] = None) -> int:
    """Run the console until Ctrl+C. Returns a process exit code."""
    global BOUND_HOST, BOUND_PORT
    host = validate_bind_host(host)
    BOUND_HOST = host
    BOUND_PORT = 0
    state = console_state.read_state()
    previous_stdout, previous_stderr = sys.stdout, sys.stderr
    tees: List[_Tee] = []
    try:
        log_path = os.environ.get("SWEETSPOT_CONSOLE_LOG", "").strip()
        if log_path:
            try:
                folder = os.path.dirname(os.path.abspath(log_path))
                if folder:
                    os.makedirs(folder, exist_ok=True)
                stdout_tee = _Tee(previous_stdout, log_path)
                stderr_tee = _Tee(previous_stderr, log_path)
                tees.extend((stdout_tee, stderr_tee))
                sys.stdout = stdout_tee
                sys.stderr = stderr_tee
                print(f"\n[{datetime.now():%Y-%m-%d %H:%M:%S}] starting console from {ROOT}", flush=True)
            except OSError as exc:
                print(f"could not open the console log {log_path} - {exc}", flush=True)

        existing = find_running_console(host, port, state)
        if existing:
            print(f"the console is already running: {existing}", flush=True)
            if open_browser:
                open_browser_url(existing)
            return 0

        handler = type(
            "ConsoleHandlerForRun",
            (ConsoleHandler,),
            {"settings": dict(settings or {}), "timeout": max(1.0, float(timeout))},
        )
        attempts: List[str] = []
        try:
            httpd, actual = bind_console(host, port, handler, attempts_out=attempts)
        except OSError as exc:
            message = (f"The console could not start: every candidate port was busy.\n"
                       f"Requested {host}:{port}. Attempts: {exc}")
            print(message, flush=True)
            print("Foreign programs are never stopped. Close one or set "
                  "SWEETSPOT_PORT_FALLBACK_COUNT higher, then try again.", flush=True)
            if startup_error_hook is not None:
                try:
                    startup_error_hook(message)
                except Exception:
                    pass
            return 2

        BOUND_PORT = actual
        browser = browser_host(host)
        base = f"http://{browser}:{actual}"
        record: Dict[str, Any] = {
            "pid": os.getpid(),
            # PyInstaller onefile runs Python in a child of the bootloader.  The
            # launcher sees the bootloader PID, so both are recorded and either
            # may prove readiness.
            "launcher_pid": os.getppid(),
            "port": actual,
            "host": browser,
            "bind_host": host,
            "url": f"{base}/network",
            "started": datetime.now().isoformat(timespec="seconds"),
            "identity": SERVER_IDENTITY,
            "attempts": list(attempts),
        }
        try:
            console_state.write_state(record)
        except OSError as exc:
            print(f"could not record console state in {console_state.state_dir()}: {exc}", flush=True)
            httpd.server_close()
            return 2

        print("=" * 70, flush=True)
        print("  SWEET-SPOT CONSOLE", flush=True)
        print(f"  requested port : {port}", flush=True)
        print(f"  actual port    : {actual}", flush=True)
        if len(attempts) > 1:
            print(f"  ports tried    : {', '.join(attempts)}", flush=True)
        print("  bind scope     : loopback only - other devices cannot reach this console", flush=True)
        print(f"  network report : {base}/network", flush=True)
        print(f"  miner console  : {base}/miner/<ip>", flush=True)
        print(f"  live readings  : {base}/live?ip=<ip>  (auto-refresh)", flush=True)
        print(f"  firmware log   : {base}/minerlog/<ip>  (miner WebSocket)", flush=True)
        print("  start / stop   : from a miner page (background CLI, snapshot + restore)", flush=True)
        print("  Ctrl+C to stop", flush=True)
        print("=" * 70, flush=True)

        if on_bound is not None:
            # A missing report may need a slow read-only network scan.  Run it
            # after the bound socket is already serving, otherwise a second
            # launcher sees state but no HTTP identity and starts a duplicate.
            def prepare_report() -> None:
                try:
                    on_bound(base)
                except Exception as exc:
                    print(f"could not prepare the network report: {exc}", flush=True)

            threading.Thread(target=prepare_report, name="sweetspot-report",
                             daemon=True).start()
        if open_browser:
            open_browser_url(f"{base}/network")
        try:
            httpd.serve_forever(poll_interval=0.4)
        except KeyboardInterrupt:
            print("\nconsole stopped", flush=True)
        finally:
            minerlog.stop_all()
            httpd.server_close()
            console_state.clear_state(os.getpid())
        return 0
    finally:
        sys.stdout = previous_stdout
        sys.stderr = previous_stderr
        for tee in tees:
            tee.close()
