#!/usr/bin/env python3
"""Universal miner sweet-spot finder.

Finds out what firmware a miner at a given IP is running, decides whether that
firmware is open source and programmable, reads the firmware's own declared
limits, then sweeps those limits and reports the most efficient setting.

Usage
-----
    python sweetspot.py scan 192.0.2.10
    python sweetspot.py scan 192.0.2.10 --json
    python sweetspot.py discover
    python sweetspot.py discover --subnet 192.0.2.0/24
    python sweetspot.py run  192.0.2.10
    python sweetspot.py run  192.0.2.10 --plan grid --yes --save
    python sweetspot.py save --dir runs/192.0.2.10_2026-10-25_19-03-20
    python sweetspot.py resume --dir runs/192.0.2.10_2026-10-25_19-03-20
    python sweetspot.py web --open

``scan`` and ``discover`` never write to a miner. ``web`` serves the local
console: its pages only read telemetry, while ``/start``, ``/stop`` and
``/save`` spawn the same guarded CLI used by ``run`` after an explicit browser
confirmation. ``run`` asks for confirmation before the first write, restores
the original settings while it sweeps, and always leaves the originals in place
when it finishes. A winning point is saved only when you ask for it explicitly:
pass ``--save`` to ``run`` (and confirm at the end) or use the separate ``save``
subcommand on a finished run. A run that stopped early, tripped a guard, was
interrupted, or could not restore the originals is never saved.

Exit codes
----------
    0  sweep finished with usable results
    1  device unreachable
    2  run failed (no telemetry, no original settings, ...)
    3  sweep finished but no usable point
    4  stopped by a safety guard (temperature / errors / power)
    5  firmware is not open source or not programmable - refused
    6  credentials required
"""

from __future__ import annotations

import argparse
import http.client
import json
import os
import socket
import sys
import time
import traceback
from datetime import datetime
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urlsplit

#: Where the Python modules live.  In a PyInstaller build this is the temporary
#: extraction directory (``sys._MEIPASS``); bundled read-only data is found there.
FROZEN = bool(getattr(sys, "frozen", False))
HERE = os.path.dirname(os.path.abspath(__file__))
BUNDLE_DIR = getattr(sys, "_MEIPASS", HERE) if FROZEN else HERE

#: Where writable files belong (``runs/``, ``devices/``, the report, config).
#: Next to the EXE when frozen, next to ``sweetspot.py`` when run from source.
#: An explicit SWEETSPOT_HOME wins so this module and ``webui`` always agree on
#: one folder - otherwise the console can look for a report discovery wrote
#: somewhere else.
APP_DIR = os.environ.get("SWEETSPOT_HOME", "").strip() or (
    os.path.dirname(os.path.abspath(sys.executable)) if FROZEN else HERE
)
os.environ["SWEETSPOT_HOME"] = APP_DIR

if BUNDLE_DIR not in sys.path:
    sys.path.insert(0, BUNDLE_DIR)

from minerscan import console_state as console_state_mod  # noqa: E402
from minerscan import detect as detect_mod  # noqa: E402
from minerscan import discover as discover_mod  # noqa: E402
from minerscan import fingerprints, report, sweep  # noqa: E402
from minerscan import webui as webui_mod  # noqa: E402
from minerscan.settings import load_settings, timing_for  # noqa: E402
from minerscan.util import (atomic_write_json, banner, fmt, log, note, now,  # noqa: E402
                           num, parse_target, safe_name)

#: Prefer a user-edited config next to the EXE; fall back to the bundled copy.
DEFAULT_CONFIG = os.path.join(APP_DIR, "config.json")
if not os.path.exists(DEFAULT_CONFIG):
    DEFAULT_CONFIG = os.path.join(BUNDLE_DIR, "config.json")


# --------------------------------------------------------------------- helpers
def _load(config_path: Optional[str]) -> Dict[str, Any]:
    path = config_path or DEFAULT_CONFIG
    if not os.path.exists(path) and config_path:
        raise SystemExit(f"config not found: {path}")
    return load_settings(path)


class _Tee:
    """Write log output to the original stdout and a per-run file.

    ``util.log`` already flushes every line, so the browser only needs to read
    the finished file.  Keeping a file handle here is the equivalent of the
    Gamma project's ``live_<ip>.log``.
    """

    def __init__(self, *streams) -> None:
        self.streams = streams

    def write(self, text: str) -> int:
        for stream in self.streams:
            if stream is None:
                continue
            try:
                stream.write(text)
            except (OSError, ValueError):
                pass
        return len(text)

    def flush(self) -> None:
        for stream in self.streams:
            if stream is None:
                continue
            try:
                stream.flush()
            except (OSError, ValueError):
                pass

    def isatty(self) -> bool:
        return False


def _human_time(seconds: float) -> str:
    seconds = max(0, int(round(seconds)))
    if seconds < 90:
        return f"{seconds}s"
    minutes, secs = divmod(seconds, 60)
    if minutes < 90:
        return f"{minutes}m {secs:02d}s"
    hours, minutes = divmod(minutes, 60)
    return f"{hours}h {minutes:02d}m"


def _confirm(prompt: str) -> bool:
    try:
        return input(prompt).strip().lower() in ("y", "yes")
    except (EOFError, KeyboardInterrupt):
        print()
        return False


def _apply_overrides(settings: Dict[str, Any], args) -> None:
    timing = dict(settings.get("timing") or {})
    if getattr(args, "settle", None) is not None:
        timing["settle_time_seconds"] = float(args.settle)
    if getattr(args, "measure", None) is not None:
        timing["measure_time_seconds"] = float(args.measure)
    if getattr(args, "samples", None) is not None:
        timing["samples_per_point"] = int(args.samples)
    settings["timing"] = timing


def _json_print(payload: Any) -> None:
    print(json.dumps(payload, indent=2, default=str))


# ------------------------------------------------------------------ presenting
def print_detection(detection: detect_mod.Detection) -> None:
    info = detection.info
    fw = fingerprints.describe(info.family)
    banner(f"FIRMWARE DETECTION  -  {detection.target}")

    ports = ", ".join(str(p) for p in detection.open_ports) or "none"
    note(f"open ports     : {ports}")
    if detection.ssh_banner:
        note(f"ssh banner     : {detection.ssh_banner[:110]}")
    note(f"firmware family: {info.family_label}  (confidence {detection.confidence})")
    note(f"firmware build : {info.firmware}")
    note(f"device         : {info.label}")
    if info.algorithm and info.algorithm != "unknown":
        note(f"algorithm      : {info.algorithm}  ({info.coin})")
    note(f"open source    : {'YES' if info.open_source else 'NO'}  ({info.license or 'unknown'})")
    if info.source_url:
        note(f"source         : {info.source_url}")
    note(f"programmable   : {'YES' if detection.programmable else 'NO'}")
    if detection.support is not None:
        verdict = "verified for tuning" if detection.support.allowed else "read-only"
        note(f"support policy : {verdict}  ({detection.support.reason})")
    if fw.tuning:
        note(f"tuning knob    : {fw.tuning}")

    caps = detection.capabilities
    if caps and caps.knobs:
        print()
        note("declared limits (read from the firmware itself):")
        for knob in caps.knobs:
            note(
                f"  {knob.label:<14} {fmt(knob.minimum, 0)}-{fmt(knob.maximum, 0)} {knob.unit}"
                f"   default {fmt(knob.default, 0)}   {len(knob.values)} allowed values"
            )
            spaced = " ".join(knob.format(value) for value in knob.values)
            note(f"  {'':<14} [{spaced}]")
        if caps.max_power_w:
            note(f"  {'power cap':<14} {fmt(caps.max_power_w, 0)} W")

    lines = list(info.evidence) + list(caps.evidence if caps else [])
    if lines:
        print()
        note("evidence:")
        for line in lines:
            note(f"  - {line}")
    if info.notes:
        note("notes:")
        for line in info.notes:
            note(f"  - {line}")
    if detection.warnings:
        note("warnings:")
        for line in detection.warnings:
            note(f"  ! {line}")
    if detection.refusal_reasons:
        note("refused because:")
        for line in detection.refusal_reasons:
            note(f"  - {line}")

    print()
    if detection.error:
        note(f"RESULT: not usable - {detection.error}")
    elif detection.auth_required:
        note("RESULT: reachable but locked - re-run with --user and --password")
    elif detection.programmable:
        note("RESULT: ready to sweep.")
    elif info.family == "unknown":
        note("RESULT: unknown firmware - nothing can be generated for it.")
    elif not info.open_source:
        note(f"RESULT: NOT PROGRAMMABLE - {info.family_label} is closed-source firmware, "
             "so its limits cannot be discovered or changed. No sweep is possible.")
    else:
        note(f"RESULT: NOT PROGRAMMABLE - {info.family_label} is open source, but it exposes "
             "no safe frequency/voltage/power setting. No sweep is possible.")
    print("=" * 70, flush=True)


def print_plan(planner: sweep.Planner, caps, timing: Dict[str, Any]) -> None:
    preview = planner.preview()
    banner("SWEEP PLAN")
    note(f"mode      : {preview.get('label', planner.mode)}")
    note(f"points    : {preview.get('points', 0)}")
    for stage in preview.get("stages") or []:
        if "what" in stage:
            note(f"  stage {stage['stage']}: {stage['what']:<55} {stage['points']} points")
        else:
            values = stage.get("values") or []
            note(f"  {stage['knob']:<12} {len(values)} values: "
                 + " ".join(f"{float(v):g}" for v in values))
    settle = num(timing.get("settle_time_seconds"), 150)
    measure = num(timing.get("measure_time_seconds"), 300)
    total = preview.get("points", 0) * (settle + measure) + 30
    note(f"timing    : {settle:g}s settle + {measure:g}s measure per point")
    note(f"estimated : ~{_human_time(total)}")
    print("=" * 70, flush=True)


def device_config(detection: detect_mod.Detection, settings: Dict[str, Any],
                  planner: Optional[sweep.Planner] = None) -> Dict[str, Any]:
    summary = detect_mod.detection_summary(detection)
    payload: Dict[str, Any] = {
        "generated": datetime.now().isoformat(timespec="seconds"),
        "tool": "universal-miner-sweetspot",
        "version": 1,
        "target": summary["target"],
        "detection": summary,
        "safety": settings.get("safety"),
        "timing": settings.get("timing"),
    }
    if planner is not None:
        payload["sweep_plan"] = planner.preview()
        payload["how_to_run"] = f"python sweetspot.py run {detection.target}"
    return payload


def save_device_config(detection: detect_mod.Detection, settings: Dict[str, Any],
                       planner: Optional[sweep.Planner] = None,
                       directory: Optional[str] = None,
                       quiet: bool = False) -> str:
    directory = directory or os.path.join(HERE, "devices")
    name = safe_name(detection.target.replace(":", "_"))
    path = os.path.join(directory, f"{name}.json")
    atomic_write_json(path, device_config(detection, settings, planner))
    if not quiet:
        log(f"device config saved: {path}")
    return path


def _outdir_for(detection: detect_mod.Detection, override: Optional[str]) -> str:
    if override:
        return os.path.abspath(override)
    name = safe_name(detection.target.replace(":", "_"))
    stamp = datetime.now().strftime("%Y-%m-%d_%H-%M-%S")
    return os.path.join(HERE, "runs", f"{name}_{stamp}")


# ------------------------------------------------------------------- commands
def cmd_scan(args) -> int:
    settings = _load(args.config)
    detection = detect_mod.detect(
        args.target,
        user=args.user,
        password=args.password,
        timeout=args.timeout,
        settings=settings,
        preflight=not args.no_preflight,
        verbose=not args.json,
    )

    if args.json:
        _json_print(detect_mod.detection_summary(detection))
    else:
        print_detection(detection)

    if not args.no_save:
        save_device_config(detection, settings, quiet=args.json)

    if not detection.open_ports:
        return 1
    if detection.auth_required and not detection.programmable:
        return 6
    if not detection.programmable:
        return 5
    return 0


def _refuse(detection: detect_mod.Detection) -> int:
    info = detection.info
    if not detection.open_ports:
        log(f"FAILED: nothing answered at {detection.target}")
        return 1
    if detection.auth_required:
        log("FAILED: the device needs a login - re-run with --user root --password <password>")
        return 6
    if info.family == "unknown":
        log("FAILED: could not identify the firmware, so no sweep plan can be generated.")
        log("        Try 'python sweetspot.py scan <ip>' for the port/fingerprint details.")
        return 5
    if not info.open_source:
        log(f"REFUSED: {info.family_label} is closed-source firmware ({info.license}).")
        log("         Its limits are not discoverable and it has no safe API to tune,")
        log("         so this tool will not touch it.")
        return 5
    blockers = detection.refusal_reasons
    if blockers:
        log(f"REFUSED: {info.family_label} did not pass the safety checks.")
        for line in blockers:
            log(f"         - {line}")
        log("         Nothing was written. Fix the cause, then scan again.")
        return 5
    log(f"REFUSED: {info.family_label} is open source, but it exposes no writable")
    log("         frequency / voltage / power-target control.")
    for line in info.notes:
        log(f"         {line}")
    return 5


def cmd_run(args) -> int:
    settings = _load(args.config)
    detection = detect_mod.detect(
        args.target,
        user=args.user,
        password=args.password,
        timeout=args.timeout,
        settings=settings,
    )
    if not args.quiet:
        print_detection(detection)

    return _run_detection(detection, settings, args)


def _describe_point(point: Dict[str, Any], caps) -> str:
    """'600 MHz @ 1200 mV' for the knobs present in *point*."""
    bits = []
    for knob in caps.knobs:
        value = point.get(knob.key)
        if value is None:
            continue
        try:
            bits.append(knob.format(value))
        except Exception:
            bits.append(str(value))
    return " @ ".join(bits) if bits else str(point)


def _record_saved(outdir: str, point: Optional[Dict[str, Any]], label: str = "",
                  error: str = "") -> None:
    """Add the saved-point fields to the run's run.json (best effort)."""
    path = os.path.join(outdir, "run.json")
    data: Any = {}
    try:
        with open(path, "r", encoding="utf-8") as fh:
            data = json.load(fh)
    except (OSError, ValueError):
        return
    if not isinstance(data, dict):
        return
    data["saved_point"] = point
    data["saved_label"] = label if point else ""
    data["saved_at"] = now().isoformat(timespec="seconds") if point else ""
    data["save_error"] = error
    try:
        atomic_write_json(path, data)
    except OSError:
        pass


def _apply_verified(adapter, caps, point: Dict[str, Any],
                    original: Dict[str, Any]) -> Tuple[bool, str]:
    """Write *point*, confirm it with a read-back, restore on failure.

    A setting that was not read back from the device is never reported as
    saved.  If the write or the read-back fails, the originals are written back
    so the miner is not left on an unconfirmed point.
    """
    label = _describe_point(point, caps)
    error = ""
    for attempt in range(3):
        try:
            adapter.apply(point)
            error = ""
            break
        except Exception as exc:
            error = f"{type(exc).__name__}: {exc}"
            log(f"  ! could not apply {label} (attempt {attempt + 1}): {error}")
            time.sleep(3)

    mismatch: List[str] = []
    if not error:
        # The firmware can report the new value a moment after the write, so
        # give the read-back a few short attempts before calling it a failure.
        for attempt in range(4):
            mismatch = []
            try:
                reading = adapter.read()
            except Exception as exc:
                mismatch = [f"could not read it back: {exc}"]
            else:
                for knob in caps.writable_knobs:
                    if knob.key not in point:
                        continue
                    reported = reading.applied.get(knob.report_key)
                    if reported is None:
                        continue
                    target = float(point[knob.key])
                    if abs(float(reported) - target) > max(2.0, abs(target) * 0.02):
                        mismatch.append(
                            f"{knob.label} is {float(reported):g}, expected {target:g}"
                        )
            if not mismatch:
                break
            if attempt < 3:
                time.sleep(2)

    if error or mismatch:
        problem = error or "; ".join(mismatch)
        note(f"  ! could not save {label}: {problem}")
        if original:
            try:
                adapter.restore(original)
                log("  original settings restored instead")
            except Exception as exc:
                log(f"  !! could not restore the originals either: {exc}")
        return False, problem
    return True, ""


def _point_from_result(caps, result, priority: str) -> Optional[Dict[str, Any]]:
    """The winning point of *result* restricted to its writable knobs."""
    try:
        chosen = report.choose(result.results, priority)
    except Exception:
        chosen = None
    if not chosen:
        return None
    point: Dict[str, Any] = {}
    for knob in caps.writable_knobs:
        if chosen.get(knob.key) is not None:
            point[knob.key] = chosen[knob.key]
    return point or None


def _save_best_point(detection, caps, result, outdir: str, priority: str,
                     assume_yes: bool = False) -> Optional[Dict[str, Any]]:
    """Save the run's recommended point, only after a clean finished run.

    This is never called automatically.  A winner is saved only when the user
    asked for it (``--save`` or the ``save`` subcommand), the run finished
    without a stop reason, and the originals were verified as restored.  The
    point is written afterwards and confirmed with a read-back; on failure the
    originals are restored again.
    """
    if result.code != 0 or result.stop_reason:
        reason = result.stop_reason or result.message or f"exit code {result.code}"
        log(f"  not saving: the run did not finish cleanly ({reason})")
        return None
    if not result.restored or result.restore_error:
        reason = result.restore_error or "the original settings were not restored"
        log(f"  not saving: {reason}")
        return None
    if not result.results:
        log("  not saving: the run has no usable measurement")
        return None

    point = _point_from_result(caps, result, priority)
    if not point:
        log("  not saving: no usable point to save")
        return None
    adapter = detection.adapter
    if adapter is None:
        log("  not saving: no live connection to the miner")
        return None

    label = _describe_point(point, caps)
    if not assume_yes:
        note(f"The run finished cleanly. Save {label} to {detection.target}?")
        note("  The miner is back on its original settings right now.")
        if not _confirm("  Save this point? [y/N] "):
            log("  not saved - the originals stay in place")
            return None

    ok, problem = _apply_verified(adapter, caps, point, result.original)
    if not ok:
        _record_saved(outdir, None, label, problem)
        return {"point": None, "label": label, "error": problem}

    log(f"saved to the miner: {label} (most efficient point, read back and confirmed)")
    _record_saved(outdir, point, label, "")
    return {"point": point, "label": label, "error": ""}


def _run_detection(detection: detect_mod.Detection, settings: Dict[str, Any], args) -> int:
    """Plan, confirm, sweep, report. Shared by ``run`` and ``discover``."""
    if not detection.programmable or not detection.capabilities:
        return _refuse(detection)

    caps = detection.capabilities
    planner = sweep.make_planner(caps, settings, mode=args.plan)
    settings["timing"] = timing_for(settings, detection.info.family)
    _apply_overrides(settings, args)

    save_device_config(detection, settings, planner)

    if not args.quiet:
        print_plan(planner, caps, settings["timing"])
        if detection.warnings:
            note("pre-flight warnings:")
            for line in detection.warnings:
                note(f"  ! {line}")
            print()

    if getattr(args, "dry_run", False):
        _json_print(device_config(detection, settings, planner).get("sweep_plan"))
        return 0

    save_wanted = bool(getattr(args, "save", False) or getattr(args, "yes_save", False))
    if not getattr(args, "yes", False):
        tail = (" A winning point is saved only if you confirm it at the end."
                if save_wanted else " Nothing is saved: the miner keeps its originals.")
        note(f"About to write {planner.preview().get('points', 0)} setting(s) to "
             f"{detection.target}. The originals are restored while it runs.{tail}")
        if not _confirm("  Continue? [y/N] "):
            log("cancelled - nothing was written")
            return 0

    outdir = _outdir_for(detection, getattr(args, "outdir", None))
    log(f"results folder: {outdir}")

    engine = sweep.Engine(
        adapter=detection.adapter,
        caps=caps,
        settings=settings,
        outdir=outdir,
        planner=planner,
        priority=args.priority,
        force=args.force,
        stop_file=getattr(args, "stop_file", "") or "",
    )
    result = engine.run()

    saved = None
    if save_wanted:
        saved = _save_best_point(
            detection, caps, result, outdir, args.priority,
            assume_yes=bool(getattr(args, "yes_save", False)),
        )

    ctx = {
        "detection": detection,
        "caps": caps,
        "run": result,
        "priority": args.priority,
        "saved": saved,
    }
    try:
        paths = report.write_reports(outdir, ctx)
    except Exception as exc:  # a report failure must not hide the data
        log(f"  ! could not write the report: {type(exc).__name__}: {exc}")
        paths = {}

    print()
    if paths.get("text"):
        log(f"report: {paths['text']}")
        with open(paths["text"], "r", encoding="utf-8") as fh:
            print(fh.read())
    else:
        log(f"no report written; raw data is in {outdir}")

    # Pull the HTML report up when the run finishes, as the web console does.
    # The console's background run passes --no-open because the browser page
    # opens the report itself; a manual CLI run gets it automatically.
    if paths.get("html") and getattr(args, "open", True):
        _open_file(paths["html"])

    if result.code == 0:
        log("done.")
    elif result.code == 3:
        log("finished, but no usable measurement - see the report.")
    elif result.code == 4:
        log(f"stopped for safety: {result.stop_reason}")
    else:
        log(f"failed: {result.message or result.stop_reason}")
    return result.code


def cmd_resume(args) -> int:
    outdir = os.path.abspath(args.dir)
    run_path = os.path.join(outdir, "run.json")
    if not os.path.exists(run_path):
        log(f"no run.json in {outdir} - nothing to resume")
        return 2
    with open(run_path, "r", encoding="utf-8") as fh:
        previous = json.load(fh)

    target = str(previous.get("ip") or "")
    if not target:
        log("run.json has no IP - cannot resume")
        return 2
    log(f"resuming {target} from {outdir}")

    settings = _load(args.config)
    detection = detect_mod.detect(
        target,
        user=args.user,
        password=args.password,
        timeout=args.timeout,
        settings=settings,
    )
    if not detection.programmable or not detection.capabilities:
        return _refuse(detection)

    caps = detection.capabilities
    planner = sweep.make_planner(caps, settings, mode=args.plan or previous.get("plan_mode"))
    settings["timing"] = timing_for(settings, detection.info.family)
    _apply_overrides(settings, args)

    engine = sweep.Engine(
        adapter=detection.adapter,
        caps=caps,
        settings=settings,
        outdir=outdir,
        planner=planner,
        priority=args.priority or previous.get("priority") or "efficiency",
        force=args.force,
        stop_file=getattr(args, "stop_file", "") or "",
    )
    engine.load_previous()

    if not args.yes:
        print_plan(planner, caps, settings["timing"])
        note(f"{len(engine.results)} point(s) already recorded; the rest will run now.")
        if not _confirm("  Continue? [y/N] "):
            log("cancelled - nothing was written")
            return 0

    result = engine.run()
    priority = args.priority or previous.get("priority") or "efficiency"
    saved = None
    if getattr(args, "save", False) or getattr(args, "yes_save", False):
        saved = _save_best_point(
            detection, caps, result, outdir, priority,
            assume_yes=bool(getattr(args, "yes_save", False)),
        )
    ctx = {
        "detection": detection,
        "caps": caps,
        "run": result,
        "priority": args.priority or "efficiency",
        "saved": saved,
    }
    paths = report.write_reports(outdir, ctx)
    if paths.get("text"):
        with open(paths["text"], "r", encoding="utf-8") as fh:
            print(fh.read())
    if paths.get("html") and getattr(args, "open", True):
        _open_file(paths["html"])
    return result.code


def cmd_save(args) -> int:
    """Save the recommended point of a *finished* run.  Explicit opt-in only.

    Re-reads the run folder, refuses anything that did not finish cleanly or
    did not prove the originals were restored, re-detects the miner, checks the
    point against the limits the firmware declares *now*, and makes the user
    confirm before writing.  On a failed read-back the originals are restored.
    """
    outdir = os.path.abspath(args.dir)
    run_path = os.path.join(outdir, "run.json")
    if not os.path.exists(run_path):
        log(f"no run.json in {outdir} - there is no finished run to save")
        return 2
    try:
        with open(run_path, "r", encoding="utf-8") as fh:
            previous = json.load(fh)
    except (OSError, ValueError) as exc:
        log(f"cannot read {run_path}: {exc}")
        return 2
    if not isinstance(previous, dict):
        log(f"{run_path} is not a run record")
        return 2

    stop_reason = str(previous.get("stop_reason") or "")
    if stop_reason:
        log(f"REFUSED: the run stopped early ({stop_reason}) - nothing will be saved")
        return 2
    if str(previous.get("status") or "") != "finished":
        log(f"REFUSED: the run is marked {previous.get('status')!r}, not finished")
        return 2
    if previous.get("restored") is not True:
        log("REFUSED: the run never confirmed the original settings were restored")
        return 2
    if previous.get("restore_error"):
        log(f"REFUSED: {previous['restore_error']}")
        return 2

    target = str(previous.get("ip") or "")
    if not target:
        log("run.json has no IP - cannot save")
        return 2
    results = [row for row in (previous.get("results") or []) if isinstance(row, dict)]
    priority = args.priority or str(previous.get("priority") or "efficiency")

    settings = _load(args.config)
    detection = detect_mod.detect(
        target,
        user=args.user,
        password=args.password,
        timeout=args.timeout,
        settings=settings,
    )
    if not detection.programmable or not detection.capabilities:
        print_detection(detection)
        return _refuse(detection)
    caps = detection.capabilities

    try:
        chosen = report.choose(results, priority)
    except Exception:
        chosen = None
    if not chosen:
        log("REFUSED: the saved run has no usable point to save")
        return 2

    point: Dict[str, Any] = {}
    for knob in caps.writable_knobs:
        if chosen.get(knob.key) is None:
            continue
        try:
            value = float(chosen[knob.key])
        except (TypeError, ValueError):
            log(f"REFUSED: {knob.label} in the run is not a number")
            return 2
        allowed = [float(item) for item in (knob.values or [])]
        if allowed and value not in allowed:
            log(f"REFUSED: {knob.label} {value:g} is not one of the values this "
                "miner declares now - re-run the sweep")
            return 2
        if value < float(knob.minimum) or value > float(knob.maximum):
            log(f"REFUSED: {knob.label} {value:g} is outside the firmware's "
                f"declared range {knob.minimum:g}-{knob.maximum:g}")
            return 2
        point[knob.key] = value
    if not point:
        log("REFUSED: none of the run's knobs exist on this miner now")
        return 2

    try:
        original = detection.adapter.snapshot()
    except Exception as exc:
        log(f"REFUSED: cannot read the current settings: {exc}")
        return 2
    if not original:
        log("REFUSED: the miner reported no current settings to fall back to")
        return 2

    label = _describe_point(point, caps)
    print_detection(detection)
    note(f"About to save {label} to {detection.target}.")
    note(f"current settings: {_describe_point(original, caps)}")
    for line in detection.warnings:
        note(f"  ! {line}")
    if not args.yes and not _confirm("  Write this point? [y/N] "):
        log("cancelled - nothing was written")
        return 0

    ok, problem = _apply_verified(detection.adapter, caps, point, original)
    if not ok:
        _record_saved(outdir, None, label, problem)
        return 2
    log(f"saved to the miner: {label} (read back and confirmed)")
    _record_saved(outdir, point, label, "")
    return 0


def _parse_ports(text: str) -> List[int]:
    ports: List[int] = []
    for chunk in str(text or "").replace(";", ",").split(","):
        chunk = chunk.strip()
        if not chunk:
            continue
        try:
            port = int(chunk)
        except ValueError:
            raise SystemExit(f"bad port {chunk!r} - use numbers like 80,8080,4028")
        if not 1 <= port <= 65535:
            raise SystemExit(f"port {port} is out of range")
        if port not in ports:
            ports.append(port)
    return ports


def _parse_subnets(values: Optional[List[str]]) -> List[str]:
    subnets: List[str] = []
    for value in values or []:
        for chunk in str(value).split(","):
            chunk = chunk.strip()
            if chunk and chunk not in subnets:
                subnets.append(chunk)
    return subnets


def _open_file(path: str) -> None:
    """Open *path* (a file or a URL) with the desktop's default handler."""
    try:
        if hasattr(os, "startfile"):          # Windows
            os.startfile(path)                # type: ignore[attr-defined]
        else:
            import subprocess
            subprocess.Popen(["xdg-open", path])
    except OSError as exc:
        note(f"  ! could not open {path}: {exc}")


def _default_console_url() -> str:
    """Base URL for report links, taken from the console actually running."""
    state = console_state_mod.read_state()
    url = str(state.get("url") or state.get("browser_url") or "").strip().rstrip("/")
    if url:
        return url
    port = int(getattr(webui_mod, "BOUND_PORT", 0) or 0)
    return f"http://{webui_mod.DEFAULT_HOST}:{port or webui_mod.DEFAULT_PORT}"


def _console_listening(url: str, timeout: float = 0.6) -> bool:
    """True when *url* answers as this web console.

    A plain TCP connect is not enough: a stale static server on the console's
    port would accept the connection and then answer ``/network`` with its own
    404.  The console identifies itself with its ``Server`` header, so only
    that counts as "the console is running".

    The miner IPs in the saved report are links into that console, so the
    report is only worth opening in a browser while the console answers.
    """
    parts = urlsplit(url)
    host = parts.hostname or webui_mod.DEFAULT_HOST
    port = parts.port or webui_mod.DEFAULT_PORT
    try:
        with socket.create_connection((host, port), timeout=timeout):
            pass
    except OSError:
        return False
    conn = http.client.HTTPConnection(host, port, timeout=timeout)
    try:
        conn.request("HEAD", "/")
        server = str(conn.getresponse().getheader("Server") or "")
        return server.startswith("SweetspotConsole")
    except (OSError, http.client.HTTPException):
        return False
    finally:
        try:
            conn.close()
        except Exception:
            pass


def _pick_miners(miners: List[discover_mod.Found]) -> List[int]:
    """Ask which miners to look at. Returns zero-based indexes."""
    if len(miners) == 1:
        try:
            answer = input("  Check this miner? [Y/n]: ").strip().lower()
        except (EOFError, KeyboardInterrupt):
            print()
            return []
        return [] if answer in ("n", "no", "q", "quit") else [0]

    while True:
        try:
            raw = input(
                f"  Which one do you want to check? [1-{len(miners)}, "
                "numbers like '1 3', a=all, q=quit]: "
            )
        except (EOFError, KeyboardInterrupt):
            print()
            return []
        text = raw.strip().lower()
        if text in ("q", "quit", ""):
            return []
        if text in ("a", "all", "*"):
            return list(range(len(miners)))
        indexes = []
        valid = True
        for token in text.replace(",", " ").split():
            if not token.isdigit():
                valid = False
                break
            number = int(token)
            if not 1 <= number <= len(miners):
                valid = False
                break
            indexes.append(number - 1)
        if valid and indexes:
            return sorted(set(indexes))
        note(f"  please type numbers between 1 and {len(miners)}, or 'a' / 'q'")


def _show_detection(detection: detect_mod.Detection, settings: Dict[str, Any],
                    save: bool = True) -> None:
    print_detection(detection)
    if save:
        save_device_config(detection, settings)


def cmd_discover(args) -> int:
    settings = _load(args.config)
    subnets = _parse_subnets(args.subnet)
    ports = _parse_ports(args.ports) if args.ports else list(discover_mod.DISCOVERY_PORTS)

    try:
        found = discover_mod.discover(
            subnets=subnets or None,
            ports=ports,
            timeout=args.probe_timeout,
            workers=args.workers,
            deep_timeout=min(4.0, float(args.timeout)),
            settings=settings,
            user=args.user,
            password=args.password,
            verbose=not args.json,
        )
    except ValueError as exc:
        log(f"FAILED: {exc}")
        return 2

    if args.json:
        _json_print(found.summary())
        return 0 if found.miners else 1

    banner("MINERS ON THIS NETWORK")
    for line in discover_mod.format_list(found, show_others=args.show_unknown):
        print(line, flush=True)
    print("=" * 70, flush=True)

    html_path = ""
    if not args.no_html:
        target = args.html or os.path.join(APP_DIR, discover_mod.DEFAULT_HTML)
        console_url = "" if args.no_links else (
            args.console_url or _default_console_url()
        ).rstrip("/")
        try:
            html_path = discover_mod.write_html(
                found, target, show_others=args.show_unknown, console_url=console_url
            )
            log(f"HTML report: {html_path}")
            startup_report = bool(getattr(args, "no_picker", False))
            if console_url and (startup_report or _console_listening(console_url)):
                note(f"  miner IPs link to {console_url}/miner/<ip> - console is running")
            elif console_url:
                note(f"  miner IPs link to {console_url}/miner/<ip>")
                note("  ! the console is not running, so those links open nothing yet.")
                note("    start it with: python sweetspot.py web --open  (or Open-Console.bat)")
        except OSError as exc:
            note(f"  ! could not write the HTML report: {exc}")
        if html_path and args.open:
            # Open the report through the console whenever it is up: that page
            # is the same report and its IP links lead to each miner's
            # sweet-spot page.  A plain file:// copy has nothing to serve
            # those links, so only fall back to it with the warning above.
            if console_url and _console_listening(console_url):
                _open_file(f"{console_url}/network")
            else:
                _open_file(html_path)

    if getattr(args, "no_picker", False):
        return 0

    if not found.miners:
        log("no miner was found - check the subnet, or pass --subnet 192.0.2.0/24")
        return 1

    if args.all:
        chosen = list(range(len(found.miners)))
    else:
        chosen = _pick_miners(found.miners)
    if not chosen:
        log("nothing selected - nothing was touched")
        return 0

    selected = [found.miners[index] for index in chosen]
    detections: List[detect_mod.Detection] = []
    for index, miner in enumerate(selected, 1):
        if len(selected) > 1:
            banner(f"[{index}/{len(selected)}]  {miner.target}")
        detection = detect_mod.detect(
            miner.target,
            user=args.user,
            password=args.password,
            timeout=args.timeout,
            settings=settings,
        )
        _show_detection(detection, settings, save=not args.no_save)
        detections.append(detection)

    sweepable = [d for d in detections if d.programmable and d.capabilities]
    if not sweepable:
        log("none of the selected miners can be swept - see the reasons above.")
        return 5

    if len(sweepable) == 1 and args.yes:
        approved = list(sweepable)
    else:
        approved = []
        if len(sweepable) > 1:
            note(
                f"{len(sweepable)} miners can be swept. Each one needs its own "
                "approval - there is no unattended multi-miner sweep."
            )
        for detection in sweepable:
            note(f"{detection.target}: this writes settings, takes a while, and "
                 "restores the originals afterwards. A winning point is never "
                 "saved automatically.")
            if _confirm(f"  Sweep {detection.target}? [y/N] "):
                approved.append(detection)
            else:
                log(f"  skipped {detection.target} - nothing was changed on it")
        if not approved:
            log("no sweep approved - nothing was changed")
            return 0

    worst = 0
    for detection in approved:
        run_args = argparse.Namespace(
            config=args.config,
            plan=args.plan,
            priority=args.priority,
            settle=args.settle,
            measure=args.measure,
            samples=args.samples,
            outdir=None,
            yes=True,
            save=bool(getattr(args, "save", False)),
            yes_save=bool(getattr(args, "yes_save", False)),
            force=args.force,
            quiet=False,
            dry_run=False,
            open=False,
            stop_file="",
        )
        banner(f"SWEEPING {detection.target}")
        code = _run_detection(detection, settings, run_args)
        if code and not worst:
            worst = code
    return worst


def _ensure_web_report(args, base: str) -> None:
    """Rebuild a missing report using the port that was actually bound."""
    if os.path.isfile(webui_mod.report_path()):
        return
    note("network report is missing - scanning the network once (read-only)")
    cmd_discover(argparse.Namespace(
        config=getattr(args, "config", None),
        subnet=None,
        ports=None,
        probe_timeout=discover_mod.DEFAULT_TIMEOUT,
        workers=discover_mod.DEFAULT_WORKERS,
        timeout=4.0,
        user=None,
        password=None,
        all=False,
        yes=False,
        show_unknown=False,
        html=None,
        no_html=False,
        open=False,
        console_url=base,
        no_links=False,
        no_save=False,
        no_picker=True,
        json=False,
        plan=None,
        priority="efficiency",
        settle=None,
        measure=None,
        samples=None,
        save=False,
        yes_save=False,
        force=False,
    ))


def cmd_web(args) -> int:
    """Start the web console. Sweeps are spawned from the miner page."""
    settings = _load(getattr(args, "config", None))
    port = int(getattr(args, "port", webui_mod.DEFAULT_PORT))
    try:
        host = webui_mod.validate_bind_host(getattr(args, "host", webui_mod.DEFAULT_HOST))
    except ValueError as exc:
        note(f"refusing to start: {exc}")
        note("the console is local-only; no LAN address or opt-in is supported")
        return 2
    timeout = float(getattr(args, "timeout", 4.0))
    report = webui_mod.report_path()
    banner("SWEET-SPOT WEB CONSOLE")
    note(f"requested address : http://{webui_mod.browser_host(host)}:{port}/network "
         "(a fallback port is used when needed)")
    note("sweeps            : Start on a miner page (CLI window, confirmation, restore; "
         "saving is a separate step)")
    print("=" * 70, flush=True)

    def on_bound(base: str) -> None:
        _ensure_web_report(args, base)
        note(f"console address   : {base}/network")
        note(f"network report    : {report}")
        if not os.path.isfile(report):
            note("  ! report could not be recreated - the page will explain what to do")

    try:
        return webui_mod.serve(
            host=host,
            port=port,
            settings=settings,
            open_browser=bool(getattr(args, "open", False)),
            timeout=timeout,
            on_bound=on_bound,
        )
    except ValueError as exc:
        note(f"refusing to start: {exc}")
        note("the console is local-only; no LAN address or opt-in is supported")
        return 2


def cmd_devices(args) -> int:
    directory = os.path.join(HERE, "devices")
    if not os.path.isdir(directory):
        log("no devices/ folder yet - run 'scan <ip>' first")
        return 0
    files = sorted(f for f in os.listdir(directory) if f.endswith(".json"))
    if not files:
        log("no saved devices yet - run 'scan <ip>' first")
        return 0
    banner("SAVED DEVICES")
    for name in files:
        path = os.path.join(directory, name)
        try:
            with open(path, "r", encoding="utf-8") as fh:
                data = json.load(fh)
        except (OSError, ValueError):
            continue
        det = data.get("detection") or {}
        fw = det.get("firmware") or {}
        note(
            f"{data.get('target', name):<22} {str(fw.get('label', '?')):<26} "
            f"programmable={'yes' if fw.get('programmable') else 'no':<3} "
            f"generated={data.get('generated', '?')}"
        )
    print("=" * 70)
    return 0


# --------------------------------------------------------------------- parsing
def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="sweetspot.py",
        description="Find the most efficient setting for any open-source miner.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=__doc__,
    )
    parser.add_argument("--config", help="path to config.json (default: next to this script)")
    sub = parser.add_subparsers(dest="command", required=True)

    def common(p, credentials: bool = True) -> None:
        p.add_argument("target", help="miner address, e.g. 192.0.2.10 or 192.0.2.10:8080")
        p.add_argument("--config", dest="config", default=argparse.SUPPRESS,
                       help="path to config.json (default: next to this script)")
        if credentials:
            p.add_argument("--user", help="login user (BraiinsOS/LuxOS usually root)")
            p.add_argument("--password", help="login password")
        p.add_argument("--timeout", type=float, default=6.0, help="HTTP timeout per request (s)")

    scan = sub.add_parser("scan", help="detect firmware and print its declared limits (read-only)")
    common(scan)
    scan.add_argument("--json", action="store_true", help="print the detection as JSON")
    scan.add_argument("--no-save", action="store_true", help="do not write devices/<ip>.json")
    scan.add_argument("--no-preflight", action="store_true", help="skip the live sanity checks")
    scan.set_defaults(func=cmd_scan)

    discover = sub.add_parser(
        "discover", help="find miners on the local network, then pick one to check"
    )
    discover.add_argument("--config", dest="config", default=argparse.SUPPRESS,
                          help="path to config.json (default: next to this script)")
    discover.add_argument("--subnet", action="append",
                          help="network to search, e.g. 192.0.2.0/24 or 192.0.2 "
                               "(repeatable; default: this PC's own /24)")
    discover.add_argument("--ports",
                          help="ports to probe (default: " +
                               ",".join(str(p) for p in discover_mod.DISCOVERY_PORTS) + ")")
    discover.add_argument("--probe-timeout", type=float, default=discover_mod.DEFAULT_TIMEOUT,
                          help="connect timeout per port while searching (s)")
    discover.add_argument("--workers", type=int, default=discover_mod.DEFAULT_WORKERS,
                          help="parallel connections while searching")
    discover.add_argument("--timeout", type=float, default=6.0, help="HTTP timeout per request (s)")
    discover.add_argument("--user", help="login user for locked miners (BraiinsOS/LuxOS)")
    discover.add_argument("--password", help="login password")
    discover.add_argument("--all", action="store_true",
                          help="do not ask which miner - use every one that was found")
    discover.add_argument("--yes", "-y", action="store_true",
                          help="skip the confirmation only when exactly one miner "
                               "is selected (multiple miners always need approval)")
    discover.add_argument("--show-unknown", action="store_true",
                          help="also list the devices that answered but are not miners")
    discover.add_argument("--html", nargs="?", const=discover_mod.DEFAULT_HTML, default=None,
                          metavar="PATH",
                          help="write a browser-viewable report "
                               f"(default: {discover_mod.DEFAULT_HTML})")
    discover.add_argument("--no-html", action="store_true",
                          help="do not write the HTML report")
    discover.add_argument("--open", action="store_true",
                          help="open the HTML report in the default browser")
    discover.add_argument("--console-url", default=None,
                          help="base URL the report's miner IPs link to "
                               "(default: the running console's actual URL, "
                               f"else http://{webui_mod.DEFAULT_HOST}:{webui_mod.DEFAULT_PORT})")
    discover.add_argument("--no-links", action="store_true",
                          help="write the report without clickable miner IPs")
    discover.add_argument("--no-save", action="store_true",
                          help="do not write devices/<ip>.json")
    discover.add_argument("--no-picker", action="store_true",
                          help="write the HTML report and exit; do not select or sweep a miner")
    discover.add_argument("--plan", choices=["auto", "grid"], help="auto (adaptive) or grid (full)")
    discover.add_argument("--priority", choices=["efficiency", "hashrate"], default="efficiency")
    discover.add_argument("--settle", type=float)
    discover.add_argument("--measure", type=float)
    discover.add_argument("--samples", type=int)
    discover.add_argument("--save", action="store_true",
                          help="after a clean run, ask whether to save the winning point")
    discover.add_argument("--yes-save", action="store_true",
                          help="save the winning point without the final prompt "
                               "(implies --save; never used automatically)")
    discover.add_argument("--force", action="store_true")
    discover.add_argument("--json", action="store_true", help="print the discovery as JSON and stop")
    discover.set_defaults(func=cmd_discover)

    run = sub.add_parser("run", help="sweep the firmware's own limits and recommend a setting")
    common(run)
    run.add_argument("--plan", choices=["auto", "grid"], help="auto (adaptive) or grid (full)")
    run.add_argument("--priority", choices=["efficiency", "hashrate"], default="efficiency",
                     help="what to save and recommend (default: efficiency)")
    run.add_argument("--settle", type=float, help="settle seconds per point")
    run.add_argument("--measure", type=float, help="measure seconds per point")
    run.add_argument("--samples", type=int, help="telemetry samples per point")
    run.add_argument("--outdir", help="results folder (default: runs/<ip>_<timestamp>)")
    run.add_argument("--log", metavar="PATH",
                     help="also write console output to this file (per-run live log)")
    run.add_argument("--stop-file", metavar="PATH",
                     help="stop cleanly when this file appears (restores the originals)")
    run.add_argument("--yes", "-y", action="store_true", help="do not ask for confirmation")
    run.add_argument("--save", action="store_true",
                     help="after a clean run, ask whether to save the winning point "
                          "(nothing is saved automatically)")
    run.add_argument("--yes-save", action="store_true",
                     help="save the winning point without the final prompt "
                          "(implies --save; never used automatically)")
    run.add_argument("--force", action="store_true", help="sweep even with no pool work")
    run.add_argument("--dry-run", action="store_true", help="print the plan and exit")
    run.add_argument("--quiet", action="store_true", help="skip the detection and plan output")
    run.add_argument("--no-open", dest="open", action="store_false",
                     help="do not open the HTML report when the run finishes "
                          "(it opens by default)")
    run.set_defaults(func=cmd_run)

    resume = sub.add_parser("resume", help="continue an interrupted run")
    resume.add_argument("--dir", required=True, help="results folder of the interrupted run")
    resume.add_argument("--config", dest="config", default=argparse.SUPPRESS,
                        help="path to config.json (default: next to this script)")
    resume.add_argument("--user")
    resume.add_argument("--password")
    resume.add_argument("--timeout", type=float, default=6.0)
    resume.add_argument("--plan", choices=["auto", "grid"])
    resume.add_argument("--priority", choices=["efficiency", "hashrate"])
    resume.add_argument("--settle", type=float)
    resume.add_argument("--measure", type=float)
    resume.add_argument("--samples", type=int)
    resume.add_argument("--yes", "-y", action="store_true")
    resume.add_argument("--save", action="store_true",
                        help="after a clean run, ask whether to save the winning point")
    resume.add_argument("--yes-save", action="store_true",
                        help="save the winning point without the final prompt "
                             "(implies --save; never used automatically)")
    resume.add_argument("--force", action="store_true")
    resume.add_argument("--log", metavar="PATH",
                        help="also write console output to this file (per-run live log)")
    resume.add_argument("--stop-file", metavar="PATH",
                        help="stop cleanly when this file appears (restores the originals)")
    resume.add_argument("--no-open", dest="open", action="store_false",
                        help="do not open the HTML report when the run finishes "
                             "(it opens by default)")
    resume.set_defaults(func=cmd_resume)

    save = sub.add_parser(
        "save",
        help="save a finished run's winning point (separate, explicit step)",
    )
    save.add_argument("--dir", required=True, help="results folder of a finished run")
    save.add_argument("--config", dest="config", default=argparse.SUPPRESS,
                      help="path to config.json (default: next to this script)")
    save.add_argument("--user")
    save.add_argument("--password")
    save.add_argument("--timeout", type=float, default=6.0)
    save.add_argument("--priority", choices=["efficiency", "hashrate"])
    save.add_argument("--yes", "-y", action="store_true",
                      help="do not ask for the final confirmation")
    save.set_defaults(func=cmd_save)

    web = sub.add_parser(
        "web",
        help="serve the local console with guarded miner controls (network report + per-miner pages)",
    )
    web.add_argument("--config", dest="config", default=argparse.SUPPRESS,
                     help="path to config.json (default: next to this script)")
    web.add_argument("--host", default=webui_mod.DEFAULT_HOST,
                     help=f"IPv4 loopback to bind (default: {webui_mod.DEFAULT_HOST}; LAN, wildcard and IPv6 addresses are refused)")
    web.add_argument("--port", type=int, default=webui_mod.DEFAULT_PORT,
                     help=f"port to listen on (default: {webui_mod.DEFAULT_PORT})")
    web.add_argument("--open", action="store_true",
                     help="open the console in the default browser")
    web.add_argument("--timeout", type=float, default=4.0,
                     help="seconds allowed for one read of a miner (default: 4.0)")
    web.set_defaults(func=cmd_web)

    devices = sub.add_parser("devices", help="list the generated per-miner configs")
    devices.set_defaults(func=cmd_devices)

    return parser


def _prepare_startup_log() -> str:
    """Point startup diagnostics at a writable per-user folder before parsing."""
    configured = os.environ.get("SWEETSPOT_CONSOLE_LOG", "").strip()
    if configured:
        return configured
    path = console_state_mod.log_path()
    try:
        folder = os.path.dirname(path)
        if folder:
            os.makedirs(folder, exist_ok=True)
    except OSError as exc:
        print(f"could not create the startup log folder: {exc}", flush=True)
    os.environ["SWEETSPOT_CONSOLE_LOG"] = path
    return path


def _show_startup_error(message: str) -> None:
    """Show a short, secret-free error from a windowless frozen EXE."""
    if sys.platform != "win32" or not getattr(sys, "frozen", False):
        return
    if os.environ.get("SWEETSPOT_NO_MESSAGE_BOX", "") == "1":
        return
    log = os.environ.get("SWEETSPOT_CONSOLE_LOG", "").strip() or console_state_mod.log_path()
    text = f"{message}\n\nDetails were saved in:\n{log}"
    try:
        import ctypes
        ctypes.windll.user32.MessageBoxW(
            0, text, "Universal Miner Sweetspot - startup error", 0x10
        )
    except Exception:
        pass


def main(argv: Optional[List[str]] = None) -> int:
    # Double-clicking the Windows EXE opens the web console by default.
    if argv is None and len(sys.argv) == 1:
        argv = ["web", "--open"]
    _prepare_startup_log()
    args = build_parser().parse_args(argv)
    explicit_log = str(getattr(args, "log", "") or "")
    if explicit_log:
        os.environ["SWEETSPOT_CONSOLE_LOG"] = explicit_log
    # Without an explicit --log, serve() owns the per-user startup tee.  Teeing
    # here as well would write every line twice.
    log_path = explicit_log
    webui_mod.startup_error_hook = _show_startup_error
    handle = None
    previous_stdout = None
    if log_path:
        folder = os.path.dirname(os.path.abspath(log_path))
        if folder:
            os.makedirs(folder, exist_ok=True)
        try:
            handle = open(log_path, "a", encoding="utf-8", buffering=1)
        except OSError as exc:
            print(f"could not open the run log {log_path}: {exc}", flush=True)
        else:
            previous_stdout = sys.stdout
            sys.stdout = _Tee(previous_stdout, handle)
    try:
        return int(args.func(args) or 0)
    except KeyboardInterrupt:
        print()
        log("interrupted")
        return 130
    finally:
        if previous_stdout is not None:
            sys.stdout = previous_stdout
        if handle is not None:
            handle.close()


def _record_startup_crash() -> None:
    """Keep an uncaught startup traceback where the launcher can show it.

    ``Open-Console.bat`` runs the console with no window, so anything that
    fails before the console's own log tee exists (a bad ``config.json``, for
    example) would otherwise vanish.  The launcher prints the tail of the
    per-user ``console-startup.log`` when startup fails.
    """
    path = os.environ.get("SWEETSPOT_CONSOLE_LOG", "").strip()
    if not path:
        return
    try:
        with open(path, "a", encoding="utf-8", errors="replace") as handle:
            handle.write(f"\n[{datetime.now():%Y-%m-%d %H:%M:%S}] "
                         "the console could not start\n")
            traceback.print_exc(file=handle)
            handle.flush()
    except OSError:
        pass


if __name__ == "__main__":
    try:
        sys.exit(main())
    except SystemExit:
        raise
    except BaseException as exc:
        _record_startup_crash()
        traceback.print_exc()
        _show_startup_error(f"Startup failed: {exc}")
        sys.exit(2)
