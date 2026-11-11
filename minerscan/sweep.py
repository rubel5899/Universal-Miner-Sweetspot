"""Sweep planning and the measurement engine.

Two planners are provided:

* ``GridPlanner``  - the classic full cartesian product (same behaviour as the
  original Bitaxe Sweet-Spot 601 tool).
* ``AutoPlanner``  - two adaptive stages for two-knob devices: scan voltage at a
  reference frequency, then scan frequency at the winning voltage, then nudge
  the voltage +/- one step.  Roughly 1/3 of the points for the same answer.

The engine is deliberately paranoid: writes are verified, thermals are polled
during settling, the device may reboot mid-sweep without losing the run, and
the original settings are restored from a ``finally`` block.
"""

from __future__ import annotations

import csv
import json
import os
import shutil
import time
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Tuple

from .model import Capabilities, Knob, Reading
from .settings import floor_violation
from .util import (atomic_write_json, banner, fmt, fmt_int, log, now, num,
                   num_or_none, pct_change)


# --------------------------------------------------------------------- planning
Point = Dict[str, float]


def point_key(point: Point) -> str:
    return "|".join(f"{key}={point[key]:g}" for key in sorted(point))


def describe_point(point: Point, knobs: List[Knob]) -> str:
    labels = []
    for knob in knobs:
        if knob.key in point:
            labels.append(knob.format(point[knob.key]))
    return " @ ".join(labels) if labels else str(point)


def _even(values: List[float], limit: int) -> List[float]:
    if limit <= 0 or len(values) <= limit:
        return list(values)
    if limit == 1:
        return [values[0]]
    step = (len(values) - 1) / (limit - 1)
    return sorted({values[round(index * step)] for index in range(limit)})


class Planner:
    mode = "grid"
    label = "grid"

    def initial(self) -> List[Point]:
        raise NotImplementedError

    def followup(self, results: List[Dict[str, Any]]) -> Optional[Tuple[str, List[Point]]]:
        return None

    def preview(self) -> Dict[str, Any]:
        return {"mode": self.mode, "label": self.label, "stages": []}


class GridPlanner(Planner):
    mode = "grid"
    label = "full grid"

    def __init__(self, caps: Capabilities, max_points: int = 0) -> None:
        self.caps = caps
        self.points: List[Point] = [{}]
        for knob in caps.knobs:
            values = list(knob.values)
            next_points: List[Point] = []
            for base in self.points:
                for value in values:
                    point = dict(base)
                    point[knob.key] = value
                    next_points.append(point)
            self.points = next_points
        if max_points and len(self.points) > max_points:
            # Keep the extremes and sample the middle so the range is still covered.
            step = (len(self.points) - 1) / (max_points - 1)
            self.points = [self.points[round(index * step)] for index in range(max_points)]

    def initial(self) -> List[Point]:
        return [dict(point) for point in self.points]

    def preview(self) -> Dict[str, Any]:
        stages = []
        for knob in self.caps.knobs:
            stages.append(
                {
                    "knob": knob.key,
                    "values": knob.values,
                    "range": [knob.minimum, knob.maximum],
                }
            )
        return {"mode": self.mode, "label": self.label, "points": len(self.points), "knobs": stages}


class AutoPlanner(Planner):
    """Adaptive plan for exactly two knobs (frequency + voltage)."""

    mode = "auto"
    label = "auto (voltage -> frequency -> fine voltage)"

    def __init__(self, caps: Capabilities, coarse_voltage_points: int = 6,
                 frequency_points: int = 12) -> None:
        if len(caps.writable_knobs) != 2:
            raise ValueError("AutoPlanner needs exactly two writable knobs")
        primary, secondary = self._order(caps.writable_knobs)
        self.primary = primary
        self.secondary = secondary
        self.coarse_voltage_points = coarse_voltage_points
        self.frequency_points = frequency_points
        self._stage = 0
        self.reference = self._reference_value(primary)

    @staticmethod
    def _order(knobs: List[Knob]) -> Tuple[Knob, Knob]:
        # frequency is the primary axis when present; otherwise the richer list.
        for knob in knobs:
            if knob.key == "frequency":
                other = [k for k in knobs if k is not knob][0]
                return knob, other
        return sorted(knobs, key=lambda k: len(k.values), reverse=True)[0], sorted(
            knobs, key=lambda k: len(k.values)
        )[0]

    @staticmethod
    def _reference_value(knob: Knob) -> float:
        if knob.default is not None:
            closest = min(knob.values, key=lambda value: abs(value - float(knob.default)))
            return closest
        return knob.values[len(knob.values) // 2]

    def initial(self) -> List[Point]:
        self._stage = 1
        values = _even(list(self.secondary.values), self.coarse_voltage_points)
        return [{self.primary.key: self.reference, self.secondary.key: value} for value in values]

    def followup(self, results: List[Dict[str, Any]]) -> Optional[Tuple[str, List[Point]]]:
        if self._stage == 0:
            self._stage = 1
        if self._stage == 1:
            best_secondary = self._best_value(results, self.secondary.key)
            if best_secondary is None:
                best_secondary = self._reference_value(self.secondary)
            self._stage = 2
            self._chosen_secondary = best_secondary
            freqs = _even(list(self.primary.values), self.frequency_points)
            points = [{self.primary.key: value, self.secondary.key: best_secondary} for value in freqs]
            return ("frequency scan at %s %s" % (self.secondary.label.lower(), self.secondary.format(best_secondary)),
                    points)

        if self._stage == 2:
            best = self._best_point(results)
            if best is None:
                return None
            self._stage = 3
            chosen_secondary = best.get(self.secondary.key)
            chosen_primary = best.get(self.primary.key)
            index = self.secondary.values.index(chosen_secondary) if chosen_secondary in self.secondary.values else -1
            neighbours = []
            for offset in (-1, 1):
                position = index + offset
                if 0 <= position < len(self.secondary.values):
                    neighbours.append(self.secondary.values[position])
            points = [
                {self.primary.key: chosen_primary, self.secondary.key: value}
                for value in neighbours
            ]
            if not points:
                return None
            return ("fine %s around %s" % (self.secondary.label.lower(), self.secondary.format(chosen_secondary)),
                    points)

        return None

    @staticmethod
    def _usable(results: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        return [
            row
            for row in results
            if row.get("verdict") == "OK" and (row.get("j_per_th") or 0) > 0 and (row.get("hashrate_th") or 0) > 0
        ]

    def _best_point(self, results: List[Dict[str, Any]]) -> Optional[Dict[str, Any]]:
        usable = self._usable(results)
        if not usable:
            return None
        return min(usable, key=lambda row: (row["j_per_th"], row.get("power_w", 999999)))

    def _best_value(self, results: List[Dict[str, Any]], key: str) -> Optional[float]:
        best = self._best_point(results)
        if best is None:
            return None
        value = best.get(key)
        return float(value) if value is not None else None

    def preview(self) -> Dict[str, Any]:
        stage1 = len(_even(list(self.secondary.values), self.coarse_voltage_points))
        stage2 = len(_even(list(self.primary.values), self.frequency_points))
        stage3 = 2
        return {
            "mode": self.mode,
            "label": self.label,
            "points": stage1 + stage2 + stage3,
            "stages": [
                {"stage": 1, "what": f"{self.secondary.label} at {self.primary.format(self.reference)}",
                 "points": stage1},
                {"stage": 2, "what": f"{self.primary.label} at the winning {self.secondary.label.lower()}",
                 "points": stage2},
                {"stage": 3, "what": "one step either side of the winner", "points": stage3},
            ],
        }


def make_planner(caps: Capabilities, settings: Dict[str, Any], mode: Optional[str] = None) -> Planner:
    plan_cfg = settings.get("plan") or {}
    chosen = (mode or plan_cfg.get("mode") or "auto").lower()
    max_points = int(num(plan_cfg.get("max_points"), 60))
    if chosen == "grid" or len(caps.writable_knobs) < 2:
        return GridPlanner(caps, max_points=max_points)
    return AutoPlanner(
        caps,
        coarse_voltage_points=int(num(plan_cfg.get("coarse_voltage_points"), 6)),
        frequency_points=int(num(plan_cfg.get("frequency_points"), 12)),
    )


# ------------------------------------------------------------------- summarising
@dataclass
class Summary:
    hashrate_ghs: float
    power_w: float
    j_per_th: Optional[float]
    temp_c: Optional[float]
    vr_temp_c: Optional[float]
    fan_rpm: Optional[float]
    error_pct: Optional[float]
    samples: int


def summarise(rows: List[Reading]) -> Optional[Summary]:
    if not rows:
        return None
    tail = rows[len(rows) // 2:] if len(rows) >= 4 else rows

    def average(attribute: str) -> Optional[float]:
        values = [getattr(row, attribute) for row in tail if getattr(row, attribute) is not None]
        return sum(values) / len(values) if values else None

    hashrate = average("hashrate_ghs") or 0.0
    power = average("power_w") or 0.0
    return Summary(
        hashrate_ghs=hashrate,
        power_w=power,
        j_per_th=(power / (hashrate / 1000.0)) if hashrate > 0 else None,
        temp_c=average("temp_c"),
        vr_temp_c=average("vr_temp_c"),
        fan_rpm=average("fan_rpm"),
        error_pct=average("error_pct"),
        samples=len(tail),
    )


# ------------------------------------------------------------------------ engine
class OfflineError(Exception):
    pass


class SafetyAbort(Exception):
    pass


@dataclass
class RunResult:
    code: int = 0
    outdir: str = ""
    results: List[Dict[str, Any]] = field(default_factory=list)
    original: Dict[str, Any] = field(default_factory=dict)
    baseline: Dict[str, Any] = field(default_factory=dict)
    stop_reason: str = ""
    restored: bool = False
    restore_error: str = ""
    verified: bool = False
    message: str = ""


METRIC_FIELDS = [
    "hashrate_th",
    "hashrate_ghs",
    "power_w",
    "j_per_th",
    "temp_c",
    "vr_temp_c",
    "fan_rpm",
    "error_pct",
]
DETAIL_FIELDS = ["actual_frequency", "actual_voltage"]


class Engine:
    # A sweep writes only a few KB per point, so this is purely a margin: it
    # stops a long run from dying hours in because the disk was already full.
    MIN_FREE_MB = 20.0

    def __init__(
        self,
        adapter,
        caps: Capabilities,
        settings: Dict[str, Any],
        outdir: str,
        planner: Planner,
        priority: str = "efficiency",
        force: bool = False,
        progress=None,
        original_override: Optional[Dict[str, Any]] = None,
        stop_file: str = "",
    ) -> None:
        self.adapter = adapter
        self.caps = caps
        self.settings = settings
        self.outdir = outdir
        self.planner = planner
        self.priority = priority
        self.force = force
        self.progress = progress or (lambda message: None)
        self.stop_file = stop_file

        self.safety = settings.get("safety") or {}
        self.timing = settings.get("timing") or {}
        self.max_temp = num(self.safety.get("max_asic_temp_c"), 75)
        self.max_vr_temp = num(self.safety.get("max_vr_temp_c"), 87)
        self.max_error = num(self.safety.get("max_error_pct"), 2.0)
        self.min_hashrate = num(self.safety.get("min_hashrate_ghs"), 1.0)
        self.require_hashrate = bool(self.safety.get("require_hashrate", True))
        self.stop_on_error = bool(self.safety.get("stop_on_error", True))
        self.max_offline_points = int(num(self.safety.get("max_offline_points"), 2))
        self.power_policy = str(self.safety.get("power_policy") or "stop").strip().lower()
        if self.power_policy not in ("stop", "record"):
            self.power_policy = "stop"

        self.settle = num(self.timing.get("settle_time_seconds"), 150)
        self.measure_seconds = num(self.timing.get("measure_time_seconds"), 300)
        self.samples = int(num(self.timing.get("samples_per_point"), 6))
        self.poll = max(1.0, num(self.timing.get("guard_poll_seconds"), 10))
        self.recover_wait = num(self.timing.get("recover_wait_seconds"), 300)

        self.knobs = caps.knobs
        self.knob_keys = [knob.key for knob in self.knobs]
        self.fields: List[str] = []
        self.results: List[Dict[str, Any]] = []
        self.done: set = set()
        self.result = RunResult(outdir=outdir)
        self.stop_reason = ""
        self.original: Dict[str, Any] = {}
        self.offline_points = 0
        self._csv_handle = None
        self._csv_writer = None
        self._verify_checked = False
        self._stopped = False
        self._wrote = False
        self._point_over_cap = False
        self.original_override = original_override or {}

    # ------------------------------------------------------------------ helpers
    def _point_label(self, point: Point) -> str:
        return describe_point(point, self.knobs)

    def _read(self, attempts: int = 2, delay: float = 2.0) -> Reading:
        last: Optional[Exception] = None
        for _ in range(max(1, attempts)):
            try:
                return self.adapter.read()
            except Exception as exc:  # adapters raise AdapterError/AuthRequired
                last = exc
                time.sleep(delay)
        raise OfflineError(str(last) if last else "no reading")

    def _hard_guard_trip(self, reading: Reading) -> Optional[str]:
        """Trips that must always end the sweep.

        These are the true safety limits: temperature, overheat flags and
        hardware/power faults.  A missing temperature reading is itself a trip:
        the tool never keeps writing while it cannot see the thermals.  The
        declared power cap is handled separately by ``_power_over_cap`` so a
        grid run can record an over-cap point instead of aborting the whole
        sweep when the policy allows it.
        """
        if reading.temp_c is None:
            return "ASIC temperature is not reported"
        if reading.temp_c >= self.max_temp:
            return f"ASIC {reading.temp_c:.0f}C >= {self.max_temp:.0f}C"
        if reading.vr_temp_c is not None and reading.vr_temp_c >= self.max_vr_temp:
            return f"VR {reading.vr_temp_c:.0f}C >= {self.max_vr_temp:.0f}C"
        extra = reading.extra or {}
        if num(extra.get("overheat_mode")) == 1:
            return "firmware reported overheat_mode"
        if extra.get("power_fault"):
            return f"power fault: {extra.get('power_fault')}"
        if extra.get("hardware_fault"):
            return f"hardware fault: {extra.get('hardware_fault')}"
        return None

    def _power_over_cap(self, reading: Reading) -> Optional[str]:
        if self._is_power_target_device():
            return None
        if self.caps.max_power_w is None:
            return "the firmware did not declare a maximum power"
        if reading.power_w > self.caps.max_power_w * 1.02:
            return f"power {reading.power_w:.0f}W over cap {self.caps.max_power_w:.0f}W"
        return None

    def _guard_trip(self, reading: Reading) -> Optional[str]:
        return self._hard_guard_trip(reading) or self._power_over_cap(reading)

    def _is_power_target_device(self) -> bool:
        return any(knob.key == "power_target" for knob in self.knobs)

    def _recover(self) -> Optional[Reading]:
        deadline = time.time() + self.recover_wait
        started = time.time()
        while time.time() < deadline:
            if self._stop_requested():
                raise KeyboardInterrupt
            time.sleep(min(10.0, max(1.0, deadline - time.time())))
            try:
                reading = self.adapter.read()
                log(f"  device answered again after {time.time() - started:.0f}s")
                return reading
            except Exception:
                continue
        return None

    # --------------------------------------------------------------------- setup
    def _baseline(self) -> Optional[Reading]:
        log("reading baseline at the current settings...")
        rows: List[Reading] = []
        for _ in range(3):
            try:
                rows.append(self.adapter.read())
            except Exception as exc:
                log(f"  ! baseline read failed: {exc}")
            time.sleep(2)
        summary = summarise(rows)
        if summary is None:
            return None
        last = rows[-1]
        reading = Reading(
            hashrate_ghs=summary.hashrate_ghs,
            power_w=summary.power_w,
            temp_c=summary.temp_c,
            vr_temp_c=summary.vr_temp_c,
            error_pct=summary.error_pct,
            fan_rpm=summary.fan_rpm,
            extra=dict(last.extra or {}),
            present=dict(last.present or {}),
        )
        return reading

    def _write_run_json(self, status: str) -> None:
        payload = {
            "version": 1,
            "ip": getattr(self.adapter, "ip", ""),
            "family": getattr(self.adapter, "family", ""),
            "outdir": self.outdir,
            "status": status,
            "started": getattr(self, "_started", now().isoformat(timespec="seconds")),
            "updated": now().isoformat(timespec="seconds"),
            "plan_mode": self.planner.mode,
            "priority": self.priority,
            "original": self.original,
            "timing": self.timing,
            "safety": self.safety,
            "knobs": [
                {"key": knob.key, "label": knob.label, "unit": knob.unit, "values": knob.values}
                for knob in self.knobs
            ],
            "baseline": self.result.baseline,
            "stop_reason": self.stop_reason,
            "restored": self.result.restored,
            "restore_error": self.result.restore_error,
            "results": self.results,
        }
        try:
            atomic_write_json(os.path.join(self.outdir, "run.json"), payload)
        except OSError as exc:
            # run.json is bookkeeping, not the measurement itself.  A full or
            # read-only disk must not abort a sweep that is about to produce a
            # valid point (or worse, be reported as "could not apply point").
            # Measurements stay in memory and in sweep.csv, and the next point
            # tries the write again.
            self._json_failures = getattr(self, "_json_failures", 0) + 1
            if self._json_failures == 1:
                log(
                    f"  ! could not write run.json: {exc} - results stay in memory "
                    "and sweep.csv; the run continues"
                )
            return False
        return True

    def _disk_problem(self) -> str:
        """Refuse a long sweep that has no room for its own bookkeeping."""
        try:
            free_mb = shutil.disk_usage(self.outdir).free / (1024.0 * 1024.0)
        except OSError:
            return ""
        if free_mb < self.MIN_FREE_MB:
            return (
                f"only {free_mb:.0f} MB free where the results go ({self.outdir}); "
                "free some space and run resume - nothing was written to the miner"
            )
        if free_mb < 500:
            log(f"  ! low disk space: {free_mb:.0f} MB free where the results go")
        return ""

    def _open_csv(self, baseline: Reading) -> None:
        self.fields = ["point"] + self.knob_keys + DETAIL_FIELDS + METRIC_FIELDS + ["verdict"]
        path = os.path.join(self.outdir, "sweep.csv")
        try:
            self._csv_handle = open(path, "a", newline="", encoding="utf-8")
            self._csv_writer = csv.DictWriter(self._csv_handle, fieldnames=self.fields, extrasaction="ignore")
            if os.path.getsize(path) == 0:
                self._csv_writer.writeheader()
                self._csv_handle.flush()
        except OSError as exc:
            log(f"  ! could not open {path}: {exc}")

    def _csv_row(self, record: Dict[str, Any]) -> None:
        if not self._csv_writer:
            return
        self._csv_writer.writerow({key: record.get(key, "") for key in self.fields})
        if self._csv_handle:
            self._csv_handle.flush()

    def _close_csv(self) -> None:
        if self._csv_handle:
            try:
                self._csv_handle.close()
            except OSError:
                pass
            self._csv_handle = None
            self._csv_writer = None

    # ------------------------------------------------------------------- running
    def load_previous(self) -> bool:
        """Seed a new run from an existing run.json so ``resume`` continues."""
        path = os.path.join(self.outdir, "run.json")
        if not os.path.exists(path):
            return False
        try:
            with open(path, "r", encoding="utf-8") as fh:
                data = json.load(fh)
        except (OSError, ValueError) as exc:
            log(f"  ! cannot read {path}: {exc}")
            return False
        rows = data.get("results") or []
        kept: List[Dict[str, Any]] = []
        for row in rows:
            if not isinstance(row, dict):
                continue
            point = {}
            for key in self.knob_keys:
                value = row.get(key)
                if value is None or value == "":
                    point = {}
                    break
                point[key] = float(value)
            if len(point) != len(self.knob_keys):
                continue
            kept.append(row)
            # A point that produced a measurement is done, even a bad one.
            # Only transient failures are worth retrying on resume.
            if row.get("verdict") not in ("OFFLINE", "APPLY_FAILED", "NO_DATA"):
                self.done.add(point_key(point))
        self.results = kept
        self.result.baseline = data.get("baseline") or {}
        if data.get("original") and not self.original_override:
            self.original_override = dict(data["original"])
        log(f"resuming: {len(kept)} point(s) already recorded in {path}")
        return True

    def run(self) -> RunResult:
        self._started = now().isoformat(timespec="seconds")
        os.makedirs(self.outdir, exist_ok=True)
        problem = self._disk_problem()
        if problem:
            self.result.code = 2
            self.result.message = problem
            log(problem)
            return self.result

        try:
            self._check_plan()
        except SafetyAbort as exc:
            self.result.code = 4
            self.result.message = str(exc)
            self.stop_reason = str(exc)
            self.result.stop_reason = self.stop_reason
            log(str(exc))
            self._write_run_json("aborted")
            return self.result

        if self.original_override:
            self.original = dict(self.original_override)
            log(f"original settings (from the previous run): {self.original}")
        else:
            try:
                self.original = self.adapter.snapshot()
            except Exception as exc:
                self.result.code = 2
                self.result.message = f"cannot read current settings: {exc}"
                return self.result
            log(f"original settings: {self.original}")
        self.result.original = self.original

        baseline = self._baseline()
        if baseline is None:
            self.result.code = 2
            self.result.message = "no telemetry at all - check the IP and whether the miner is hashing"
            self._write_run_json("error")
            return self.result

        self.result.baseline = {
            "hashrate_th": round(baseline.hashrate_th, 3),
            "power_w": round(baseline.power_w, 1),
            "j_per_th": round(baseline.j_per_th, 2) if baseline.j_per_th else None,
            "temp_c": baseline.temp_c,
            "error_pct": baseline.error_pct,
        }
        log(
            f"baseline: {baseline.hashrate_th:.2f} TH/s | {baseline.power_w:.1f} W | "
            f"{fmt(baseline.j_per_th, 1, ' J/TH')} | {fmt(baseline.temp_c, 0, 'C')}"
        )

        try:
            self._check_measurable(baseline)
        except SafetyAbort as exc:
            self.stop_reason = str(exc)
            self.result.code = 4
            self.result.message = str(exc)
            self.result.stop_reason = self.stop_reason
            self._restore()
            self._write_run_json("aborted")
            return self.result

        self._open_csv(baseline)
        self._write_run_json("running")

        total = self.planner.preview().get("points", 0)
        banner(f"Sweeping {getattr(self.adapter, 'ip', '')}  ({total} planned points)")
        log(f"per point: {self.settle:g}s settle + {self.measure_seconds:g}s measure")
        log(f"priority : {self.priority}")

        stage = ("initial", self.planner.initial())
        try:
            while stage and not self._stopped:
                if self._stop_requested():
                    raise KeyboardInterrupt
                stage_name, points = stage
                pending = [point for point in points if point_key(point) not in self.done]
                if pending:
                    log(f"stage: {stage_name} ({len(pending)} points)")
                for point in pending:
                    if self._stopped:
                        break
                    if self._stop_requested():
                        raise KeyboardInterrupt
                    self._run_one(point)
                if self._stopped:
                    break
                stage = self.planner.followup(self.results)
        except KeyboardInterrupt:
            log("interrupted by user")
            self.stop_reason = self.stop_reason or "interrupted by user"
        finally:
            self._close_csv()
            self._restore()
            self.result.original = self.original
            self.result.stop_reason = self.stop_reason
            self.result.results = self.results
            if self.result.code == 0:
                self.result.code = 3 if not self._usable() else 0
            self._write_run_json("finished")

        return self.result

    def _check_measurable(self, baseline: Reading) -> None:
        # Baseline safety checks run before the first write.  A fault or a
        # missing required signal aborts the run; it is never downgraded to a
        # warning and never silently skipped.
        if baseline.temp_c is None:
            raise SafetyAbort(
                "the miner does not report an ASIC temperature. Refusing to test "
                "without thermal telemetry."
            )
        if baseline.power_w is None:
            raise SafetyAbort(
                "the miner does not report power draw. Refusing to test without "
                "power telemetry."
            )
        hard = self._hard_guard_trip(baseline)
        if hard:
            raise SafetyAbort(f"baseline safety check failed: {hard}")
        power = self._power_over_cap(baseline)
        if power:
            raise SafetyAbort(f"baseline safety check failed: {power}")
        if baseline.power_w <= 0:
            raise SafetyAbort(
                "the miner reports 0 W, so J/TH cannot be computed. "
                "Check the PSU/telemetry before sweeping."
            )
        if baseline.hashrate_ghs < self.min_hashrate:
            message = (
                f"the miner reports {baseline.hashrate_ghs / 1000:.2f} TH/s, which is below "
                f"{self.min_hashrate / 1000:.2f} TH/s. The pool probably has no work, so every "
                "point would look identical."
            )
            if self.require_hashrate and not self.force:
                raise SafetyAbort(message + " Fix the pool first, or pass --force to sweep anyway.")
            log(f"  ! {message}")

    def _check_plan(self) -> None:
        """Refuse a plan that cannot be built from declared values."""
        if not self.knobs:
            raise SafetyAbort("the firmware declares no writable safety knob.")
        for knob in self.knobs:
            if not knob.values:
                raise SafetyAbort(
                    f"the firmware declares no safe {knob.label.lower()} values; "
                    "refusing to build a sweep."
                )
            if knob.minimum is None or knob.maximum is None:
                raise SafetyAbort(
                    f"the safe {knob.label.lower()} window could not be established."
                )
        if self.caps.max_power_w is None and not self._is_power_target_device():
            raise SafetyAbort(
                "the firmware does not declare a maximum power; refusing to test "
                "without a verified power cap."
            )

    def _usable(self) -> List[Dict[str, Any]]:
        return [
            record
            for record in self.results
            if record.get("verdict") == "OK"
            and (record.get("j_per_th") or 0) > 0
            and (record.get("hashrate_th") or 0) > 0
        ]

    def _stop_requested(self) -> bool:
        """True when the web console asked this run to stop.

        Raising ``KeyboardInterrupt`` (rather than returning early) keeps the
        same cleanup path as Ctrl+C: the ``finally`` block closes the CSV and
        restores the original miner settings.
        """
        return bool(self.stop_file) and os.path.exists(self.stop_file)

    # --------------------------------------------------------------------- points
    def _run_one(self, point: Point) -> None:
        if self._stop_requested():
            raise KeyboardInterrupt
        problem = floor_violation(point, self.settings)
        if problem:
            log(f"  ! refusing unsafe point: {problem}")
            self.stop_reason = f"refused unsafe point ({problem})"
            self._stopped = True
            self._record_stop(point, "ABORT")
            return
        index = len(self.results) + 1
        label = self._point_label(point)
        self._point_over_cap = False
        banner(f"Point {index}  -  {label}")

        for attempt in (1, 2):
            try:
                log(f"applying {label}")
                self.adapter.apply(point)
                self._wrote = True

                if not self._settle(point):
                    self._record_stop(point, "GUARD")
                    return

                try:
                    rows = self._measure()
                except OfflineError as exc:
                    raise OfflineError(str(exc)) from None

                summary = summarise(rows)
                if summary is None:
                    self._record_stop(point, "NO_DATA")
                    return

                verdict = "OK"
                if summary.temp_c is not None and summary.temp_c >= self.max_temp - 3:
                    verdict = "HOT"
                if summary.error_pct is not None and summary.error_pct > self.max_error:
                    verdict = "ERR"
                if summary.hashrate_ghs <= 0:
                    verdict = "ZERO"
                if summary.power_w <= 0:
                    verdict = "NOPOWER"
                if self.caps.max_power_w and summary.power_w > self.caps.max_power_w * 1.02:
                    self._point_over_cap = True
                if verdict == "OK" and self._point_over_cap:
                    # Measured and kept for the table, but never recommended:
                    # it draws more than the firmware's own declared cap.
                    verdict = "POWER"

                record = self._record(point, summary, verdict, rows[-1] if rows else None)
                self.results.append(record)
                self.done.add(point_key(point))
                self._csv_row(record)
                self._write_run_json("running")

                log(
                    f"  -> {record['hashrate_th']:.2f} TH/s | {record['power_w']:.0f} W | "
                    f"{fmt(record['j_per_th'], 1, ' J/TH')} | {fmt(record['temp_c'], 0, 'C')} | "
                    f"err {fmt(record['error_pct'], 2, '%')} | {verdict}"
                )

                if verdict == "ERR" and self.stop_on_error:
                    self.stop_reason = (
                        f"hardware error rate {summary.error_pct:.2f}% over {self.max_error}% at {label}"
                    )
                    self._stopped = True
                if verdict == "HOT":
                    self.stop_reason = (
                        f"temperature {summary.temp_c:.0f}C too close to the {self.max_temp:.0f}C limit at {label}"
                    )
                    self._stopped = True
                return

            except OfflineError as exc:
                log(f"  ! device unreachable ({exc})")
                if attempt == 2:
                    self.stop_reason = f"device kept dropping offline at {label}"
                    self._stopped = True
                    self._record_stop(point, "OFFLINE")
                    return
                if not self._handle_offline(point, label):
                    return

            except SafetyAbort as exc:
                self.stop_reason = str(exc)
                self._stopped = True
                self._record_stop(point, "ABORT")
                return

            except Exception as exc:
                log(f"  ! could not apply point: {type(exc).__name__}: {exc}")
                self._record_stop(point, "APPLY_FAILED")
                return

    def _settle(self, point: Point) -> bool:
        waited = 0.0
        while waited < self.settle:
            if self._stop_requested():
                raise KeyboardInterrupt
            time.sleep(min(self.poll, max(0.1, self.settle - waited)))
            waited += self.poll
            reading = self._read(attempts=3, delay=2.0)
            hard = self._hard_guard_trip(reading)
            if hard:
                log(f"  ! {hard} - stopping for safety")
                self.stop_reason = f"{hard} at {self._point_label(point)}"
                self._stopped = True
                return False
            power = self._power_over_cap(reading)
            if power:
                if self.power_policy == "record":
                    if not self._point_over_cap:
                        log(f"  ! {power} - recording this point and continuing "
                            "(power_policy=record)")
                    self._point_over_cap = True
                else:
                    log(f"  ! {power} - stopping for safety")
                    self.stop_reason = f"{power} at {self._point_label(point)}"
                    self._stopped = True
                    return False
            if int(waited) % max(1, int(self.poll * 3)) == 0 or waited >= self.settle:
                log(
                    f"    settle {waited:.1f}/{self.settle:g}s "
                    f"({fmt(reading.temp_c, 0, 'C')}, {reading.hashrate_th:.2f} TH/s)"
                )
        self._verify_applied(point)
        return True

    def _verify_applied(self, point: Point) -> None:
        try:
            reading = self._read(attempts=1, delay=0)
        except OfflineError:
            return
        problems = []
        severe = []
        for knob in self.knobs:
            if knob.key not in point:
                continue
            reported = reading.applied.get(knob.report_key)
            if reported is None:
                continue
            target = float(point[knob.key])
            difference = abs(float(reported) - target)
            relative = difference / max(1.0, abs(target))
            if relative > 0.02:
                problems.append(f"{knob.label} set {target:g} but device reports {float(reported):g}")
            limit = {"frequency": 0.25, "coreVoltage": 0.15, "power_target": 0.30}.get(knob.key, 0.30)
            if relative > limit:
                severe.append(f"{knob.label}: wanted {target:g}, got {float(reported):g}")
        for problem in problems:
            log(f"  ! {problem}")
        if severe and not self._verify_checked:
            self._verify_checked = True
            raise SafetyAbort(
                "the firmware is not accepting the settings we send "
                f"({'; '.join(severe)}). Nothing else will be changed."
            )
        if not severe:
            self._verify_checked = True

    def _measure(self) -> List[Reading]:
        gap = max(0.2, self.measure_seconds / max(1, self.samples))
        rows: List[Reading] = []
        for _ in range(self.samples):
            if self._stop_requested():
                raise KeyboardInterrupt
            try:
                rows.append(self.adapter.read())
            except Exception as exc:
                log(f"    ! sample failed: {type(exc).__name__}")
            time.sleep(gap)
        if not rows:
            raise OfflineError("no samples collected")
        return rows

    def _handle_offline(self, point: Point, label: str) -> bool:
        self.offline_points += 1
        log("  waiting for the miner to come back...")
        reading = self._recover()
        if reading is None:
            self.stop_reason = f"device did not come back within {self.recover_wait:.0f}s at {label}"
            self._stopped = True
            self._record_stop(point, "OFFLINE")
            return False
        if self.offline_points > self.max_offline_points:
            self.stop_reason = f"device dropped offline {self.offline_points} times (limit {self.max_offline_points})"
            self._stopped = True
            self._record_stop(point, "OFFLINE")
            return False
        log("  device is back - re-applying the point")
        try:
            self.adapter.apply(point)
            self._wrote = True
        except Exception as exc:
            self.stop_reason = f"could not re-apply {label} after recovery: {exc}"
            self._stopped = True
            self._record_stop(point, "OFFLINE")
            return False
        return True

    # -------------------------------------------------------------------- records
    def _record(self, point: Point, summary: Summary, verdict: str,
                last: Optional[Reading] = None) -> Dict[str, Any]:
        record: Dict[str, Any] = {"point": len(self.results) + 1}
        for key in self.knob_keys:
            record[key] = point.get(key)
        extra = (last.extra if last else {}) or {}
        record["actual_frequency"] = extra.get("actual_frequency")
        record["actual_voltage"] = extra.get("actual_voltage")
        record.update(
            {
                "hashrate_th": round(summary.hashrate_ghs / 1000.0, 3),
                "hashrate_ghs": round(summary.hashrate_ghs, 1),
                "power_w": round(summary.power_w, 1),
                "j_per_th": round(summary.j_per_th, 2) if summary.j_per_th else "",
                "temp_c": round(summary.temp_c, 1) if summary.temp_c is not None else "",
                "vr_temp_c": round(summary.vr_temp_c, 1) if summary.vr_temp_c is not None else "",
                "fan_rpm": int(round(summary.fan_rpm)) if summary.fan_rpm is not None else "",
                "error_pct": round(summary.error_pct, 3) if summary.error_pct is not None else "",
                "verdict": verdict,
            }
        )
        return record

    def _record_stop(self, point: Point, verdict: str) -> None:
        record: Dict[str, Any] = {"point": len(self.results) + 1, "verdict": verdict}
        for key in self.knob_keys:
            record[key] = point.get(key)
        for key in METRIC_FIELDS:
            record[key] = ""
        self.results.append(record)
        self.done.add(point_key(point))
        self._csv_row(record)
        self._write_run_json("running")

    # -------------------------------------------------------------------- restore
    def _restore(self) -> None:
        if not self.original:
            return
        if not self._wrote:
            log("no settings were changed - nothing to restore")
            self.result.restored = True
            return
        log(f"restoring original settings: {self.original}")
        error = ""
        for attempt in range(4):
            try:
                self.adapter.restore(self.original)
                error = ""
                break
            except Exception as exc:
                error = f"{type(exc).__name__}: {exc}"
                log(f"  ! restore attempt {attempt + 1} failed: {error}")
                time.sleep(5)
        if error:
            self.result.restore_error = error
            self.result.restored = False
            log("  !! COULD NOT RESTORE. Set these by hand:")
            log(f"     {self.original}")
            return
        try:
            reading = self._read(attempts=3, delay=3.0)
            confirmed = False
            mismatch: List[str] = []
            if reading is not None:
                for knob in self.knobs:
                    target = self.original.get(knob.key)
                    reported = reading.applied.get(knob.report_key)
                    if target is None or reported is None:
                        continue
                    if abs(float(reported) - float(target)) > max(2.0, abs(float(target)) * 0.02):
                        mismatch.append(
                            f"{knob.label} is {float(reported):g}, expected {float(target):g}"
                        )
                        log(f"  ! verify: {knob.label} is {float(reported):g}, expected {float(target):g}")
                confirmed = not mismatch
        except OfflineError as exc:
            mismatch = [f"could not read the settings back: {exc}"]
            log(f"  ! verify: could not read the settings back: {exc}")
            confirmed = False
        if not confirmed:
            # The write was accepted (or may have been) but the device did not
            # confirm it.  Never report a restore that was not read back.
            self.result.restored = False
            self.result.restore_error = "; ".join(mismatch) or "restore was not confirmed by a read-back"
            log("  !! restore was sent but NOT confirmed. Check the device:")
            log(f"     {self.original}")
            return
        self.result.restored = True
        log("original settings restored")
