"""BraiinsOS / BOS+ adapter (Antminer S17-S21, T19, some Whatsminer).

BraiinsOS does its own frequency/voltage autotuning. The only safe external
knob is a **power target in watts**. So a "sweet spot" here is the watt target
that gives the best J/TH while staying above the hashrate you care about.

Endpoints used (Braiins OS public REST API v1):

    GET  /api/v1/version/                        -> identify
    GET  /api/v1/miner/details                   -> model / bos version
    GET  /api/v1/configuration/constraints       -> min/max/default power target
    GET  /api/v1/performance/efficiency-profile  -> the tuner's own curve points
    GET  /api/v1/miner/stats                     -> hashrate / power / shares
    GET  /api/v1/cooling/state                   -> temperature / fans
    GET  /api/v1/performance/mode                -> original performance mode
    GET  /api/v1/performance/tuner-state         -> current power target
    PUT  /api/v1/performance/power-target        -> {"watt": N}
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional

from .. import fingerprints
from ..http import Http, HttpError, TransportError
from ..model import Capabilities, DeviceInfo, Knob, Reading
from ..util import log, num, num_or_none
from .base import AdapterError, AuthRequired, BaseAdapter, UnsupportedSetting

VERSION_PATH = "/api/v1/version/"
DETAILS_PATH = "/api/v1/miner/details"
CONSTRAINTS_PATH = "/api/v1/configuration/constraints"
PROFILE_PATH = "/api/v1/performance/efficiency-profile"
STATS_PATH = "/api/v1/miner/stats"
COOLING_PATH = "/api/v1/cooling/state"
MODE_PATH = "/api/v1/performance/mode"
TUNER_STATE_PATH = "/api/v1/performance/tuner-state"
POWER_TARGET_PATH = "/api/v1/performance/power-target"


def _realm(headers: Dict[str, str]) -> str:
    for key, value in (headers or {}).items():
        if key.lower() == "www-authenticate":
            return str(value)
    return ""


def probe(http: Http) -> Optional[Dict[str, Any]]:
    """Return evidence when the device answers like BraiinsOS."""
    try:
        data = http.get_json(VERSION_PATH, timeout=5)
        if isinstance(data, dict) and {"major", "minor", "patch"} <= set(data):
            return {"api_braiinsos": data}
    except HttpError as exc:
        if exc.status in (401, 403):
            return {"api_braiinsos_auth": {"status": exc.status, "realm": _realm(exc.headers)}}
        return None
    except (TransportError, ValueError):
        return None
    return None


class BraiinsOSAdapter(BaseAdapter):
    family = "braiinsos"

    def __init__(self, http: Http, ip: str, settings: Optional[Dict[str, Any]] = None,
                 version: Optional[Dict[str, Any]] = None) -> None:
        super().__init__(http, ip, settings)
        self.cfg = (self.settings or {}).get("braiinsos", {}) or {}
        self.version = version or {}
        self._details: Dict[str, Any] = {}
        self._authenticated = False

    # ------------------------------------------------------------------ helpers
    def _get(self, path: str, timeout: float = 8.0) -> Any:
        try:
            return self.http.get_json(path, timeout=timeout)
        except HttpError as exc:
            if exc.status in (401, 403):
                raise AuthRequired(
                    "BraiinsOS needs a login. Re-run with --user root --password <your password>."
                ) from None
            raise AdapterError(f"GET {path} -> HTTP {exc.status}") from None
        except (TransportError, ValueError) as exc:
            raise AdapterError(f"GET {path} failed: {exc}") from None

    def _details_cached(self) -> Dict[str, Any]:
        if not self._details:
            data = self._get(DETAILS_PATH)
            self._details = data if isinstance(data, dict) else {}
        return self._details

    # ---------------------------------------------------------------- identity
    def describe(self) -> DeviceInfo:
        fw = fingerprints.describe(self.family)
        details = self._details_cached()
        identity = details.get("miner_identity") or {}
        name = str(identity.get("name") or identity.get("miner_model") or "unknown")
        version = details.get("bos_version") or self.version or {}
        if isinstance(version, dict) and any(
            version.get(key) is not None for key in ("major", "minor", "patch")
        ):
            try:
                firmware = "v{}.{}.{}".format(
                    int(version.get("major", 0)),
                    int(version.get("minor", 0)),
                    int(version.get("patch", 0)),
                )
            except (TypeError, ValueError):
                firmware = "unknown"
        else:
            firmware = "unknown"

        device = DeviceInfo(
            ip=self.ip,
            family=self.family,
            family_label=fw.label,
            firmware=firmware,
            # Only reported values are used; an unknown manufacturer or board
            # revision keeps the device read-only under the support policy.
            manufacturer=str(
                identity.get("manufacturer")
                or identity.get("vendor")
                or details.get("manufacturer")
                or "unknown"
            ),
            model=name,
            hardware_revision=str(
                identity.get("hardware_revision")
                or details.get("platform")
                or "unknown"
            ),
            asic="unknown",
            coin="Bitcoin",
            algorithm="SHA-256",
            open_source=fw.open_source,
            license=fw.license,
            source_url=fw.source_url,
            writable=True,
        )
        device.evidence.append(f"GET {VERSION_PATH} -> BraiinsOS API {firmware}")
        if details:
            device.evidence.append(f"GET {DETAILS_PATH} -> {name}, platform {details.get('platform')}")
        device.notes.append("BraiinsOS autotunes frequency/voltage; the sweep knobs are power targets in watts.")
        if details.get("psu_info"):
            device.notes.append(f"PSU: {details.get('psu_info')}")
        return device

    # ------------------------------------------------------------- capabilities
    def capabilities(self) -> Capabilities:
        fw = fingerprints.describe(self.family)
        caps = Capabilities(hash_unit="TH/s")

        constraints = self._get(CONSTRAINTS_PATH) or {}
        tuner = (constraints.get("tuner_constraints") or {}) if isinstance(constraints, dict) else {}
        power_constraints = (tuner.get("power_target") or {}) if isinstance(tuner, dict) else {}

        declared_min = num_or_none(((power_constraints.get("min") or {}) or {}).get("watt"))
        declared_max = num_or_none(((power_constraints.get("max") or {}) or {}).get("watt"))
        declared_default = num_or_none(((power_constraints.get("default") or {}) or {}).get("watt"))

        if declared_min is None or declared_max is None or declared_max <= declared_min:
            caps.refusal_reasons.append(
                "the firmware does not declare a valid power-target range (min/max), "
                "so a safe operating range cannot be established."
            )
            caps.notes.append("No power target can be established; the device is read-only.")
            self._power_bounds = None
            return caps

        caps.evidence.append(
            f"firmware declared power target range {declared_min:.0f}-{declared_max:.0f} W "
            f"(default {declared_default or 'n/a'})"
        )

        profile = self._get(PROFILE_PATH) or {}
        points = profile.get("points") if isinstance(profile, dict) else None
        watts: List[float] = []
        if isinstance(points, list):
            for point in points:
                if not isinstance(point, dict):
                    continue
                value = num_or_none(((point.get("power_target") or {}) or {}).get("watt"))
                if value is not None and value > 0:
                    watts.append(value)
        watts = sorted(set(watts))
        if watts:
            caps.evidence.append(f"efficiency profile contains {len(watts)} tuned power points")

        # Keep only targets the firmware itself declares as valid.
        watts = [value for value in watts if declared_min <= value <= declared_max]
        if len(watts) < 2:
            declared_step = num_or_none(((power_constraints.get("step") or {}) or {}).get("watt"))
            step = declared_step if declared_step and declared_step > 0 else (declared_max - declared_min) / 9.0
            generated: List[float] = []
            value = declared_min
            guard = 0
            while value <= declared_max + 1e-9 and guard < 64:
                generated.append(round(value, 6))
                value += step
                guard += 1
            if declared_max not in generated:
                generated.append(declared_max)
            watts = sorted({value for value in generated if declared_min <= value <= declared_max})
            caps.notes.append(
                "The tuner has no efficiency profile yet; power targets were generated "
                "inside the firmware's own declared min/max range."
            )

        floor = num(self.cfg.get("power_floor_w"), 0)
        ceiling = num(self.cfg.get("power_ceiling_w"), declared_max)
        clipped = [w for w in watts if floor <= w <= ceiling]
        if len(clipped) != len(watts):
            caps.notes.append(f"Power targets clipped to the tool window {floor:.0f}-{ceiling:.0f} W.")
        watts = clipped
        if len(watts) < 2:
            caps.refusal_reasons.append(
                "no firmware-declared power targets fit the tool's safe power window, "
                "so a sweep cannot be planned."
            )
            self._power_bounds = None
            return caps

        limit = int(num(self.cfg.get("max_power_points"), 10))
        if limit and len(watts) > limit:
            step = (len(watts) - 1) / (limit - 1)
            watts = sorted({watts[round(i * step)] for i in range(limit)})

        # Deliberately no max_power_w guard here: on a power-target device the
        # measured draw is *supposed* to equal the target, so a cap based on the
        # same number would trip on every point.
        caps.knobs = [
            Knob(
                "power_target",
                "Power target",
                "W",
                watts,
                minimum=declared_min,
                maximum=declared_max,
                default=declared_default,
                step=num(self.cfg.get("power_step_w"), 20) or 20,
            )
        ]
        self._power_bounds = (watts[0], watts[-1])
        caps.notes.append(f"Firmware: {fw.label} ({fw.license}) - {fw.tuning}.")
        return caps

    # ---------------------------------------------------------------- telemetry
    @staticmethod
    def _hashrate_ghs(stats: Dict[str, Any]) -> float:
        miner_stats = stats.get("miner_stats") or {}
        real = miner_stats.get("real_hashrate") or {}
        for key in ("last_1m", "last_5m", "last_15m", "last_30m", "last_1h", "last_15s", "last_5s"):
            value = num_or_none(((real.get(key) or {}) or {}).get("gigahash_per_second"))
            if value is not None:
                return value
        nominal = num_or_none(((miner_stats.get("nominal_hashrate") or {}) or {}).get("gigahash_per_second"))
        return nominal or 0.0

    def _current_power_target(self) -> Optional[float]:
        state = self._get(TUNER_STATE_PATH) or {}
        mode_state = (state.get("mode_state") or {}) if isinstance(state, dict) else {}
        target_state = mode_state.get("powertargetmodestate") or {}
        return num_or_none(((target_state.get("current_target") or {}) or {}).get("watt"))

    def read(self) -> Reading:
        stats = self._get(STATS_PATH) or {}
        power_stats = stats.get("power_stats") or {}
        pool_stats = stats.get("pool_stats") or {}

        hashrate_ghs = self._hashrate_ghs(stats)
        power_w = num(((power_stats.get("approximated_consumption") or {}) or {}).get("watt"))
        error_ghs = num(((stats.get("miner_stats") or {}).get("error_hashrate") or {}).get("megahash_per_second")) / 1000.0
        error_pct = (error_ghs / hashrate_ghs * 100.0) if hashrate_ghs > 0 and error_ghs >= 0 else None

        temp_c = None
        fan_rpm = None
        try:
            cooling = self._get(COOLING_PATH) or {}
            highest = cooling.get("highest_temperature") or {}
            temp_c = num_or_none(((highest.get("temperature") or {}) or {}).get("degree_c"))
            fans = cooling.get("fans") or []
            if fans:
                fan_rpm = num_or_none(fans[0].get("rpm"))
        except AdapterError:
            pass

        try:
            target = self._current_power_target()
        except AdapterError:
            target = None

        return Reading(
            hashrate_ghs=hashrate_ghs,
            power_w=power_w,
            temp_c=temp_c,
            vr_temp_c=None,
            error_pct=error_pct,
            fan_rpm=fan_rpm,
            shares_accepted=num_or_none(pool_stats.get("accepted_shares")),
            shares_rejected=num_or_none(pool_stats.get("rejected_shares")),
            applied={"power_target": target},
            extra={"efficiency_from_firmware": num_or_none(
                ((power_stats.get("efficiency") or {}) or {}).get("joule_per_terahash"))},
        )

    # ------------------------------------------------------------------- writes
    def snapshot(self) -> Dict[str, Any]:
        mode = self._get(MODE_PATH) or {}
        target = None
        try:
            target = self._current_power_target()
        except AdapterError:
            target = None
        return {"mode": mode, "power_target": target}

    def apply(self, point: Dict[str, float]) -> None:
        watt = point.get("power_target")
        if watt is None:
            raise AdapterError("no power_target in this point")
        bounds = getattr(self, "_power_bounds", None)
        if bounds is None:
            caps = self.capabilities()
            if caps.refusal_reasons:
                raise UnsupportedSetting("; ".join(caps.refusal_reasons))
            bounds = getattr(self, "_power_bounds", None)
        if not bounds:
            raise UnsupportedSetting(
                "the firmware did not declare a usable power-target range; refusing to write."
            )
        low, high = bounds
        value = float(watt)
        if value < low - 1e-9 or value > high + 1e-9:
            raise UnsupportedSetting(
                f"refusing power target {value:g} W: outside the validated "
                f"{low:.0f}-{high:.0f} W range."
            )
        try:
            self.http.put_json(POWER_TARGET_PATH, {"watt": int(round(value))}, timeout=15)
        except HttpError as exc:
            if exc.status in (401, 403):
                raise AuthRequired("BraiinsOS rejected the write (auth)") from None
            raise AdapterError(f"power target write failed: HTTP {exc.status} {exc.body[:120]}") from None
        except TransportError as exc:
            raise AdapterError(f"power target write failed: {exc}") from None

    def restore(self, snapshot: Dict[str, Any]) -> None:
        watt = snapshot.get("power_target")
        if watt is not None:
            self.http.put_json(POWER_TARGET_PATH, {"watt": int(round(float(watt)))}, timeout=15)
            log(f"  restore sent: power target {int(round(float(watt)))} W")
        mode = snapshot.get("mode") or {}
        if isinstance(mode, dict) and mode:
            # Put the original mode back last: it may be hashrate-target mode.
            try:
                self.http.put_json(MODE_PATH, mode, timeout=15)
            except HttpError as exc:
                log(f"  ! could not restore performance mode: HTTP {exc.status}")

    def preflight(self) -> List[str]:
        warnings: List[str] = []
        try:
            details = self._details_cached()
        except AdapterError as exc:
            return [str(exc)]
        if num(details.get("bosminer_uptime_s")) <= 0:
            warnings.append("bosminer is not running (uptime 0) - start mining before sweeping")
        try:
            reading = self.read()
        except AdapterError as exc:
            return warnings + [str(exc)]
        if reading.hashrate_ghs <= 0:
            warnings.append("hashrate is 0 - no pool work, so efficiency cannot be measured")
        if reading.power_w <= 0:
            warnings.append("power draw is 0 - the PSU/telemetry may be unavailable")
        return warnings

    def preflight_blockers(self) -> List[str]:
        """Hard reasons the first write must not happen."""
        blockers: List[str] = []
        try:
            details = self._details_cached()
        except AdapterError as exc:
            return [f"cannot read device details before the first write: {exc}"]
        if num(details.get("bosminer_uptime_s")) <= 0:
            blockers.append("bosminer is not running (uptime 0); refusing to test.")
        try:
            reading = self.read()
        except AdapterError as exc:
            return blockers + [f"cannot read safety telemetry before the first write: {exc}"]
        if reading.temp_c is None:
            blockers.append(
                "cooling temperature is not reported; refusing to test until safety telemetry is available."
            )
        if reading.power_w is None or reading.power_w <= 0:
            blockers.append("power draw is not reported or is 0; refusing to test.")
        if reading.hashrate_ghs is None or reading.hashrate_ghs <= 0:
            blockers.append("hashrate is 0 or not reported; refusing to test.")
        return blockers
