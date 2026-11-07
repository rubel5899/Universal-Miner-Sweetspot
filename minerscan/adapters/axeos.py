"""AxeOS / ESP-Miner adapter (Bitaxe, NerdQAxe, NerdOctaxe, Lucky, forks).

The whole point of this adapter is that it asks the firmware what it supports
instead of hard-coding a range:

    GET /api/system/asic
    {
      "ASICModel": "BM1370",
      "deviceModel": "gamma",
      "defaultFrequency": 525,
      "frequencyOptions": [400, 425, ... 1000],
      "defaultVoltage": 1150,
      "voltageOptions": [1000, 1100, ... 1400]
    }

Those arrays are the firmware's own allowed settings, so the generated sweep
plan is valid for that exact board and firmware version.
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional

from .. import fingerprints
from ..http import Http, HttpError, TransportError
from ..model import Capabilities, DeviceInfo, Knob, Reading
from ..settings import axeos_limits, floor_violation
from ..util import log, num, num_or_none
from .base import AdapterError, AuthRequired, BaseAdapter, UnsupportedSetting

INFO_PATH = "/api/system/info"
ASIC_PATH = "/api/system/asic"
WRITE_PATH = "/api/system"

MINER_KEYS = {"hashRate", "ASICModel", "frequency", "coreVoltage", "power", "version"}


def probe(http: Http) -> Optional[Dict[str, Any]]:
    """Return the /api/system/info payload when this looks like AxeOS."""
    try:
        data = http.get_json(INFO_PATH, timeout=6)
    except HttpError as exc:
        if exc.status in (401, 403):
            raise AuthRequired("AxeOS API answered with an auth challenge") from None
        return None
    except (TransportError, ValueError):
        return None
    if not isinstance(data, dict):
        return None
    if len(MINER_KEYS & set(data)) < 3:
        return None
    return data


def _clean_values(raw: Any) -> List[float]:
    values: List[float] = []
    if not isinstance(raw, (list, tuple)):
        return values
    for item in raw:
        value = num_or_none(item)
        if value is not None and value > 0:
            values.append(value)
    return sorted(set(values))


def _firmware_step(values: List[float], fallback: List[float]) -> Optional[float]:
    """The step the firmware itself uses between consecutive options.

    The most common gap wins; ties go to the smallest gap.  When the firmware
    only declares one value, the finest gap of the config fallback list is used
    so an upward extension still has a defensible size.
    """
    ordered = sorted(set(values))
    gaps = [round(b - a, 6) for a, b in zip(ordered, ordered[1:]) if b > a]
    if not gaps:
        ordered = sorted(set(fallback))
        gaps = [round(b - a, 6) for a, b in zip(ordered, ordered[1:]) if b > a]
    if not gaps:
        return None
    counts: Dict[float, int] = {}
    for gap in gaps:
        counts[gap] = counts.get(gap, 0) + 1
    best = max(counts.values())
    return min(gap for gap, count in counts.items() if count == best)


def _sample(values: List[float], limit: int) -> List[float]:
    """Evenly reduce a list to `limit` entries, always keeping both ends."""
    if limit <= 0 or len(values) <= limit:
        return list(values)
    if limit == 1:
        return [values[0]]
    step = (len(values) - 1) / (limit - 1)
    picked = {values[round(index * step)] for index in range(limit)}
    return sorted(picked)


class AxeOSAdapter(BaseAdapter):
    family = "axeos"

    def __init__(self, http: Http, ip: str, info: Dict[str, Any], asic: Optional[Dict[str, Any]] = None,
                 settings: Optional[Dict[str, Any]] = None) -> None:
        super().__init__(http, ip, settings)
        self.info = info or {}
        self.asic = asic if asic is not None else self._fetch_asic()
        self.cfg = (self.settings or {}).get("axeos", {}) or {}

    # ------------------------------------------------------------------ helpers
    def _fetch_asic(self) -> Dict[str, Any]:
        try:
            data = self.http.get_json(ASIC_PATH, timeout=6)
            return data if isinstance(data, dict) else {}
        except (HttpError, TransportError, ValueError):
            return {}

    def _refresh(self) -> Dict[str, Any]:
        try:
            data = self.http.get_json(INFO_PATH, timeout=6)
        except HttpError as exc:
            if exc.status in (401, 403):
                raise AuthRequired("AxeOS API wants credentials") from None
            raise AdapterError(f"AxeOS API error {exc.status}") from None
        except (TransportError, ValueError) as exc:
            raise AdapterError(f"cannot read {self.ip}: {exc}") from None
        if not isinstance(data, dict):
            raise AdapterError("AxeOS returned a non-JSON reply")
        self.info = data
        return data

    # ---------------------------------------------------------------- identity
    def describe(self) -> DeviceInfo:
        fw = fingerprints.describe(self.family)
        info = self.info or {}
        asic_model = str(self.asic.get("ASICModel") or info.get("ASICModel") or "unknown")
        coin, algorithm = fingerprints.algo_for_asic(asic_model)
        firmware = str(info.get("axeOSVersion") or info.get("version") or "unknown")
        device = DeviceInfo(
            ip=self.ip,
            family=self.family,
            family_label=fw.label,
            firmware=firmware,
            model=str(self.asic.get("deviceModel") or "unknown"),
            asic=asic_model,
            coin=coin,
            algorithm=algorithm,
            open_source=fw.open_source,
            license=fw.license,
            source_url=fw.source_url,
            writable=True,
        )
        device.evidence.append(f"GET {INFO_PATH} -> AxeOS JSON (ASICModel={asic_model})")
        if self.asic.get("frequencyOptions"):
            device.evidence.append(f"GET {ASIC_PATH} -> declared frequency/voltage options")
        else:
            device.notes.append(
                "This firmware does not declare frequencyOptions/voltageOptions; "
                "the sweep plan falls back to config.json values."
            )
        if num(info.get("overclockEnabled"), 1) == 0:
            device.notes.append(
                "overclockEnabled = 0 in the firmware; this build still applies the "
                "frequency/voltage it is sent, and the sweep verifies every write."
            )
        return device

    # ------------------------------------------------------------- capabilities
    def capabilities(self) -> Capabilities:
        info = self.info or {}
        fw = fingerprints.describe(self.family)
        caps = Capabilities()

        limits = axeos_limits(self.settings)
        freq_floor = limits["frequency_floor"]
        freq_ceil = limits["frequency_ceiling"]
        volt_floor = limits["voltage_floor"]
        volt_ceil = limits["voltage_ceiling"]

        declared_freqs = _clean_values(self.asic.get("frequencyOptions"))
        declared_volts = _clean_values(self.asic.get("voltageOptions"))

        if declared_freqs:
            caps.evidence.append(
                f"firmware declared {len(declared_freqs)} frequencies "
                f"({declared_freqs[0]:.0f}-{declared_freqs[-1]:.0f} MHz)"
            )
        if declared_volts:
            caps.evidence.append(
                f"firmware declared {len(declared_volts)} core voltages "
                f"({declared_volts[0]:.0f}-{declared_volts[-1]:.0f} mV)"
            )

        def _candidates(declared: List[float], fallback_raw: Any, floor: float, ceiling: float,
                        label: str, unit: str) -> List[float]:
            """Firmware options inside the tool window, else the config fallback.

            The configured floor and ceiling are hard limits for this tool:
            a declared value outside them is dropped, so a sweep never leaves
            the window even when the firmware would allow it.
            """
            values = list(declared)
            if not values:
                values = _clean_values(fallback_raw)
                caps.notes.append(
                    f"No declared {label}s; using the config fallback list."
                )
            inside = [value for value in values if floor <= value <= ceiling]
            if not inside:
                inside = [value for value in _clean_values(
                    self.cfg.get("frequency_fallback" if label == "frequency" else "voltage_fallback", [])
                ) if floor <= value <= ceiling]
                if inside:
                    caps.notes.append(
                        f"All {len(values)} firmware-declared {label} values "
                        f"({values[0]:.0f}-{values[-1]:.0f} {unit}) are outside the tool's "
                        f"{floor:.0f}-{ceiling:.0f} {unit} window; using the config fallback "
                        f"list ({inside[0]:.0f}-{inside[-1]:.0f} {unit})."
                    )
            elif len(inside) != len(values):
                below = sum(1 for value in values if value < floor)
                above = sum(1 for value in values if value > ceiling)
                parts = []
                if below:
                    parts.append(f"{below} below the {floor:.0f} {unit} floor")
                if above:
                    parts.append(f"{above} above the {ceiling:.0f} {unit} ceiling")
                caps.notes.append(
                    f"Dropped {len(values) - len(inside)} firmware-declared {label} value(s) "
                    f"({', '.join(parts)})."
                )
            # Firmware that stops advertising below the configured ceiling (the
            # Bitaxe Gammas stop at 625-690 MHz / 1250 mV) still accepts higher
            # values - one is already running above its own list.  Fill the grid
            # up to the ceiling with the firmware's own step, never downward,
            # and never below the board's lowest declared value.
            if inside and declared and declared[-1] < ceiling:
                step = _firmware_step(declared, _clean_values(
                    self.cfg.get(
                        "frequency_fallback" if label == "frequency" else "voltage_fallback", []
                    )
                ))
                if step and step > 0:
                    grown = set(inside)
                    generated: List[float] = []
                    value = inside[0]
                    guard = 0
                    while value <= ceiling and guard < 400:
                        point = round(value, 6)
                        if point <= ceiling and point not in grown:
                            grown.add(point)
                            generated.append(point)
                        value += step
                        guard += 1
                    if ceiling not in grown:
                        grown.add(ceiling)
                        generated.append(ceiling)
                    inside = sorted(grown)
                    if generated:
                        caps.notes.append(
                            f"Extended the {label} grid from the firmware's declared top "
                            f"({declared[-1]:.0f} {unit}) to the {ceiling:.0f} {unit} "
                            f"ceiling in {step:g} {unit} steps: {len(generated)} generated "
                            "value(s). Each write is verified and the run stops if the "
                            "firmware ignores one."
                        )
            return inside

        freqs = _candidates(
            declared_freqs, self.cfg.get("frequency_fallback", []),
            freq_floor, freq_ceil, "frequency", "MHz",
        )
        volts = _candidates(
            declared_volts, self.cfg.get("voltage_fallback", []),
            volt_floor, volt_ceil, "core voltage", "mV",
        )
        # Make the hardware floor explicit: the configured window may reach
        # lower than this board can actually go, and the plan must not pretend
        # otherwise.  The sweep still starts at the board's lowest valid option.
        if declared_freqs and declared_freqs[0] > freq_floor:
            caps.notes.append(
                f"The configured {freq_floor:.0f} MHz floor is below this board's "
                f"lowest declared frequency ({declared_freqs[0]:.0f} MHz); the sweep "
                "starts at the board minimum."
            )
        if declared_volts and declared_volts[0] > volt_floor:
            abs_min = num_or_none(self.asic.get("absMinVoltage"))
            detail = f"lowest declared core voltage ({declared_volts[0]:.0f} mV)"
            if abs_min is not None:
                detail += f", absolute minimum {abs_min:.0f} mV"
            caps.notes.append(
                f"The configured {volt_floor:.0f} mV floor is below this board's "
                f"{detail}; the sweep starts at the board minimum."
            )
        if not freqs:
            caps.notes.append("No frequency value is at or above the safety floor - nothing can be swept.")
        if not volts:
            caps.notes.append("No voltage value is at or above the safety floor - nothing can be swept.")

        freqs = _sample(freqs, int(num(self.cfg.get("max_frequency_points"), 12)))
        volts = _sample(volts, int(num(self.cfg.get("max_voltage_points"), 8)))

        default_freq = num_or_none(self.asic.get("defaultFrequency")) or num_or_none(info.get("frequency"))
        default_volt = num_or_none(self.asic.get("defaultVoltage")) or num_or_none(info.get("coreVoltage"))

        # minimum/maximum describe the window this tool will actually visit:
        # firmware options clipped to the configured floor and ceiling.  The
        # live setting is checked against this window, so a stock point below
        # 500 MHz is reported as below the safety minimum instead of "outside
        # the firmware".
        caps.knobs = [
            Knob(
                "frequency", "Frequency", "MHz", freqs,
                minimum=freqs[0] if freqs else None,
                maximum=freqs[-1] if freqs else None,
                default=default_freq,
            ),
            Knob(
                "coreVoltage", "Core voltage", "mV", volts,
                minimum=volts[0] if volts else None,
                maximum=volts[-1] if volts else None,
                default=default_volt,
            ),
        ]
        caps.max_power_w = num_or_none(info.get("maxPower"))
        caps.notes.append(
            f"Hard safety window: frequency {freq_floor:.0f}-{freq_ceil:.0f} MHz, "
            f"core voltage {volt_floor:.0f}-{volt_ceil:.0f} mV."
        )
        caps.notes.append(f"Firmware: {fw.label} ({fw.license}) - {fw.tuning}.")
        return caps

    # ---------------------------------------------------------------- telemetry
    def read(self) -> Reading:
        info = self._refresh()

        def has(*names: str) -> bool:
            return any(name in info and info[name] not in (None, "") for name in names)

        present = {
            "hashrate": has("hashRate"),
            "power": has("power"),
            "temp": has("temp"),
            "vr_temp": has("vrTemp"),
            "error": has("errorPercentage"),
            "fan": has("fanrpm"),
            "accepted": has("sharesAccepted"),
            "rejected": has("sharesRejected"),
            "frequency": has("frequency"),
            "voltage": has("coreVoltage"),
            "actual_frequency": has("actualFrequency"),
            "actual_voltage": has("coreVoltageActual"),
            "expected_hashrate": has("expectedHashrate"),
            "fan_pct": has("fanspeed"),
            "max_power": has("maxPower"),
            "hashrate_1m": has("hashRate_1m"),
            "hashrate_10m": has("hashRate_10m"),
            "hashrate_1h": has("hashRate_1h"),
            "hashrate_1d": has("hashRate_1d"),
            "fan_rpm2": has("fanrpm2"),
            "fan_pct2": has("fanspeed2"),
            "pool_ping": has("lastpingrtt"),
            "best_diff": has("bestDiff"),
            "best_session_diff": has("bestSessionDiff"),
            "pool_difficulty": has("poolDifficulty"),
        }
        return Reading(
            hashrate_ghs=num(info.get("hashRate")),
            power_w=num(info.get("power")),
            temp_c=num_or_none(info.get("temp")),
            vr_temp_c=num_or_none(info.get("vrTemp")),
            error_pct=num_or_none(info.get("errorPercentage")),
            fan_rpm=num_or_none(info.get("fanrpm")),
            shares_accepted=num_or_none(info.get("sharesAccepted")),
            shares_rejected=num_or_none(info.get("sharesRejected")),
            applied={
                "frequency": num_or_none(info.get("frequency")),
                "coreVoltage": num_or_none(info.get("coreVoltage")),
            },
            extra={
                "actual_frequency": num_or_none(info.get("actualFrequency")),
                "actual_voltage": num_or_none(info.get("coreVoltageActual")),
                "expected_hashrate": num_or_none(info.get("expectedHashrate")),
                "hashrate_1m": num_or_none(info.get("hashRate_1m")),
                "hashrate_10m": num_or_none(info.get("hashRate_10m")),
                "hashrate_1h": num_or_none(info.get("hashRate_1h")),
                "hashrate_1d": num_or_none(info.get("hashRate_1d")),
                "fan_rpm2": num_or_none(info.get("fanrpm2")),
                "fan_pct": num_or_none(info.get("fanspeed")),
                "fan_pct2": num_or_none(info.get("fanspeed2")),
                "pool_ping_ms": num_or_none(info.get("lastpingrtt")),
                "best_session_diff": num_or_none(info.get("bestSessionDiff")),
                "pool_difficulty": num_or_none(info.get("poolDifficulty")),
                "max_power": num_or_none(info.get("maxPower")),
                "input_voltage_mv": num_or_none(info.get("voltage")),
                "input_current_ma": num_or_none(info.get("current")),
                "overheat_mode": info.get("overheat_mode"),
                "power_fault": info.get("power_fault"),
                "hardware_fault": info.get("hardware_fault"),
                "overclock_enabled": info.get("overclockEnabled"),
                "uptime_seconds": num_or_none(info.get("uptimeSeconds")),
                "wifi_rssi": num_or_none(
                    info.get("wifiRSSI") if info.get("wifiRSSI") is not None
                    else info.get("wifiRssi")
                ),
                "asic_model": info.get("ASICModel"),
                "board_version": info.get("boardVersion"),
                "firmware_version": info.get("version") or info.get("axeOSVersion"),
                "best_diff": num_or_none(info.get("bestDiff")),
            },
            present=present,
            source=INFO_PATH,
        )

    def telemetry_source(self) -> Dict[str, Any]:
        port = int(self.http.port or 80)
        base = (self.http.base or f"http://{self.ip}").rstrip("/")
        return {
            "family": self.family,
            "read_url": base + INFO_PATH,
            "read_path": INFO_PATH,
            "log_supported": True,
            "log_url": f"ws://{self.ip}:{port}/api/ws",
            "log_path": "/api/ws",
            "log_port": port,
            "log_note": (
                "ESP-Miner pushes its live firmware log over /api/ws; "
                "/api/system/logs is only the full log-file download."
            ),
        }

    # ------------------------------------------------------------------- writes
    def snapshot(self) -> Dict[str, Any]:
        info = self._refresh()
        freq = num_or_none(info.get("frequency"))
        volt = num_or_none(info.get("coreVoltage"))
        if freq is None or volt is None:
            raise AdapterError("could not read the current frequency/voltage - refusing to change anything")
        return {
            "frequency": freq,
            "coreVoltage": volt,
            "overclockEnabled": info.get("overclockEnabled"),
            "version": info.get("version") or info.get("axeOSVersion"),
        }

    def apply(self, point: Dict[str, float]) -> None:
        problem = floor_violation(point, self.settings)
        if problem:
            raise UnsupportedSetting(f"refusing unsafe point: {problem}")
        payload: Dict[str, Any] = {}
        for key in ("frequency", "coreVoltage"):
            if key in point and point[key] is not None:
                value = float(point[key])
                payload[key] = int(value) if value.is_integer() else value
        if not payload:
            raise AdapterError("nothing to apply for this point")
        try:
            self.http.patch_json(WRITE_PATH, payload, timeout=15)
        except HttpError as exc:
            if exc.status in (401, 403):
                raise AuthRequired("AxeOS rejected the write (auth)") from None
            if exc.status == 400:
                raise UnsupportedSetting(
                    f"firmware rejected {payload} (HTTP 400: {exc.body[:120]})"
                ) from None
            raise AdapterError(f"write failed: HTTP {exc.status}") from None
        except TransportError as exc:
            raise AdapterError(f"write failed: {exc}") from None

    def restore(self, snapshot: Dict[str, Any]) -> None:
        payload = {}
        if snapshot.get("frequency") is not None:
            value = float(snapshot["frequency"])
            payload["frequency"] = int(value) if value.is_integer() else value
        if snapshot.get("coreVoltage") is not None:
            payload["coreVoltage"] = int(float(snapshot["coreVoltage"]))
        if not payload:
            raise AdapterError("no original settings to restore")
        self.http.patch_json(WRITE_PATH, payload, timeout=15)
        log(f"  restore sent: {payload}")

    def preflight(self) -> List[str]:
        warnings: List[str] = []
        try:
            info = self._refresh()
        except AdapterError as exc:
            return [str(exc)]
        if num(info.get("overheat_mode")) == 1:
            warnings.append("device reports overheat_mode = 1")
        if info.get("power_fault"):
            warnings.append(f"power fault reported: {info.get('power_fault')}")
        if info.get("hardware_fault"):
            warnings.append(f"hardware fault reported: {info.get('hardware_fault')}")
        if num(info.get("hashRate")) <= 0:
            warnings.append("hashrate is 0 - the miner has no pool work, so efficiency cannot be measured")
        return warnings
