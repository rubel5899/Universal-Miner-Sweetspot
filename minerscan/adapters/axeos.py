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
            # Only values the firmware actually reports are used.  Nothing is
            # inferred from a model name or a similar board.
            manufacturer=str(
                info.get("manufacturer") or self.asic.get("manufacturer") or "unknown"
            ),
            model=str(
                self.asic.get("deviceModel")
                or info.get("deviceModel")
                or "unknown"
            ),
            hardware_revision=str(
                info.get("boardVersion") or self.asic.get("boardVersion") or "unknown"
            ),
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
                "the device is treated as read-only because no safe range can be established."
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

        # An explicit firmware lock is final: never override it, never sweep it.
        if "overclockEnabled" in info and num(info.get("overclockEnabled"), 1) == 0:
            caps.refusal_reasons.append(
                "the firmware reports overclockEnabled = 0; overclocking and all "
                "frequency/voltage sweeps are refused."
            )
            caps.notes.append("Firmware overclocking is disabled; the device is read-only.")
            self._allowed = {}
            return caps

        declared_freqs = _clean_values(self.asic.get("frequencyOptions"))
        declared_volts = _clean_values(self.asic.get("voltageOptions"))
        abs_min_v = num_or_none(self.asic.get("absMinVoltage"))
        abs_max_v = num_or_none(self.asic.get("absMaxVoltage"))
        abs_min_f = num_or_none(self.asic.get("absMinFrequency"))
        abs_max_f = num_or_none(self.asic.get("absMaxFrequency"))

        def _strict(declared: List[float], label: str, unit: str,
                    floor: float, ceiling: float,
                    abs_min: Optional[float], abs_max: Optional[float]) -> List[float]:
            """Declared firmware options strictly inside every declared bound.

            Never falls back to a config list and never invents a value.  If the
            firmware cannot say what is valid, nothing can be swept.
            """
            if not declared:
                caps.refusal_reasons.append(
                    f"the firmware does not declare any {label} options, so a safe "
                    "operating range cannot be established."
                )
                return []
            inside = [
                value for value in declared
                if floor <= value <= ceiling
                and (abs_min is None or value >= abs_min)
                and (abs_max is None or value <= abs_max)
            ]
            if not inside:
                caps.refusal_reasons.append(
                    f"none of the firmware-declared {label} values fit the safe "
                    f"{floor:.0f}-{ceiling:.0f} {unit} window; refusing to invent values."
                )
                return []
            caps.evidence.append(
                f"firmware declared {len(declared)} {label} option(s); "
                f"{len(inside)} inside the safe window "
                f"({inside[0]:.0f}-{inside[-1]:.0f} {unit})"
            )
            dropped = len(declared) - len(inside)
            if dropped:
                caps.notes.append(
                    f"Dropped {dropped} firmware-declared {label} value(s) outside the "
                    "safe window or the firmware's absolute bounds."
                )
            return inside

        freqs = _strict(declared_freqs, "frequency", "MHz", freq_floor, freq_ceil,
                        abs_min_f, abs_max_f)
        volts = _strict(declared_volts, "core voltage", "mV", volt_floor, volt_ceil,
                        abs_min_v, abs_max_v)

        if declared_freqs and declared_freqs[0] > freq_floor:
            caps.notes.append(
                f"The configured {freq_floor:.0f} MHz floor is below this board's "
                f"lowest declared frequency ({declared_freqs[0]:.0f} MHz); the sweep "
                "starts at the board minimum."
            )
        if declared_volts and declared_volts[0] > volt_floor:
            detail = f"lowest declared core voltage ({declared_volts[0]:.0f} mV)"
            if abs_min_v is not None:
                detail += f", absolute minimum {abs_min_v:.0f} mV"
            caps.notes.append(
                f"The configured {volt_floor:.0f} mV floor is below this board's "
                f"{detail}; the sweep starts at the board minimum."
            )

        freqs = _sample(freqs, int(num(self.cfg.get("max_frequency_points"), 8)))
        volts = _sample(volts, int(num(self.cfg.get("max_voltage_points"), 6)))

        default_freq = num_or_none(self.asic.get("defaultFrequency")) or num_or_none(info.get("frequency"))
        default_volt = num_or_none(self.asic.get("defaultVoltage")) or num_or_none(info.get("coreVoltage"))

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
        self._allowed = {
            "frequency": set(freqs),
            "coreVoltage": set(volts),
        }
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

        info = self.info or {}
        if "overclockEnabled" in info and num(info.get("overclockEnabled"), 1) == 0:
            raise UnsupportedSetting(
                "the firmware reports overclockEnabled = 0; refusing every write."
            )

        allowed = getattr(self, "_allowed", None)
        if not allowed:
            caps = self.capabilities()
            if caps.refusal_reasons:
                raise UnsupportedSetting("; ".join(caps.refusal_reasons))
            allowed = getattr(self, "_allowed", {}) or {}

        payload: Dict[str, Any] = {}
        for key in ("frequency", "coreVoltage"):
            if key in point and point[key] is not None:
                value = float(point[key])
                permitted = allowed.get(key) or set()
                if value not in permitted:
                    raise UnsupportedSetting(
                        f"refusing {key}={value:g}: it is not one of the firmware-declared "
                        "values inside the safe window."
                    )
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

    def preflight_blockers(self) -> List[str]:
        """Hard reasons the first write must not happen.

        Every required safety signal must be present before the tool touches
        the device.  Missing telemetry is a refusal, never a warning.
        """
        try:
            info = self._refresh()
        except AdapterError as exc:
            return [f"cannot read safety telemetry before the first write: {exc}"]

        blockers: List[str] = []
        if "overclockEnabled" in info and num(info.get("overclockEnabled"), 1) == 0:
            blockers.append(
                "the firmware reports overclockEnabled = 0; overclocking is refused."
            )
        required = {
            "temp": "ASIC temperature",
            "power": "power draw",
            "hashRate": "hashrate",
            "maxPower": "the firmware's maximum power",
            "frequency": "the current frequency",
            "coreVoltage": "the current core voltage",
        }
        for key, label in required.items():
            if info.get(key) in (None, ""):
                blockers.append(
                    f"{label} is not reported; refusing to test until safety telemetry is available."
                )
            elif key != "maxPower" and num_or_none(info.get(key)) is None:
                blockers.append(f"{label} is not a usable number; refusing to test.")
        temp = num_or_none(info.get("temp"))
        if temp is not None and temp <= 0:
            blockers.append("ASIC temperature is not a usable reading; refusing to test.")
        if num(info.get("overheat_mode")) == 1:
            blockers.append("device reports overheat_mode = 1")
        if info.get("power_fault"):
            blockers.append(f"power fault reported: {info.get('power_fault')}")
        if info.get("hardware_fault"):
            blockers.append(f"hardware fault reported: {info.get('hardware_fault')}")
        return blockers
