"""Configuration defaults and loading."""

from __future__ import annotations

import copy
import json
import os
from typing import Any, Dict

# Hard safety minimums.  config.json can raise the floors but never lower
# them: the adapter refuses to write below these values and the measurement
# engine refuses to plan a point below them, whatever the firmware declares.
# The requested sweep window is 525-1000 MHz and 1100-1300 mV.  A board that
# declares a higher minimum (the QAXE at 192.168.0.121 declares 1120 mV with an
# absolute minimum of 1050 mV) still starts at its own lowest valid option:
# the tool never invents a voltage below what the firmware declares.  Going the
# other way, a board whose firmware advertises a lower ceiling than the window
# (the Bitaxe Gammas stop at 625-690 MHz / 1250 mV) has the grid extended upward
# to the configured ceiling using the firmware's own step.
HARD_MIN_FREQUENCY_MHZ = 500.0
HARD_MIN_CORE_VOLTAGE_MV = 1000.0

DEFAULT_SETTINGS: Dict[str, Any] = {
    "safety": {
        "max_asic_temp_c": 75,
        "max_vr_temp_c": 87,
        "max_error_pct": 2.0,
        "min_hashrate_ghs": 1.0,
        "require_hashrate": True,
        "max_offline_points": 2,
        "stop_on_error": True,
        # What to do when a point draws more than the firmware's declared
        # power cap.  "stop" ends the sweep (default, safest); "record" keeps
        # the point, flags it POWER, and carries on - needed for a full grid
        # where the top of the frequency range always exceeds the cap.
        "power_policy": "stop",
    },
    "timing": {
        "settle_time_seconds": 150,
        "measure_time_seconds": 180,
        "samples_per_point": 6,
        "guard_poll_seconds": 10,
        "offline_grace_seconds": 60,
        "recover_wait_seconds": 300,
    },
    "timing_overrides": {
        # BraiinsOS retunes its whole board; it needs longer to settle.
        "braiinsos": {
            "settle_time_seconds": 300,
            "measure_time_seconds": 300,
        }
    },
    "plan": {
        "mode": "auto",
        "max_points": 60,
        "coarse_voltage_points": 6,
        "frequency_points": 12,
    },
    "axeos": {
        "frequency_floor": 525,
        "frequency_ceiling": 1000,
        "voltage_floor": 1100,
        "voltage_ceiling": 1300,
        "max_frequency_points": 12,
        "max_voltage_points": 8,
        "frequency_fallback": [525, 550, 575, 600, 625, 650, 675, 700, 725, 750,
                               775, 800, 825, 850, 875, 900, 925, 950, 975, 1000],
        "voltage_fallback": [1100, 1150, 1200, 1250, 1300],
    },
    "braiinsos": {
        "power_floor_w": 300,
        "power_ceiling_w": 4000,
        "power_step_w": 100,
        "max_power_points": 10,
    },
}


def deep_merge(base: Dict[str, Any], override: Dict[str, Any]) -> Dict[str, Any]:
    result = copy.deepcopy(base)
    for key, value in (override or {}).items():
        if isinstance(value, dict) and isinstance(result.get(key), dict):
            result[key] = deep_merge(result[key], value)
        else:
            result[key] = copy.deepcopy(value)
    return result


def load_settings(path: str) -> Dict[str, Any]:
    settings = copy.deepcopy(DEFAULT_SETTINGS)
    if path and os.path.exists(path):
        with open(path, "r", encoding="utf-8") as fh:
            user = json.load(fh)
        if isinstance(user, dict):
            settings = deep_merge(settings, user)
    return settings


def axeos_limits(settings: Dict[str, Any]) -> Dict[str, float]:
    """The frequency/voltage window actually enforced for AxeOS writes.

    The configured floor can only move the hard minimum up, never down.
    """
    cfg = (settings or {}).get("axeos") or {}

    def _number(key: str, fallback: float) -> float:
        try:
            return float(cfg.get(key, fallback))
        except (TypeError, ValueError):
            return float(fallback)

    return {
        "frequency_floor": max(_number("frequency_floor", HARD_MIN_FREQUENCY_MHZ),
                               HARD_MIN_FREQUENCY_MHZ),
        "frequency_ceiling": _number("frequency_ceiling", 1000),
        "voltage_floor": max(_number("voltage_floor", HARD_MIN_CORE_VOLTAGE_MV),
                             HARD_MIN_CORE_VOLTAGE_MV),
        "voltage_ceiling": _number("voltage_ceiling", 1300),
    }


def floor_violation(point: Dict[str, Any], settings: Dict[str, Any]) -> str:
    """Return a human-readable reason when a point is below a hard minimum."""
    limits = axeos_limits(settings)
    frequency = point.get("frequency") if isinstance(point, dict) else None
    if frequency is not None and float(frequency) < limits["frequency_floor"]:
        return (f"{float(frequency):g} MHz is below the {limits['frequency_floor']:g} MHz "
                "hard safety floor")
    voltage = point.get("coreVoltage") if isinstance(point, dict) else None
    if voltage is not None and float(voltage) < limits["voltage_floor"]:
        return (f"{float(voltage):g} mV is below the {limits['voltage_floor']:g} mV "
                "hard safety floor")
    return ""


def timing_for(settings: Dict[str, Any], family: str) -> Dict[str, float]:
    timing = dict(settings.get("timing") or {})
    overrides = (settings.get("timing_overrides") or {}).get(family) or {}
    timing.update(overrides)
    return timing


def safety_for(settings: Dict[str, Any]) -> Dict[str, Any]:
    return dict(settings.get("safety") or {})
