"""Shared data model: knobs, capabilities, readings, device info."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional


@dataclass
class Knob:
    """One setting the sweep is allowed to turn.

    `values` is the full, ordered list of values the sweep may visit: the
    firmware's declared options clipped to the tool's hard safety window
    (floor and ceiling).  The tool never invents values and never extends the
    list beyond what the firmware declares.  `minimum`/`maximum` are the
    enforced window actually used for plotting and for checking the live
    setting, so they can be narrower than the firmware.
    """

    key: str
    label: str
    unit: str
    values: List[float]
    minimum: Optional[float] = None
    maximum: Optional[float] = None
    default: Optional[float] = None
    step: Optional[float] = None
    actual_key: Optional[str] = None
    writable: bool = True

    def __post_init__(self) -> None:
        self.values = sorted({float(v) for v in self.values})
        if self.minimum is None and self.values:
            self.minimum = self.values[0]
        if self.maximum is None and self.values:
            self.maximum = self.values[-1]
        if self.step is None and len(self.values) > 1:
            gaps = [b - a for a, b in zip(self.values, self.values[1:]) if b > a]
            self.step = min(gaps) if gaps else None

    @property
    def report_key(self) -> str:
        return self.actual_key or self.key

    def format(self, value: Any) -> str:
        if value is None:
            return "n/a"
        number = float(value)
        if number == int(number):
            return f"{int(number)} {self.unit}"
        return f"{number:.1f} {self.unit}"


@dataclass
class Capabilities:
    """What the firmware at this IP actually lets us do."""

    knobs: List[Knob] = field(default_factory=list)
    max_power_w: Optional[float] = None
    max_asic_temp_c: Optional[float] = None
    max_vr_temp_c: Optional[float] = None
    hash_unit: str = "TH/s"
    notes: List[str] = field(default_factory=list)
    evidence: List[str] = field(default_factory=list)
    # Hard reasons the firmware cannot be swept at all (for example
    # overclockEnabled = 0, or a declared limit that cannot be established).
    # These are not warnings: every one of them blocks the first write.
    refusal_reasons: List[str] = field(default_factory=list)

    def knob(self, key: str) -> Optional[Knob]:
        for knob in self.knobs:
            if knob.key == key:
                return knob
        return None

    @property
    def writable_knobs(self) -> List[Knob]:
        return [k for k in self.knobs if k.writable and len(k.values) > 1]

    @property
    def writable(self) -> bool:
        return bool(self.writable_knobs)

    @property
    def knob_keys(self) -> List[str]:
        return [k.key for k in self.knobs]


@dataclass
class Reading:
    """One telemetry snapshot from a miner."""

    hashrate_ghs: float = 0.0
    power_w: float = 0.0
    temp_c: Optional[float] = None
    vr_temp_c: Optional[float] = None
    error_pct: Optional[float] = None
    fan_rpm: Optional[float] = None
    shares_accepted: Optional[float] = None
    shares_rejected: Optional[float] = None
    applied: Dict[str, Any] = field(default_factory=dict)
    extra: Dict[str, Any] = field(default_factory=dict)
    # Which canonical fields the firmware actually reported.  A key set to
    # True with a value of 0 is a real zero; the key being absent (or False)
    # means "not reported" and must be shown as unavailable, never as 0.
    present: Dict[str, bool] = field(default_factory=dict)
    # Endpoint the snapshot came from, e.g. "/api/system/info".
    source: str = ""

    @property
    def hashrate_th(self) -> float:
        return self.hashrate_ghs / 1000.0

    @property
    def j_per_th(self) -> Optional[float]:
        if self.hashrate_th <= 0:
            return None
        return self.power_w / self.hashrate_th


@dataclass
class DeviceInfo:
    """Identity of the device discovered at an IP."""

    ip: str
    family: str = "unknown"
    family_label: str = "unknown"
    firmware: str = "unknown"
    manufacturer: str = "unknown"
    model: str = "unknown"
    hardware_revision: str = "unknown"
    asic: str = "unknown"
    coin: str = "unknown"
    algorithm: str = "unknown"
    open_source: bool = False
    license: str = ""
    source_url: str = ""
    writable: bool = False
    evidence: List[str] = field(default_factory=list)
    notes: List[str] = field(default_factory=list)

    @property
    def label(self) -> str:
        bits = [self.family_label]
        if self.model and self.model != "unknown":
            bits.append(self.model)
        if self.asic and self.asic != "unknown":
            bits.append(self.asic)
        return " / ".join(bits)
