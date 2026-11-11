"""Exact-identity support policy.

The tool is deliberately fail-closed.  A device is writable only when its
*complete* identity -- manufacturer, model, hardware revision and firmware
version -- appears exactly in ``config.json`` -> ``support.verified``.

Nothing is inferred from a shared model name, a similar ASIC, a handful of
API fields, or a firmware version prefix.  Anything that cannot be fully
identified, and anything that is not explicitly verified, is read-only.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Dict, List

#: Values that do not identify a device.  They are treated as "unknown".
UNKNOWN_VALUES = {"", "unknown", "n/a", "na", "none", "null", "-", "?"}

#: Fields that make up the exact identity tuple.
IDENTITY_FIELDS = ("manufacturer", "model", "hardware_revision", "firmware")


@dataclass(frozen=True)
class SupportVerdict:
    """The result of checking one device against the support policy."""

    allowed: bool
    known: bool
    reason: str

    @property
    def read_only(self) -> bool:
        return not self.allowed


def _text(value: Any) -> str:
    return str(value or "").strip()


def _is_unknown(value: str) -> bool:
    return value.strip().lower() in UNKNOWN_VALUES


def _same(left: Any, right: Any) -> bool:
    """Exact, case-insensitive match after trimming (never a partial match)."""
    return _text(left).lower() == _text(right).lower()


def identity_of(info: Any) -> Dict[str, str]:
    """Return the four identity fields from a :class:`DeviceInfo`-like object."""
    return {name: _text(getattr(info, name, "")) for name in IDENTITY_FIELDS}


def evaluate(info: Any, settings: Dict[str, Any]) -> SupportVerdict:
    """Decide whether this exact device is allowed to be written to.

    ``known`` is False when the identity is incomplete; it is True when the
    identity is complete but not present in the verified list.  Both cases
    deny writes, but the reason differs so the UI and CLI can explain it.
    """
    identity = identity_of(info)
    missing = [name.replace("_", " ") for name, value in identity.items() if _is_unknown(value)]
    if missing:
        return SupportVerdict(
            allowed=False,
            known=False,
            reason=(
                "the device identity is incomplete (missing: "
                + ", ".join(missing)
                + "). Unknown hardware and firmware are read-only. "
                "Nothing will be written."
            ),
        )

    entries: List[Any] = []
    support = (settings or {}).get("support") or {}
    if isinstance(support, dict):
        entries = support.get("verified") or []
    for entry in entries:
        if not isinstance(entry, dict):
            continue
        if all(_same(entry.get(name), identity[name]) for name in IDENTITY_FIELDS):
            return SupportVerdict(
                allowed=True,
                known=True,
                reason=(
                    "this exact manufacturer/model/hardware-revision/firmware "
                    "combination is in the verified support list"
                ),
            )

    return SupportVerdict(
        allowed=False,
        known=True,
        reason=(
            "this exact manufacturer/model/hardware-revision/firmware combination is "
            "not in config.json -> support.verified, so the device is read-only. "
            "Add an exact verified entry only after you have reviewed the hardware."
        ),
    )
