"""Adapter contract shared by every firmware family."""

from __future__ import annotations

from typing import Any, Dict, List, Optional

from ..model import Capabilities, DeviceInfo, Reading


class AdapterError(Exception):
    """Base class for adapter problems that should be shown to the user."""


class AuthRequired(AdapterError):
    """The device is reachable but wants credentials."""


class NotWritable(AdapterError):
    """The firmware is known, but it exposes no safe tuning knob."""


class UnsupportedSetting(AdapterError):
    """The firmware rejected or ignored a setting."""


class BaseAdapter:
    """One instance per device. All methods may raise AdapterError."""

    family = "unknown"

    def __init__(self, http, ip: str, settings: Optional[Dict[str, Any]] = None) -> None:
        self.http = http
        self.ip = ip
        self.settings = settings or {}

    # ------------------------------------------------------------------ identity
    def describe(self) -> DeviceInfo:
        raise NotImplementedError

    # -------------------------------------------------------------- capabilities
    def capabilities(self) -> Capabilities:
        raise NotImplementedError

    # ----------------------------------------------------------------- telemetry
    def read(self) -> Reading:
        raise NotImplementedError

    def telemetry_source(self) -> Dict[str, Any]:
        """Where live readings and the firmware log come from.

        ``read_url``/``read_path`` is the endpoint the console polls for
        numbers; ``log_url``/``log_path`` is the firmware's own log stream.
        ``log_supported`` stays False unless the firmware really exposes one.
        """
        return {
            "family": self.family,
            "read_url": "",
            "read_path": "",
            "log_supported": False,
            "log_url": "",
            "log_path": "",
            "log_port": None,
            "log_note": "This firmware exposes no live log stream.",
        }

    # -------------------------------------------------------------------- writes
    def snapshot(self) -> Dict[str, Any]:
        raise NotWritable(f"{self.family} does not support write access")

    def apply(self, point: Dict[str, float]) -> None:
        raise NotWritable(f"{self.family} does not support write access")

    def restore(self, snapshot: Dict[str, Any]) -> None:
        raise NotWritable(f"{self.family} does not support write access")

    # --------------------------------------------------------------------- misc
    def preflight(self) -> List[str]:
        """Return human-readable warnings about the current state (read-only)."""
        return []

    def preflight_blockers(self) -> List[str]:
        """Return hard reasons the first write must not happen (read-only)."""
        return []

    def close(self) -> None:
        return None
