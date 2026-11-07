"""Small shared helpers: logging, formatting, safe JSON writes."""

from __future__ import annotations

import json
import os
import tempfile
from datetime import datetime
from typing import Any, Optional


def now() -> datetime:
    return datetime.now()


def log(message: str) -> None:
    print(f"[{datetime.now():%H:%M:%S}] {message}", flush=True)


def banner(message: str, width: int = 70) -> None:
    print("\n" + "=" * width)
    print(f"  {message}")
    print("=" * width, flush=True)


def note(message: str) -> None:
    print(f"  {message}", flush=True)


def num(value: Any, default: float = 0.0) -> float:
    try:
        if value is None or value == "":
            return default
        return float(value)
    except (TypeError, ValueError):
        return default


def num_or_none(value: Any) -> Optional[float]:
    try:
        if value is None or value == "":
            return None
        return float(value)
    except (TypeError, ValueError):
        return None


def fmt(value: Any, digits: int = 1, unit: str = "") -> str:
    if value is None:
        return "n/a"
    try:
        return f"{float(value):.{digits}f}{unit}"
    except (TypeError, ValueError):
        return f"{value}{unit}"


def fmt_int(value: Any, unit: str = "") -> str:
    if value is None:
        return "n/a"
    try:
        return f"{int(round(float(value)))}{unit}"
    except (TypeError, ValueError):
        return f"{value}{unit}"


def atomic_write_json(path: str, payload: Any) -> None:
    directory = os.path.dirname(os.path.abspath(path))
    os.makedirs(directory, exist_ok=True)
    handle, tmp = tempfile.mkstemp(dir=directory, suffix=".tmp")
    try:
        with os.fdopen(handle, "w", encoding="utf-8") as fh:
            json.dump(payload, fh, indent=2, default=str)
            fh.write("\n")
        os.replace(tmp, path)
    finally:
        if os.path.exists(tmp):
            try:
                os.remove(tmp)
            except OSError:
                pass


def atomic_write_text(path: str, text: str) -> None:
    directory = os.path.dirname(os.path.abspath(path))
    os.makedirs(directory, exist_ok=True)
    handle, tmp = tempfile.mkstemp(dir=directory, suffix=".tmp")
    try:
        with os.fdopen(handle, "w", encoding="utf-8", newline="") as fh:
            fh.write(text)
        os.replace(tmp, path)
    finally:
        if os.path.exists(tmp):
            try:
                os.remove(tmp)
            except OSError:
                pass


def safe_name(text: str) -> str:
    cleaned = [c if (c.isalnum() or c in "-_.") else "_" for c in str(text)]
    return "".join(cleaned).strip("_") or "device"


def parse_target(raw: str):
    """Turn ``192.168.0.154`` or ``192.168.0.154:8080`` or a URL into (host, port)."""
    value = (raw or "").strip()
    if "//" in value:
        value = value.split("//", 1)[1]
    value = value.split("/", 1)[0]
    if value.count(":") == 1:
        host, _, port = value.partition(":")
        try:
            return host.strip(), int(port)
        except ValueError:
            return host.strip(), None
    return value.strip(), None


def pct_change(new: Optional[float], old: Optional[float]) -> Optional[float]:
    if new is None or old is None or old == 0:
        return None
    return (new - old) / old * 100.0
