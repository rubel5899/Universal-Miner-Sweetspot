"""Writable Windows user-data state for the Sweet Spot console.

The EXE may be installed in a folder the user cannot write to.  State and
diagnostic output therefore live in ``%LOCALAPPDATA%\\Universal-Miner-Sweetspot``
(overridable with ``SWEETSPOT_STATE_DIR``), never beside the executable and
never in the PyInstaller extraction folder.

Only non-secret identifiers and URLs are stored.  Passwords passed to the CLI
are deliberately never written here.
"""
from __future__ import annotations

import json
import os
import tempfile
from datetime import datetime
from typing import Any, Dict
from urllib.parse import urlsplit

APP_FOLDER = "Universal-Miner-Sweetspot"
STATE_FILE = "console-state.json"
LOG_FILE = "console-startup.log"
BROWSER_LOG_ENV = "SWEETSPOT_BROWSER_LOG"
#: The console writes only these loopback origins into its state file.  The
#: same allowlist is applied before a persisted URL is probed or opened so a
#: modified state file cannot redirect a launcher to another host.
SAFE_URL_HOSTS = ("127.0.0.1", "localhost")
SAFE_URL_PATHS = ("", "/", "/network", "/network/")


def state_dir() -> str:
    override = os.environ.get("SWEETSPOT_STATE_DIR", "").strip()
    if override:
        return os.path.abspath(os.path.expandvars(os.path.expanduser(override)))
    local = os.environ.get("LOCALAPPDATA", "").strip()
    if not local:
        local = os.path.join(os.path.expanduser("~"), "AppData", "Local")
    return os.path.join(local, APP_FOLDER)


def state_path() -> str:
    return os.path.join(state_dir(), STATE_FILE)


def log_path() -> str:
    return os.path.join(state_dir(), LOG_FILE)


def ensure_state_dir() -> str:
    folder = state_dir()
    os.makedirs(folder, exist_ok=True)
    return folder


def read_state() -> Dict[str, Any]:
    """Return the last recorded console state; tolerate a missing/corrupt file."""
    try:
        with open(state_path(), "r", encoding="utf-8") as handle:
            data = json.load(handle)
    except (OSError, ValueError, TypeError):
        return {}
    return data if isinstance(data, dict) else {}


def safe_console_url(value: object, expected_port: int | str | None = None) -> str:
    """Return a remembered console URL only when it is loopback and well formed.

    A state file is writable by the same user, but a corrupt or tampered URL
    must never send a probe or a browser to a different host, scheme or port.
    """
    text = str(value or "").strip().rstrip("/")
    if not text:
        return ""
    try:
        parts = urlsplit(text)
        port = parts.port
    except ValueError:
        return ""
    if parts.scheme != "http" or parts.username or parts.password:
        return ""
    if parts.hostname not in SAFE_URL_HOSTS:
        return ""
    if parts.path not in SAFE_URL_PATHS or parts.query or parts.fragment:
        return ""
    if not port:
        return ""
    if expected_port is not None:
        try:
            if int(expected_port) != port:
                return ""
        except (TypeError, ValueError):
            return ""
    return f"http://{parts.hostname}:{port}/network"


def write_state(data: Dict[str, Any]) -> None:
    """Atomically replace the state file with *data*."""
    folder = ensure_state_dir()
    fd, temporary = tempfile.mkstemp(prefix="console-state-", suffix=".tmp", dir=folder)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            json.dump(data, handle, sort_keys=True, indent=2)
            handle.write("\n")
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temporary, state_path())
    except BaseException:
        try:
            os.unlink(temporary)
        except OSError:
            pass
        raise


def clear_state(pid: int | str | None) -> bool:
    """Remove the state only when it belongs to *pid*.

    A stale launcher must never delete a newer console's state.
    """
    if pid is None:
        return False
    current = read_state()
    if not current or str(current.get("pid")) != str(pid):
        return False
    try:
        os.unlink(state_path())
    except OSError:
        return False
    return True


def record_browser_url(url: str) -> None:
    """Record the URL actually opened, for tests and post-start diagnosis.

    Production runs ignore ``SWEETSPOT_BROWSER_LOG``; the state file still gets
    the same URL so the launchers can reopen the right dashboard.
    """
    text = str(url)
    configured = os.environ.get(BROWSER_LOG_ENV, "").strip()
    if configured:
        try:
            folder = os.path.dirname(os.path.abspath(configured))
            if folder:
                os.makedirs(folder, exist_ok=True)
            with open(configured, "a", encoding="utf-8") as handle:
                handle.write(f"{datetime.now():%Y-%m-%d %H:%M:%S} {text}\n")
        except OSError:
            pass
    try:
        state = read_state()
        if state:
            state["browser_url"] = text
            write_state(state)
    except OSError:
        pass


def describe_state() -> str:
    """A short, secret-free summary for diagnostics."""
    state = read_state()
    if not state:
        return "no console state recorded"
    return (
        f"pid={state.get('pid', '?')} port={state.get('port', '?')} "
        f"url={state.get('url', '?')}"
    )
