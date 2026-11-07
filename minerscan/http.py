"""HTTP / TCP plumbing used by every probe and adapter.

Notes
-----
* Uses only the standard library so the tool stays dependency-free.
* Supports HTTP Basic *and* Digest auth (BraiinsOS uses one of the two,
  depending on firmware version and configuration).
* Can talk HTTPS with a self-signed certificate, which some miner web UIs use.
* Never trusts a response body as instructions; everything is data.
"""

from __future__ import annotations

import base64
import json
import socket
import ssl
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Any, Dict, Optional, Tuple
from urllib.request import (
    HTTPBasicAuthHandler,
    HTTPDigestAuthHandler,
    HTTPPasswordMgrWithDefaultRealm,
    Request,
    build_opener,
)

DEFAULT_TIMEOUT = 8.0


class HttpError(Exception):
    """The server answered, but with a non-2xx status."""

    def __init__(self, status: int, url: str, body: str = "", headers: Optional[Dict[str, str]] = None):
        self.status = status
        self.url = url
        self.body = body or ""
        self.headers = headers or {}
        super().__init__(f"HTTP {status} for {url}" + (f": {self.body[:160]}" if self.body else ""))


class TransportError(Exception):
    """Could not talk to the device at all (refused, timeout, reset)."""


def _ssl_context(verify: bool) -> ssl.SSLContext:
    if verify:
        return ssl.create_default_context()
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    return ctx


class Http:
    """A tiny HTTP client bound to one device."""

    def __init__(
        self,
        host: str,
        port: Optional[int] = 80,
        scheme: str = "http",
        timeout: float = DEFAULT_TIMEOUT,
        user: Optional[str] = None,
        password: Optional[str] = None,
        verify_tls: bool = False,
    ) -> None:
        self.host = host
        self.port = port
        self.scheme = scheme
        self.timeout = timeout
        self.user = user
        self.password = password
        self.base = self._origin()

        handlers = []
        if user is not None:
            manager = HTTPPasswordMgrWithDefaultRealm()
            manager.add_password(None, self.base, user, password or "")
            handlers.append(HTTPBasicAuthHandler(manager))
            handlers.append(HTTPDigestAuthHandler(manager))
        if scheme == "https" and not verify_tls:
            handlers.append(urllib.request.HTTPSHandler(context=_ssl_context(False)))
        self._opener = build_opener(*handlers)

    # ------------------------------------------------------------------ setup
    def _origin(self) -> str:
        host = self.host
        if ":" in host and not host.startswith("["):
            host = f"[{host}]"
        default_port = 443 if self.scheme == "https" else 80
        if self.port and self.port != default_port:
            return f"{self.scheme}://{host}:{self.port}/"
        return f"{self.scheme}://{host}/"

    def _url(self, path: str) -> str:
        if path.startswith("http://") or path.startswith("https://"):
            return path
        if not path.startswith("/"):
            path = "/" + path
        return self._origin().rstrip("/") + path

    def rebase(self, url: str) -> None:
        """Adopt the scheme/host/port of a redirect target."""
        parsed = urllib.parse.urlsplit(url)
        if not parsed.scheme or not parsed.hostname:
            return
        if parsed.scheme not in ("http", "https"):
            return
        self.scheme = parsed.scheme
        self.port = parsed.port or (443 if parsed.scheme == "https" else 80)
        self.host = parsed.hostname
        if parsed.scheme == "https":
            self._opener.add_handler(urllib.request.HTTPSHandler(context=_ssl_context(False)))
        if self.user is not None:
            manager = HTTPPasswordMgrWithDefaultRealm()
            manager.add_password(None, f"{self.scheme}://{self.host}:{self.port}/", self.user, self.password or "")
            self._opener.add_handler(HTTPBasicAuthHandler(manager))
            self._opener.add_handler(HTTPDigestAuthHandler(manager))

    # ------------------------------------------------------------------ verbs
    def request(
        self,
        method: str,
        path: str,
        payload: Optional[Any] = None,
        timeout: Optional[float] = None,
        allow_redirects: bool = True,
    ) -> Tuple[int, Dict[str, str], str, str]:
        url = self._url(path)
        data = None
        headers = {"Accept": "application/json", "User-Agent": "miner-sweetspot/1.0"}
        if payload is not None:
            data = json.dumps(payload).encode("utf-8")
            headers["Content-Type"] = "application/json"
        request = Request(url, data=data, method=method, headers=headers)
        try:
            with self._opener.open(request, timeout=timeout or self.timeout) as response:
                body = response.read().decode("utf-8", "ignore")
                final_url = response.geturl()
                if allow_redirects and final_url and final_url != url:
                    self.rebase(final_url)
                return response.status, dict(response.headers), body, final_url
        except urllib.error.HTTPError as exc:
            body = ""
            try:
                body = exc.read().decode("utf-8", "ignore")
            except Exception:
                pass
            raise HttpError(exc.code, url, body, dict(exc.headers or {})) from None
        except (urllib.error.URLError, socket.timeout, TimeoutError, OSError, ssl.SSLError) as exc:
            raise TransportError(f"{type(exc).__name__}: {exc}") from None

    def get(self, path: str, timeout: Optional[float] = None) -> Tuple[int, Dict[str, str], str, str]:
        return self.request("GET", path, timeout=timeout)

    def get_json(self, path: str, timeout: Optional[float] = None) -> Any:
        _, _, body, _ = self.get(path, timeout=timeout)
        return json.loads(body) if body.strip() else None

    def post_json(self, path: str, payload: Any, timeout: Optional[float] = None) -> Any:
        _, _, body, _ = self.request("POST", path, payload, timeout=timeout)
        return json.loads(body) if body.strip() else None

    def patch_json(self, path: str, payload: Any, timeout: Optional[float] = None) -> Any:
        _, _, body, _ = self.request("PATCH", path, payload, timeout=timeout)
        return json.loads(body) if body.strip() else None

    def put_json(self, path: str, payload: Any, timeout: Optional[float] = None) -> Any:
        _, _, body, _ = self.request("PUT", path, payload, timeout=timeout)
        return json.loads(body) if body.strip() else None


# --------------------------------------------------------------------- TCP bits
def probe_tcp(host: str, port: int, timeout: float = 1.2) -> bool:
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except OSError:
        return False


def tcp_banner(host: str, port: int, timeout: float = 2.0, limit: int = 512) -> str:
    """Read whatever the service volunteers first (SSH banners do this)."""
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            sock.settimeout(timeout)
            chunks = []
            total = 0
            while total < limit:
                try:
                    chunk = sock.recv(256)
                except socket.timeout:
                    break
                if not chunk:
                    break
                chunks.append(chunk)
                total += len(chunk)
                if b"\n" in chunk:
                    break
            return b"".join(chunks).decode("utf-8", "ignore").strip()
    except OSError:
        return ""


def tcp_json(host: str, port: int, payload: Any, timeout: float = 5.0, limit: int = 262144) -> str:
    """CGMiner-style newline-delimited JSON over a raw TCP socket."""
    data = (json.dumps(payload) + "\n").encode("utf-8")
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            sock.settimeout(timeout)
            sock.sendall(data)
            chunks = []
            total = 0
            while total < limit:
                try:
                    chunk = sock.recv(8192)
                except socket.timeout:
                    break
                if not chunk:
                    break
                chunks.append(chunk)
                total += len(chunk)
                if chunk.rstrip().endswith(b"}"):
                    break
            return b"".join(chunks).decode("utf-8", "ignore")
    except OSError as exc:
        raise TransportError(f"{type(exc).__name__}: {exc}") from None


def parse_cgminer(text: str) -> Dict[str, Any]:
    """CGMiner replies with several concatenated JSON objects."""
    objects = []
    depth = 0
    start = None
    for index, char in enumerate(text):
        if char == "{":
            if depth == 0:
                start = index
            depth += 1
        elif char == "}":
            depth -= 1
            if depth == 0 and start is not None:
                chunk = text[start : index + 1]
                try:
                    objects.append(json.loads(chunk))
                except json.JSONDecodeError:
                    pass
                start = None
    merged: Dict[str, Any] = {}
    for obj in objects:
        for key, value in obj.items():
            if key.upper() == "STATUS" and isinstance(value, list):
                merged.setdefault("STATUS", []).extend(value)
            else:
                merged[key.upper()] = value
    return merged


def basic_auth_header(user: str, password: str) -> str:
    token = base64.b64encode(f"{user}:{password}".encode()).decode()
    return f"Basic {token}"


def now_iso() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%S")
