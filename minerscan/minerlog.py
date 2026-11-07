"""Live firmware log streaming over the miner's own WebSocket API.

ESP-Miner (AxeOS) exposes its firmware log on the same port as the HTTP API:

    ws://<ip>/api/ws        one text frame per firmware log line (ANSI colour)
    ws://<ip>/api/ws/live   JSON telemetry updates (not used here)

Two firmware quirks are handled deliberately:

* The handshake is rejected with ``401`` when the request carries an
  ``Origin`` header, so this client sends only the RFC 6455 headers.
* ``/api/ws`` has no backlog.  It only forwards lines written after the
  connection is established, which is why the console keeps one persistent
  connection per miner and a ring buffer, instead of reconnecting for every
  browser request.

The log lines shown in the web console are exactly what the firmware sent,
with ANSI escape sequences removed.  Nothing is synthesised, and the buffer
makes it obvious when the stream is disconnected.
"""

from __future__ import annotations

import base64
import hashlib
import os
import re
import socket
import struct
import threading
import time
from datetime import datetime
from typing import Any, Deque, Dict, List, Optional
from collections import deque

WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
ANSI_RE = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]")
CONTROL_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")

DEFAULT_PATH = "/api/ws"
MAX_LINES = 600
MAX_LINE_CHARS = 4000


def strip_ansi(text: str) -> str:
    """Remove ANSI colour codes and stray control bytes from a log line."""
    return CONTROL_RE.sub("", ANSI_RE.sub("", text))


class WsError(Exception):
    """The WebSocket endpoint refused the connection or dropped it."""


def _mask(payload: bytes, key: bytes) -> bytes:
    return bytes(value ^ key[index % 4] for index, value in enumerate(payload))


class WsConnection:
    """A minimal RFC 6455 client: text frames, ping/pong, fragmentation."""

    def __init__(self, host: str, port: int, path: str = DEFAULT_PATH,
                 timeout: float = 8.0) -> None:
        self.host = host
        self.port = int(port)
        self.path = path or DEFAULT_PATH
        self.timeout = max(1.0, float(timeout))
        self.sock: Optional[socket.socket] = None
        self._buf = bytearray()

    # ------------------------------------------------------------------ connect
    def connect(self) -> None:
        key = base64.b64encode(os.urandom(16)).decode("ascii")
        host_header = self.host if self.port == 80 else f"{self.host}:{self.port}"
        request = (
            f"GET {self.path} HTTP/1.1\r\n"
            f"Host: {host_header}\r\n"
            "Upgrade: websocket\r\n"
            "Connection: Upgrade\r\n"
            f"Sec-WebSocket-Key: {key}\r\n"
            "Sec-WebSocket-Version: 13\r\n"
            "\r\n"
        )
        try:
            self.sock = socket.create_connection((self.host, self.port), self.timeout)
            self.sock.settimeout(self.timeout)
            self.sock.sendall(request.encode("ascii"))
            head = self._read_head()
        except OSError as exc:
            self.close()
            raise WsError(f"cannot open {self.host}:{self.port}{self.path}: {exc}") from None

        status = head.split("\r\n", 1)[0]
        if " 101 " not in status:
            self.close()
            raise WsError(f"firmware refused the log stream ({status or 'no status line'})")
        expected = base64.b64encode(
            hashlib.sha1((key + WS_GUID).encode("ascii")).digest()
        ).decode("ascii")
        if expected.lower() not in head.lower():
            self.close()
            raise WsError("firmware returned an invalid WebSocket handshake")

    def _read_head(self) -> str:
        assert self.sock is not None
        data = bytearray()
        while b"\r\n\r\n" not in data:
            chunk = self.sock.recv(4096)
            if not chunk:
                raise WsError("connection closed during the WebSocket handshake")
            data += chunk
            if len(data) > 65536:
                raise WsError("WebSocket handshake response was too large")
        head, _, rest = bytes(data).partition(b"\r\n\r\n")
        self._buf += rest
        try:
            return head.decode("latin-1")
        except UnicodeDecodeError:  # pragma: no cover - latin-1 cannot fail
            return ""

    # -------------------------------------------------------------------- frames
    def _need(self, count: int) -> None:
        """Buffer at least ``count`` bytes without consuming any of them.

        A read timeout must never leave a partly consumed frame behind, so the
        parser only trims the buffer once a whole frame is present.
        """
        while len(self._buf) < count:
            if self.sock is None:
                raise WsError("socket is closed")
            chunk = self.sock.recv(65536)
            if not chunk:
                raise WsError("firmware closed the log stream")
            self._buf += chunk

    def send_frame(self, opcode: int, payload: bytes = b"") -> None:
        if self.sock is None:
            raise WsError("socket is closed")
        length = len(payload)
        head = bytearray([0x80 | (opcode & 0x0F)])
        if length < 126:
            head.append(0x80 | length)
        elif length < 65536:
            head.append(0x80 | 126)
            head += struct.pack("!H", length)
        else:
            head.append(0x80 | 127)
            head += struct.pack("!Q", length)
        key = os.urandom(4)
        self.sock.sendall(bytes(head) + key + _mask(payload, key))

    def recv_frame(self) -> Optional[tuple]:
        """Return ``(opcode, payload)`` or None for a control frame we answered."""
        pending = bytearray()
        pending_opcode = 0
        while True:
            self._need(2)
            first, second = self._buf[0], self._buf[1]
            fin = bool(first & 0x80)
            opcode = first & 0x0F
            masked = bool(second & 0x80)
            length = second & 0x7F
            offset = 2
            if length == 126:
                self._need(4)
                length = struct.unpack("!H", bytes(self._buf[2:4]))[0]
                offset = 4
            elif length == 127:
                self._need(10)
                length = struct.unpack("!Q", bytes(self._buf[2:10]))[0]
                offset = 10
            key = b""
            if masked:
                self._need(offset + 4)
                key = bytes(self._buf[offset:offset + 4])
                offset += 4
            self._need(offset + length)
            payload = bytes(self._buf[offset:offset + length])
            del self._buf[:offset + length]
            if masked:
                payload = _mask(payload, key)

            if opcode == 0x8:  # close
                raise WsError("firmware closed the log stream")
            if opcode == 0x9:  # ping
                self.send_frame(0xA, payload)
                continue
            if opcode == 0xA:  # pong
                continue
            if opcode == 0x0:  # continuation
                if not pending_opcode:
                    continue
                pending += payload
                if fin:
                    return pending_opcode, bytes(pending)
                continue
            if fin:
                return opcode, payload
            pending = bytearray(payload)
            pending_opcode = opcode

    def close(self) -> None:
        sock, self.sock = self.sock, None
        if sock is not None:
            try:
                sock.close()
            except OSError:
                pass


class MinerLogStream:
    """One persistent firmware-log connection plus a thread-safe ring buffer."""

    def __init__(self, ip: str, host: str, port: int = 80,
                 path: str = DEFAULT_PATH, label: str = "firmware log") -> None:
        self.ip = ip
        self.host = host
        self.port = int(port)
        self.path = path or DEFAULT_PATH
        self.label = label
        self.endpoint = f"ws://{host}:{self.port}{self.path}"
        self._lock = threading.Lock()
        self._stop = threading.Event()
        self._thread: Optional[threading.Thread] = None
        self._lines: Deque[Dict[str, Any]] = deque(maxlen=MAX_LINES)
        self._seq = 0
        self._received = 0
        self._state = "idle"
        self._error = ""
        self._connected_at: Optional[float] = None
        self._last_line_at: Optional[float] = None
        self._opened_at: Optional[float] = None

    # ------------------------------------------------------------------- public
    def start(self) -> "MinerLogStream":
        with self._lock:
            if self._thread is not None and self._thread.is_alive():
                return self
            self._stop.clear()
            self._thread = threading.Thread(
                target=self._run, name=f"minerlog-{self.ip}", daemon=True
            )
            self._thread.start()
        return self

    def stop(self) -> None:
        self._stop.set()
        thread = self._thread
        if thread is not None and thread.is_alive():
            thread.join(timeout=2.0)
        self._set_state("stopped")

    def snapshot(self, since: int = 0, limit: int = 400) -> Dict[str, Any]:
        with self._lock:
            lines = [dict(item) for item in self._lines if item["seq"] > since]
            if limit > 0:
                lines = lines[-int(limit):]
            last_line = self._lines[-1] if self._lines else None
            data = {
                "ip": self.ip,
                "endpoint": self.endpoint,
                "label": self.label,
                "state": self._state,
                "connected": self._state == "live",
                "error": self._error,
                "seq": self._seq,
                "received": self._received,
                "first_seq": self._lines[0]["seq"] if self._lines else None,
                "last_line_at": last_line["time"] if last_line else None,
                "connected_at": self._iso(self._connected_at),
                "opened_at": self._iso(self._opened_at),
                "buffer_lines": len(self._lines),
            }
            data["lines"] = lines
            return data

    # ------------------------------------------------------------------ internal
    @staticmethod
    def _iso(stamp: Optional[float]) -> Optional[str]:
        if not stamp:
            return None
        return datetime.fromtimestamp(stamp).isoformat(timespec="seconds")

    def _set_state(self, state: str, error: Optional[str] = None) -> None:
        with self._lock:
            self._state = state
            if error is not None:
                self._error = error

    def _add(self, text: str) -> None:
        clean = strip_ansi(text).replace("\r", "").rstrip()
        if not clean:
            return
        if len(clean) > MAX_LINE_CHARS:
            clean = clean[:MAX_LINE_CHARS] + " \u2026"
        now = time.time()
        with self._lock:
            self._seq += 1
            self._received += 1
            self._last_line_at = now
            self._lines.append({
                "seq": self._seq,
                "time": datetime.fromtimestamp(now).isoformat(timespec="seconds"),
                "text": clean,
            })

    def _run(self) -> None:
        backoff = 1.0
        self._opened_at = time.time()
        while not self._stop.is_set():
            self._set_state("connecting", "")
            conn = WsConnection(self.host, self.port, self.path, timeout=8.0)
            try:
                conn.connect()
                with self._lock:
                    self._connected_at = time.time()
                    self._state = "live"
                    self._error = ""
                backoff = 1.0
                self._read_loop(conn)
            except WsError as exc:
                if not self._stop.is_set():
                    self._set_state("reconnecting", str(exc))
            except Exception as exc:  # pragma: no cover - defensive
                if not self._stop.is_set():
                    self._set_state("reconnecting", f"{type(exc).__name__}: {exc}")
            finally:
                conn.close()
            if self._stop.is_set():
                break
            self._stop.wait(backoff)
            backoff = min(backoff * 2, 15.0)
        self._set_state("stopped")

    def _read_loop(self, conn: WsConnection) -> None:
        last_ping = time.time()
        while not self._stop.is_set():
            try:
                frame = conn.recv_frame()
            except socket.timeout:
                frame = None
            if frame is not None:
                opcode, payload = frame
                if opcode in (0x1, 0x2):
                    text = payload.decode("utf-8", "replace")
                    for line in text.split("\n"):
                        self._add(line)
            now = time.time()
            if now - last_ping >= 25.0:
                try:
                    conn.send_frame(0x9, b"keepalive")
                except (OSError, WsError):
                    break
                last_ping = now
            if frame is None:
                continue


# --------------------------------------------------------------------- registry
_LOCK = threading.Lock()
_STREAMS: Dict[str, MinerLogStream] = {}


def _key(ip: str, port: int, path: str) -> str:
    return f"{ip}:{int(port)}{path or DEFAULT_PATH}"


def get_stream(ip: str, port: int = 80, path: str = DEFAULT_PATH,
               label: str = "firmware log") -> MinerLogStream:
    """Return the running stream for this endpoint, starting it if needed."""
    key = _key(ip, port, path)
    with _LOCK:
        stream = _STREAMS.get(key)
        if stream is None:
            stream = MinerLogStream(ip, ip, port, path, label)
            _STREAMS[key] = stream
            if len(_STREAMS) > 24:  # keep a long-running console bounded
                oldest = next(iter(_STREAMS))
                if oldest != key:
                    victim = _STREAMS.pop(oldest)
                    victim.stop()
        elif stream.host != ip:
            stream.host = ip
    return stream.start()


def stream_for(ip: str) -> Optional[MinerLogStream]:
    with _LOCK:
        for stream in _STREAMS.values():
            if stream.ip == ip:
                return stream
    return None


def stop_stream(ip: str) -> None:
    with _LOCK:
        keys = [key for key, stream in _STREAMS.items() if stream.ip == ip]
        victims = [_STREAMS.pop(key) for key in keys]
    for victim in victims:
        victim.stop()


def stop_all() -> None:
    with _LOCK:
        victims = list(_STREAMS.values())
        _STREAMS.clear()
    for victim in victims:
        victim.stop()
