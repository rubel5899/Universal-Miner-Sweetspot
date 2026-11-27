#!/usr/bin/env python3
"""Security regressions: the miner-control console must stay loopback-only."""
from __future__ import annotations

import http.client
import importlib
import json
import os
import re
import socket
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from typing import Any, Dict
from unittest import mock

ROOT = os.environ.get(
    "SWEETSPOT_PROJECT_ROOT",
    os.path.abspath(os.path.join(os.path.dirname(__file__), "..")),
)
for _path in (ROOT, os.path.join(ROOT, "tools")):
    if _path not in sys.path:
        sys.path.insert(0, _path)

BASE = Path(ROOT)


def _webui() -> Any:
    return importlib.import_module("minerscan.webui")


def _free_port() -> int:
    holder = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        holder.bind(("127.0.0.1", 0))
        return int(holder.getsockname()[1])
    finally:
        holder.close()


class BindHostTests(unittest.TestCase):
    def test_validate_bind_host_rejects_wildcards_and_lan_addresses(self) -> None:
        webui = _webui()
        validator = getattr(webui, "validate_bind_host", None)
        self.assertTrue(callable(validator), "webui.validate_bind_host() is missing")
        for host in ("0.0.0.0", "::", "*", "192.0.2.10", "198.51.100.5", "phone.local"):
            with self.subTest(host=host):
                with self.assertRaises(ValueError):
                    validator(host)

    def test_validate_bind_host_accepts_only_bindable_loopback(self) -> None:
        webui = _webui()
        validator = getattr(webui, "validate_bind_host", None)
        self.assertTrue(callable(validator), "webui.validate_bind_host() is missing")
        for host in ("127.0.0.1", "localhost"):
            with self.subTest(host=host):
                self.assertEqual(validator(host), host)
        # The server uses AF_INET and the origin guard uses the same allowlist,
        # so IPv6 and other 127/8 addresses must be refused rather than bound.
        for host in ("::1", "[::1]", "127.0.0.2", "127.1.2.3"):
            with self.subTest(host=host):
                with self.assertRaises(ValueError):
                    validator(host)

    def test_remembered_url_must_be_a_loopback_console_url(self) -> None:
        webui = _webui()
        console_state = importlib.import_module("minerscan.console_state")
        port = _free_port()
        good = f"http://127.0.0.1:{port}/network"
        self.assertEqual(console_state.safe_console_url(good, port), good)
        for url in (
            f"http://attacker.example:{port}/network",
            f"https://127.0.0.1:{port}/network",
            f"http://user@127.0.0.1:{port}/network",
            f"http://127.0.0.1:{port}/miner/192.0.2.10",
            f"http://127.0.0.1:{port}/network?x=1",
            f"http://127.0.0.1:{port + 1}/network",
        ):
            with self.subTest(url=url):
                self.assertEqual(console_state.safe_console_url(url, port), "")

        state = {"url": f"http://attacker.example:{port}/network", "port": port}
        with mock.patch.object(webui, "_console_identity", return_value="SweetspotConsole/1.0") as probe:
            found = webui.find_running_console("127.0.0.1", port, state)
        self.assertTrue(found.startswith(f"http://127.0.0.1:{port}"), found)
        for call in probe.call_args_list:
            self.assertNotEqual(call.args[0], "attacker.example")

    def test_bind_console_enforces_loopback_before_creating_a_socket(self) -> None:
        webui = _webui()
        port = _free_port()
        for host in ("0.0.0.0", "192.0.2.10"):
            with self.subTest(host=host):
                with self.assertRaises(ValueError):
                    webui.bind_console(host, port, webui.ConsoleHandler)

    def test_serve_refuses_non_loopback_before_binding(self) -> None:
        webui = _webui()
        with tempfile.TemporaryDirectory() as tmp:
            old_state = os.environ.get("SWEETSPOT_STATE_DIR")
            os.environ["SWEETSPOT_STATE_DIR"] = tmp
            try:
                with mock.patch.object(
                    webui, "bind_console", side_effect=AssertionError("bind_console was called")
                ) as bind:
                    with self.assertRaises(ValueError):
                        webui.serve(host="0.0.0.0", port=_free_port(), settings={})
                    bind.assert_not_called()
            finally:
                if old_state is None:
                    os.environ.pop("SWEETSPOT_STATE_DIR", None)
                else:
                    os.environ["SWEETSPOT_STATE_DIR"] = old_state


class LauncherAndPageTests(unittest.TestCase):
    def test_open_console_launcher_defaults_to_loopback(self) -> None:
        text = (BASE / "Open-Console.bat").read_text(encoding="utf-8", errors="replace")
        self.assertNotIn("0.0.0.0", text, "launcher still exposes the console on all interfaces")
        self.assertNotIn("SWEETSPOT_" + "LAN", text, "unsafe LAN opt-in found in launcher")
        self.assertIn("127.0.0.1", text, "launcher does not request the loopback bind")

    def test_launchers_validate_remembered_url_before_use(self) -> None:
        for name in ("Open-Console.bat", "Stop-Console.bat"):
            with self.subTest(name=name):
                text = (BASE / name).read_text(encoding="utf-8", errors="replace")
                self.assertIn("$x.Host", text, f"{name} does not check the state URL host")
                self.assertIn("127.0.0.1", text)
                self.assertIn("localhost", text)
                self.assertIn("$x.Scheme", text, f"{name} does not check the state URL scheme")

    def test_phone_card_contains_no_lan_opt_in(self) -> None:
        webui = _webui()
        old_port = webui.BOUND_PORT
        old_lan_ip = getattr(webui, "_lan_ip", None)
        old_wifi = getattr(webui, "_wifi_name", None)
        webui.BOUND_PORT = 9876
        webui._lan_ip = lambda: "192.0.2.10"
        webui._wifi_name = lambda: "test-wifi"
        try:
            card = webui.phone_card("192.0.2.131", "127.0.0.1:9876")
        finally:
            webui.BOUND_PORT = old_port
            for name, old in (("_lan_ip", old_lan_ip), ("_wifi_name", old_wifi)):
                if old is None:
                    if hasattr(webui, name):
                        delattr(webui, name)
                else:
                    setattr(webui, name, old)
        self.assertNotIn("0.0.0.0", card)
        self.assertNotIn("--host", card)
        self.assertIn("loopback", card.lower())


class CliTests(unittest.TestCase):
    def test_web_command_refuses_non_loopback_without_serving(self) -> None:
        sweetspot = importlib.import_module("sweetspot")
        webui = _webui()
        with tempfile.TemporaryDirectory() as tmp:
            old_log = os.environ.get("SWEETSPOT_CONSOLE_LOG")
            old_state = os.environ.get("SWEETSPOT_STATE_DIR")
            os.environ["SWEETSPOT_CONSOLE_LOG"] = os.path.join(tmp, "startup.log")
            os.environ["SWEETSPOT_STATE_DIR"] = tmp
            try:
                with mock.patch.object(webui, "serve", return_value=0) as serve:
                    result = sweetspot.main(["web", "--host", "0.0.0.0"])
                self.assertEqual(result, 2)
                serve.assert_not_called()
            finally:
                for key, old in (("SWEETSPOT_CONSOLE_LOG", old_log),
                                 ("SWEETSPOT_STATE_DIR", old_state)):
                    if old is None:
                        os.environ.pop(key, None)
                    else:
                        os.environ[key] = old


class LiveConsoleSecurityTests(unittest.TestCase):
    """Start the real source console on loopback and probe its write routes."""

    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.port = _free_port()
        self.report = Path(self.tmp.name) / "network-report.html"
        self.report.write_text(
            "<html><body>Miners On This Network</body></html>", encoding="utf-8"
        )
        self.stdout = open(Path(self.tmp.name) / "console-stdout.log", "w", encoding="utf-8")
        env = os.environ.copy()
        env.update({
            "SWEETSPOT_HOME": self.tmp.name,
            "SWEETSPOT_STATE_DIR": self.tmp.name,
            "SWEETSPOT_CONSOLE_LOG": str(Path(self.tmp.name) / "console-startup.log"),
            "SWEETSPOT_NO_BROWSER": "1",
            "SWEETSPOT_DISABLE_PORT_ZERO": "1",
        })
        self.proc = subprocess.Popen(
            [sys.executable, str(BASE / "sweetspot.py"), "web",
             "--host", "127.0.0.1", "--port", str(self.port), "--timeout", "1"],
            cwd=str(BASE), env=env, stdout=self.stdout, stderr=subprocess.STDOUT,
        )
        deadline = time.monotonic() + 20.0
        ready = False
        while time.monotonic() < deadline:
            if self.proc.poll() is not None:
                break
            state = self._state()
            if state and state.get("url") and str(state.get("bind_host")) == "127.0.0.1":
                try:
                    conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=2)
                    try:
                        conn.request("HEAD", "/network")
                        ready = conn.getresponse().status == 200
                    finally:
                        conn.close()
                except OSError:
                    ready = False
            if ready:
                break
            time.sleep(0.2)
        if not ready:
            self._stop()
            output = (Path(self.tmp.name) / "console-stdout.log").read_text(
                encoding="utf-8", errors="replace"
            )
            self.fail(f"console did not become ready on 127.0.0.1:{self.port}\n{output[-3000:]}")

    def tearDown(self) -> None:
        self._stop()
        self.stdout.close()
        self.tmp.cleanup()

    def _state(self) -> Dict[str, Any]:
        path = Path(self.tmp.name) / "console-state.json"
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return {}
        return data if isinstance(data, dict) else {}

    def _post(self, body: str, origin: str | None = None,
              host: str | None = None) -> tuple[int, bytes]:
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        try:
            headers = {"Content-Type": "application/x-www-form-urlencoded"}
            if origin is not None:
                headers["Origin"] = origin
            if host is not None:
                headers["Host"] = host
            conn.request("POST", "/start", body=body, headers=headers)
            response = conn.getresponse()
            return response.status, response.read()
        finally:
            conn.close()

    def _stop(self) -> None:
        if getattr(self, "proc", None) is None:
            return
        if self.proc.poll() is None:
            self.proc.terminate()
            try:
                self.proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                self.proc.wait(timeout=5)

    def test_console_is_bound_to_loopback_and_dashboard_is_reachable(self) -> None:
        self.assertEqual(self._state().get("bind_host"), "127.0.0.1")
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        try:
            conn.request("GET", "/network")
            response = conn.getresponse()
            body = response.read()
        finally:
            conn.close()
        self.assertEqual(response.status, 200)
        self.assertIn(b"Miners On This Network", body)
        self.assertTrue(str(response.getheader("Server") or "").startswith("SweetspotConsole"))

    def test_write_routes_require_a_page_token(self) -> None:
        same_origin = f"http://127.0.0.1:{self.port}"
        status, body = self._post("ip=192.0.2.131", same_origin)
        self.assertEqual(status, 403, body.decode("utf-8", "replace"))
        self.assertIn(b"stale", body.lower())

        status, body = self._post("ip=192.0.2.131&token=definitely-wrong", same_origin)
        self.assertEqual(status, 403, body.decode("utf-8", "replace"))
        self.assertIn(b"stale", body.lower())

        status, body = self._post("ip=192.0.2.131")
        self.assertEqual(status, 403, body.decode("utf-8", "replace"))
        self.assertTrue(
            b"cross-origin" in body.lower() or b"stale" in body.lower(),
            body.decode("utf-8", "replace"),
        )

    def test_write_routes_reject_cross_origin_requests(self) -> None:
        status, body = self._post(
            "ip=192.0.2.131&token=definitely-wrong", "http://evil.example"
        )
        self.assertEqual(status, 403, body.decode("utf-8", "replace"))
        self.assertIn(b"Cross-origin", body)

    def test_write_routes_require_exact_loopback_origin_and_host(self) -> None:
        body = "ip=192.0.2.131&token=definitely-wrong"
        rejected = (
            ("rebinding hostname", f"http://attacker.example:{self.port}",
             f"attacker.example:{self.port}"),
            ("https scheme", f"https://127.0.0.1:{self.port}",
             f"127.0.0.1:{self.port}"),
            ("wrong port", f"http://127.0.0.1:{self.port + 1}",
             f"127.0.0.1:{self.port + 1}"),
            ("other loopback IP", f"http://127.0.0.2:{self.port}",
             f"127.0.0.2:{self.port}"),
            ("mismatched origin and host", f"http://localhost:{self.port}",
             f"127.0.0.1:{self.port}"),
            ("userinfo", f"http://user@127.0.0.1:{self.port}",
             f"127.0.0.1:{self.port}"),
            ("origin path", f"http://127.0.0.1:{self.port}/x",
             f"127.0.0.1:{self.port}"),
            ("origin query", f"http://127.0.0.1:{self.port}?x=1",
             f"127.0.0.1:{self.port}"),
            ("origin fragment", f"http://127.0.0.1:{self.port}#frag",
             f"127.0.0.1:{self.port}"),
            ("host path", f"http://127.0.0.1:{self.port}",
             f"127.0.0.1:{self.port}/x"),
            ("bracketed IPv6", f"http://[::1]:{self.port}", f"[::1]:{self.port}"),
        )
        for label, origin, host in rejected:
            with self.subTest(label=label):
                status, response = self._post(body, origin, host)
                self.assertEqual(status, 403, response.decode("utf-8", "replace"))
                self.assertIn(b"Cross-origin", response)

        status, response = self._post(
            body, f"http://localhost:{self.port}", f"localhost:{self.port}"
        )
        self.assertEqual(status, 403, response.decode("utf-8", "replace"))
        self.assertIn(b"stale", response.lower())


if __name__ == "__main__":
    unittest.main(verbosity=2)
