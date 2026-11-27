#!/usr/bin/env python3
"""Regression tests for automatic console port selection and safe launchers."""
from __future__ import annotations
import http.client
import importlib
import os
import socket
import sys
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, List

ROOT = os.environ.get(
    "SWEETSPOT_PROJECT_ROOT",
    os.path.abspath(os.path.join(os.path.dirname(__file__), "..")),
)
for _path in (ROOT, os.path.join(ROOT, "tools")):
    if _path not in sys.path:
        sys.path.insert(0, _path)


class ForeignHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "ForeignProgram/9.9"

    def do_GET(self):
        body = b"foreign"
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_HEAD(self):
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", "7")
        self.end_headers()

    def log_message(self, fmt, *args):
        pass


def _free_ports(count: int) -> List[int]:
    result: List[int] = []
    holders: List[socket.socket] = []
    try:
        for _ in range(count):
            holder = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            holder.bind(("127.0.0.1", 0))
            holders.append(holder)
            result.append(int(holder.getsockname()[1]))
    finally:
        for holder in holders:
            holder.close()
    if len(set(result)) != count:
        raise RuntimeError("could not reserve distinct test ports")
    return result


def _contiguous_free_ports(count: int) -> List[int]:
    """Reserve *count* adjacent loopback ports for deterministic fallback tests."""
    for _ in range(20):
        base = _free_ports(1)[0]
        ports = list(range(base, base + count))
        if ports[-1] > 65535:
            continue
        holders: List[socket.socket] = []
        try:
            for port in ports:
                holder = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                holder.bind(("127.0.0.1", port))
                holder.listen(1)
                holders.append(holder)
            return ports
        except OSError:
            pass
        finally:
            for holder in holders:
                holder.close()
    raise RuntimeError("could not reserve adjacent test ports")


def _foreign_server(port: int) -> ThreadingHTTPServer:
    server = ThreadingHTTPServer(("127.0.0.1", port), ForeignHandler)
    server.daemon_threads = True
    threading.Thread(target=server.serve_forever,
                     kwargs={"poll_interval": 0.05}, daemon=True).start()
    return server


def _webui() -> Any:
    return importlib.import_module("minerscan.webui")


class ConsoleStateTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.old = os.environ.get("SWEETSPOT_STATE_DIR")
        os.environ["SWEETSPOT_STATE_DIR"] = self.tmp.name

    def tearDown(self):
        if self.old is None:
            os.environ.pop("SWEETSPOT_STATE_DIR", None)
        else:
            os.environ["SWEETSPOT_STATE_DIR"] = self.old
        self.tmp.cleanup()

    def test_state_and_log_live_in_writable_user_data_dir(self):
        state = importlib.import_module("minerscan.console_state")
        self.assertEqual(os.path.abspath(state.state_dir()), os.path.abspath(self.tmp.name))
        self.assertTrue(state.log_path().startswith(self.tmp.name))
        self.assertTrue(state.state_path().startswith(self.tmp.name))

    def test_state_round_trip_and_pid_guarded_clear(self):
        state = importlib.import_module("minerscan.console_state")
        expected = {"pid": 4242, "port": 8766, "url": "http://127.0.0.1:8766/network"}
        state.write_state(expected)
        self.assertEqual(state.read_state(), expected)
        state.clear_state(9999)
        self.assertEqual(state.read_state(), expected)
        state.clear_state(4242)
        self.assertEqual(state.read_state(), {})

    def test_corrupt_state_is_tolerated(self):
        state = importlib.import_module("minerscan.console_state")
        with open(state.state_path(), "w", encoding="utf-8") as handle:
            handle.write("{not json")
        self.assertEqual(state.read_state(), {})

    def test_browser_url_is_recorded_for_tests(self):
        state = importlib.import_module("minerscan.console_state")
        browser_log = os.path.join(self.tmp.name, "browser.txt")
        old = os.environ.get("SWEETSPOT_BROWSER_LOG")
        os.environ["SWEETSPOT_BROWSER_LOG"] = browser_log
        try:
            state.record_browser_url("http://127.0.0.1:8767/network")
            with open(browser_log, "r", encoding="utf-8") as handle:
                self.assertIn("http://127.0.0.1:8767/network", handle.read())
        finally:
            if old is None:
                os.environ.pop("SWEETSPOT_BROWSER_LOG", None)
            else:
                os.environ["SWEETSPOT_BROWSER_LOG"] = old


class BindFirstTests(unittest.TestCase):
    def test_bind_uses_next_port_and_keeps_foreign_server_serving(self):
        webui = _webui()
        self.assertTrue(hasattr(webui, "ConsoleHTTPServer"), "missing ConsoleHTTPServer")
        self.assertTrue(hasattr(webui, "bind_console"), "missing bind-first bind_console()")
        self.assertFalse(webui.ConsoleHTTPServer.allow_reuse_address)
        requested, second, free = _contiguous_free_ports(3)
        foreign_first = _foreign_server(requested)
        foreign_second = _foreign_server(second)
        old_tries = getattr(webui, "PORT_FALLBACK_COUNT", 8)
        webui.PORT_FALLBACK_COUNT = 3
        httpd = None
        try:
            httpd, actual = webui.bind_console("127.0.0.1", requested, ForeignHandler)
            self.assertEqual(actual, free)
            for port in (requested, second):
                conn = http.client.HTTPConnection("127.0.0.1", port, timeout=2)
                try:
                    conn.request("GET", "/")
                    response = conn.getresponse()
                    self.assertEqual(response.status, 200)
                    self.assertTrue(str(response.getheader("Server") or "").startswith("ForeignProgram"))
                    response.read()
                finally:
                    conn.close()
        finally:
            webui.PORT_FALLBACK_COUNT = old_tries
            if httpd is not None:
                httpd.server_close()
            foreign_first.shutdown()
            foreign_first.server_close()
            foreign_second.shutdown()
            foreign_second.server_close()

    def test_wildcard_bind_is_refused_instead_of_exposing_control_routes(self):
        webui = _webui()
        requested = _free_ports(1)[0]
        with self.assertRaises(ValueError) as caught:
            webui.bind_console("0.0.0.0", requested, ForeignHandler)
        self.assertIn("loopback", str(caught.exception).lower())

    def test_port_zero_fallback_after_one_busy_port(self):
        webui = _webui()
        requested = _free_ports(1)[0]
        foreign = _foreign_server(requested)
        old_tries = getattr(webui, "PORT_FALLBACK_COUNT", 8)
        webui.PORT_FALLBACK_COUNT = 1
        httpd = None
        try:
            httpd, actual = webui.bind_console("127.0.0.1", requested, ForeignHandler)
            self.assertGreater(actual, 0)
            self.assertNotEqual(actual, requested)
        finally:
            webui.PORT_FALLBACK_COUNT = old_tries
            if httpd is not None:
                httpd.server_close()
            foreign.shutdown()
            foreign.server_close()

    def test_disable_port_zero_forces_clear_bind_failure(self):
        webui = _webui()
        requested = _free_ports(1)[0]
        foreign = _foreign_server(requested)
        old_tries = getattr(webui, "PORT_FALLBACK_COUNT", 8)
        old_disable = os.environ.get("SWEETSPOT_DISABLE_PORT_ZERO")
        webui.PORT_FALLBACK_COUNT = 1
        os.environ["SWEETSPOT_DISABLE_PORT_ZERO"] = "1"
        try:
            with self.assertRaises(OSError) as caught:
                webui.bind_console("127.0.0.1", requested, ForeignHandler)
            self.assertIn(str(requested), str(caught.exception))
        finally:
            webui.PORT_FALLBACK_COUNT = old_tries
            if old_disable is None:
                os.environ.pop("SWEETSPOT_DISABLE_PORT_ZERO", None)
            else:
                os.environ["SWEETSPOT_DISABLE_PORT_ZERO"] = old_disable
            foreign.shutdown()
            foreign.server_close()

    def test_bind_error_reports_every_attempt(self):
        webui = _webui()
        ports = _contiguous_free_ports(2)
        foreign = _foreign_server(ports[0])
        old_tries = getattr(webui, "PORT_FALLBACK_COUNT", 8)
        webui.PORT_FALLBACK_COUNT = 1
        try:
            with self.assertRaises(Exception) as caught:
                webui.bind_console("127.0.0.1", ports[0], ForeignHandler,
                                   allow_port_zero=False)
            self.assertIn(str(ports[0]), str(caught.exception))
        finally:
            webui.PORT_FALLBACK_COUNT = old_tries
            foreign.shutdown()
            foreign.server_close()


class UrlPropagationTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.old_state = os.environ.get("SWEETSPOT_STATE_DIR")
        os.environ["SWEETSPOT_STATE_DIR"] = self.tmp.name

    def tearDown(self):
        if self.old_state is None:
            os.environ.pop("SWEETSPOT_STATE_DIR", None)
        else:
            os.environ["SWEETSPOT_STATE_DIR"] = self.old_state
        self.tmp.cleanup()

    def test_phone_card_uses_actual_bound_port_without_host_header(self):
        webui = _webui()
        self.assertTrue(hasattr(webui, "BOUND_PORT"), "missing BOUND_PORT")
        old_port = webui.BOUND_PORT
        old_wifi = getattr(webui, "_wifi_name", None)
        webui._wifi_name = lambda: ""
        webui.BOUND_PORT = 9876
        try:
            self.assertIn("http://127.0.0.1:9876/miner/192.0.2.10",
                          webui.phone_card("192.0.2.10", ""))
        finally:
            webui.BOUND_PORT = old_port
            if old_wifi is None:
                delattr(webui, "_wifi_name")
            else:
                webui._wifi_name = old_wifi

    def test_bound_port_wins_over_host_header(self):
        webui = _webui()
        old_port = webui.BOUND_PORT
        old_wifi = getattr(webui, "_wifi_name", None)
        webui._wifi_name = lambda: ""
        webui.BOUND_PORT = 9876
        try:
            card = webui.phone_card("192.0.2.10", "phone.local:7654")
            self.assertIn("http://127.0.0.1:9876/miner/192.0.2.10", card)
            self.assertNotIn(":7654", card)
        finally:
            webui.BOUND_PORT = old_port
            if old_wifi is None:
                delattr(webui, "_wifi_name")
            else:
                webui._wifi_name = old_wifi

    def test_browser_host_accepts_loopback_only(self):
        webui = _webui()
        self.assertTrue(hasattr(webui, "browser_host"))
        self.assertEqual(webui.browser_host("127.0.0.1"), "127.0.0.1")
        self.assertEqual(webui.browser_host("localhost"), "localhost")
        for host in ("::1", "[::1]", "127.0.0.2", "0.0.0.0", "::", "*"):
            with self.subTest(host=host):
                with self.assertRaises(ValueError):
                    webui.browser_host(host)

    def test_open_browser_records_actual_url(self):
        webui = _webui()
        self.assertTrue(hasattr(webui, "open_browser_url"))
        with tempfile.TemporaryDirectory() as tmp:
            old = os.environ.get("SWEETSPOT_BROWSER_LOG")
            old_open = webui.webbrowser.open
            opened: List[str] = []
            os.environ["SWEETSPOT_BROWSER_LOG"] = os.path.join(tmp, "browser.txt")
            webui.webbrowser.open = lambda url: opened.append(url) or True
            try:
                url = "http://127.0.0.1:8769/network"
                webui.open_browser_url(url)
                self.assertEqual(opened, [url])
                with open(os.environ["SWEETSPOT_BROWSER_LOG"], "r", encoding="utf-8") as handle:
                    self.assertIn(url, handle.read())
            finally:
                webui.webbrowser.open = old_open
                if old is None:
                    os.environ.pop("SWEETSPOT_BROWSER_LOG", None)
                else:
                    os.environ["SWEETSPOT_BROWSER_LOG"] = old

    def test_no_browser_switch_still_records_url(self):
        webui = _webui()
        old_no_browser = os.environ.get("SWEETSPOT_NO_BROWSER")
        old_open = webui.webbrowser.open
        opened: List[str] = []
        os.environ["SWEETSPOT_NO_BROWSER"] = "1"
        webui.webbrowser.open = lambda url: opened.append(url) or True
        try:
            url = "http://127.0.0.1:8770/network"
            importlib.import_module("minerscan.console_state").write_state(
                {"pid": 4242, "port": 8770, "url": url})
            webui.open_browser_url(url)
            self.assertEqual(opened, [], "test switch must not open a browser tab")
            state = importlib.import_module("minerscan.console_state").read_state()
            self.assertEqual(state.get("browser_url"), url)
        finally:
            webui.webbrowser.open = old_open
            if old_no_browser is None:
                os.environ.pop("SWEETSPOT_NO_BROWSER", None)
            else:
                os.environ["SWEETSPOT_NO_BROWSER"] = old_no_browser


class ServeIntegrationTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.old_state = os.environ.get("SWEETSPOT_STATE_DIR")
        self.old_browser = os.environ.get("SWEETSPOT_BROWSER_LOG")
        self.old_log = os.environ.get("SWEETSPOT_CONSOLE_LOG")
        os.environ["SWEETSPOT_STATE_DIR"] = self.tmp.name
        os.environ["SWEETSPOT_BROWSER_LOG"] = os.path.join(self.tmp.name, "browser.txt")
        os.environ["SWEETSPOT_CONSOLE_LOG"] = os.path.join(self.tmp.name, "console.log")

    def tearDown(self):
        for key, old in (("SWEETSPOT_STATE_DIR", self.old_state),
                         ("SWEETSPOT_BROWSER_LOG", self.old_browser),
                         ("SWEETSPOT_CONSOLE_LOG", self.old_log)):
            if old is None:
                os.environ.pop(key, None)
            else:
                os.environ[key] = old
        self.tmp.cleanup()

    def test_serve_falls_back_records_state_and_opens_actual_url(self):
        webui = _webui()
        preferred = _free_ports(1)[0]
        foreign = _foreign_server(preferred)
        old_tries = getattr(webui, "PORT_FALLBACK_COUNT", 8)
        old_forever = webui.ConsoleHTTPServer.serve_forever
        old_stop = webui.minerlog.stop_all
        old_open = webui.webbrowser.open
        console_state = importlib.import_module("minerscan.console_state")
        opened: List[str] = []
        captured: dict = {}
        webui.PORT_FALLBACK_COUNT = 1
        def fake_forever(self, *args, **kwargs):
            captured.update(console_state.read_state())
            raise KeyboardInterrupt()
        webui.ConsoleHTTPServer.serve_forever = fake_forever
        webui.minerlog.stop_all = lambda: None
        webui.webbrowser.open = lambda url: opened.append(url) or True
        try:
            code = webui.serve("127.0.0.1", preferred, open_browser=True)
            self.assertEqual(code, 0)
            self.assertNotEqual(captured.get("port"), preferred)
            self.assertGreater(int(captured.get("launcher_pid", 0)), 0,
                               "onefile bootloader PID must be recorded too")
            self.assertIn(str(captured["port"]), captured["url"])
            self.assertEqual(opened, [captured["url"]])
            with open(os.environ["SWEETSPOT_BROWSER_LOG"], "r", encoding="utf-8") as handle:
                self.assertIn(captured["url"], handle.read())
            self.assertEqual(console_state.read_state(), {}, "state must be cleared on shutdown")
        finally:
            webui.PORT_FALLBACK_COUNT = old_tries
            webui.ConsoleHTTPServer.serve_forever = old_forever
            webui.minerlog.stop_all = old_stop
            webui.webbrowser.open = old_open
            foreign.shutdown()
            foreign.server_close()

    def test_report_preparation_sees_a_serving_console_for_double_start(self):
        webui = _webui()
        port = _free_ports(1)[0]
        expected = f"http://127.0.0.1:{port}/network"
        old_bind = webui.bind_console
        old_stop = webui.minerlog.stop_all
        done = threading.Event()
        captured: dict = {}
        thread = None

        def capture_bind(*args, **kwargs):
            httpd, actual = old_bind(*args, **kwargs)
            captured["httpd"] = httpd
            return httpd, actual

        def slow_report(base):
            captured["found"] = webui.find_running_console(
                "127.0.0.1", port, None, timeout=3.0)
            done.set()

        webui.bind_console = capture_bind
        webui.minerlog.stop_all = lambda: None
        try:
            thread = threading.Thread(
                target=lambda: captured.update(
                    code=webui.serve("127.0.0.1", port, on_bound=slow_report)),
                daemon=True,
            )
            thread.start()
            self.assertTrue(done.wait(10), "report work never ran")
            self.assertEqual(captured.get("found"), expected,
                             "double-start must see the bound console already serving")
        finally:
            httpd = captured.get("httpd")
            if httpd is not None:
                httpd.shutdown()
                httpd.server_close()
            if thread is not None:
                thread.join(timeout=10)
            webui.bind_console = old_bind
            webui.minerlog.stop_all = old_stop

    def test_serve_writes_bind_error_and_attempted_ports_to_log(self):
        webui = _webui()
        old_bind = webui.bind_console
        old_forever = webui.ConsoleHTTPServer.serve_forever
        def fail_bind(host, requested, handler, **kwargs):
            raise OSError(f"busy {host}:{requested}; tried 8765, 8766, 8767, 0")
        webui.bind_console = fail_bind
        try:
            code = webui.serve("127.0.0.1", 8765)
            self.assertEqual(code, 2)
            with open(os.environ["SWEETSPOT_CONSOLE_LOG"], "r", encoding="utf-8") as handle:
                text = handle.read()
            self.assertIn("busy 127.0.0.1:8765", text)
            self.assertIn("8767", text)
        finally:
            webui.bind_console = old_bind
            webui.ConsoleHTTPServer.serve_forever = old_forever


class SweetspotUrlTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.old = os.environ.get("SWEETSPOT_STATE_DIR")
        os.environ["SWEETSPOT_STATE_DIR"] = self.tmp.name

    def tearDown(self):
        if self.old is None:
            os.environ.pop("SWEETSPOT_STATE_DIR", None)
        else:
            os.environ["SWEETSPOT_STATE_DIR"] = self.old
        self.tmp.cleanup()

    def test_default_report_url_uses_recorded_console_port(self):
        sweetspot = importlib.import_module("sweetspot")
        state = importlib.import_module("minerscan.console_state")
        self.assertTrue(hasattr(sweetspot, "_default_console_url"))
        state.write_state({"pid": 4242, "port": 8768,
                           "url": "http://127.0.0.1:8768/network"})
        self.assertEqual(sweetspot._default_console_url(),
                         "http://127.0.0.1:8768/network")


class DoubleStartTests(unittest.TestCase):
    def test_find_running_console_uses_server_identity(self):
        webui = _webui()
        self.assertTrue(hasattr(webui, "find_running_console"))
        handler = type("HandlerForFind", (BaseHTTPRequestHandler,), {
            "protocol_version": "HTTP/1.1",
            "server_version": "SweetspotConsole/1.0",
            "do_GET": lambda self: self.send_response(200) or self.end_headers(),
            "do_HEAD": lambda self: self.send_response(200) or self.end_headers(),
            "log_message": lambda self, fmt, *args: None,
        })
        server = webui.ConsoleHTTPServer(("127.0.0.1", 0), handler)
        threading.Thread(target=server.serve_forever,
                         kwargs={"poll_interval": 0.05}, daemon=True).start()
        port = int(server.server_address[1])
        try:
            found = webui.find_running_console(
                "127.0.0.1", port,
                {"url": f"http://127.0.0.1:{port}/network"}, timeout=1.0,
            )
            self.assertEqual(found, f"http://127.0.0.1:{port}/network")
        finally:
            server.shutdown()
            server.server_close()

    def test_foreign_program_is_not_an_existing_console(self):
        webui = _webui()
        first = _free_ports(1)[0]
        foreign = _foreign_server(first)
        try:
            self.assertEqual(webui.find_running_console("127.0.0.1", first, None, timeout=1.0), "")
        finally:
            foreign.shutdown()
            foreign.server_close()


class LauncherSafetyTests(unittest.TestCase):
    @staticmethod
    def _read(name: str) -> str:
        with open(os.path.join(ROOT, name), "r", encoding="utf-8",
                  errors="replace") as handle:
            return handle.read()

    def test_launchers_have_no_foreign_process_kill(self):
        for name in ("Open-Console.bat", "Stop-Console.bat"):
            text = self._read(name)
            self.assertNotIn("http.server", text,
                             f"{name} still contains a stale static-server kill")
            self.assertIn("console-state.json", text,
                          f"{name} does not use recorded console state")
            self.assertNotIn("$stateFile='%", text,
                             f"{name} interpolates paths into PowerShell quotes")

    def test_open_launcher_cleans_only_its_own_child_on_failure(self):
        text = self._read("Open-Console.bat")
        self.assertNotIn("Stop-Process", text,
                         "startup launcher must never stop another program")
        self.assertIn("launcher_pid", text,
                      "onefile bootloader PID must be accepted for readiness")
        self.assertIn("Get-NetTCPConnection", text,
                      "console child must own the port before cleanup")
        self.assertIn("$env:PS_STATE", text, "state path must be quote-safe")
        self.assertIn("SWEETSPOT_NO_BROWSER", text,
                      "test harness must be able to suppress browser tabs")
        identity = text.index("Get-CimInstance", text.index("$deadline"))
        owner = text.index("Get-NetTCPConnection", identity)
        server = text.index("SweetspotConsole", owner)
        kill = text.index(".Kill()", server)
        self.assertLess(identity, owner)
        self.assertLess(owner, server)
        self.assertLess(server, kill,
                        "own child must be validated before .Kill()")

    def test_stop_launcher_validates_socket_owner_before_stopping(self):
        text = self._read("Stop-Console.bat")
        self.assertIn("TryParse", text, "malformed PIDs must be rejected safely")
        self.assertIn("Get-NetTCPConnection", text,
                      "recorded PID must own the console port")
        self.assertIn("OwningProcess", text,
                      "socket owner must match the recorded PID")
        self.assertIn("$env:PS_STATE", text, "state path must be quote-safe")
        parsed = text.index("TryParse")
        owner = text.index("Get-NetTCPConnection", parsed)
        server = text.index("SweetspotConsole", owner)
        stop = text.index("Stop-Process", server)
        self.assertLess(parsed, owner)
        self.assertLess(owner, server)
        self.assertLess(server, stop,
                        "identity checks must all precede Stop-Process")


if __name__ == "__main__":
    unittest.main(verbosity=2)
