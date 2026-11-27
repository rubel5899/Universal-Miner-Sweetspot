#!/usr/bin/env python3
"""End-to-end self-test using the fake miners in tools/mock_miner.py.

Runs entirely on 127.0.0.1 with short timings, so it takes well under a minute
and never touches real hardware.

    python tools/selftest.py
    python tools/selftest.py --full     # also tests dropout recovery

Exit code 0 when every check passes.
"""

from __future__ import annotations

import argparse
import builtins
import contextlib
import copy
import io
import json
import os
import re
import shutil
import socket
import sys
import tempfile
import threading
import traceback
import urllib.error
import urllib.request
from typing import Any, Dict, List

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
for path in (ROOT, HERE):
    if path not in sys.path:
        sys.path.insert(0, path)

import mock_miner  # noqa: E402
import sweetspot  # noqa: E402
from minerscan import detect as detect_mod  # noqa: E402
from minerscan import discover as discover_mod  # noqa: E402
from minerscan import brand as brand_mod  # noqa: E402
from minerscan import fingerprints as fingerprints_mod  # noqa: E402
from minerscan import qr as qr_mod  # noqa: E402
from minerscan import report, sweep  # noqa: E402
from minerscan import webui as webui_mod  # noqa: E402
from minerscan.adapters import cgminer as cgminer_mod  # noqa: E402
from minerscan.settings import DEFAULT_SETTINGS  # noqa: E402

PASSED: List[str] = []
FAILED: List[str] = []


def check(name: str, condition: Any, detail: str = "") -> bool:
    if condition:
        PASSED.append(name)
        print(f"  PASS  {name}")
        return True
    FAILED.append(f"{name}: {detail}")
    print(f"  FAIL  {name}  {detail}")
    return False


def fast_settings() -> Dict[str, Any]:
    settings = copy.deepcopy(DEFAULT_SETTINGS)
    settings["timing"] = {
        "settle_time_seconds": 0.5,
        "measure_time_seconds": 1.0,
        "samples_per_point": 2,
        "guard_poll_seconds": 1,
        "offline_grace_seconds": 2,
        "recover_wait_seconds": 12,
    }
    settings["plan"] = {"mode": "grid", "max_points": 40,
                        "coarse_voltage_points": 4, "frequency_points": 5}
    settings["axeos"].update({
        "frequency_ceiling": 900,
        "voltage_ceiling": 1250,
        "max_frequency_points": 3,
        "max_voltage_points": 3,
    })
    settings["braiinsos"]["max_power_points"] = 3
    # The shipped allowlist is empty on purpose.  The self-test injects the
    # exact mock identities so the writable paths can be exercised; the mock
    # device is a fixture, not a claim about real hardware.
    settings["support"] = {"verified": [
        {"manufacturer": "Bitaxe", "model": "gamma",
         "hardware_revision": "v2.0", "firmware": "v2.15.1"},
        {"manufacturer": "Bitmain", "model": "Antminer S19j Pro",
         "hardware_revision": "am2-s19jpro", "firmware": "v24.8.0"},
    ]}
    return settings


#: Exact identity the mock AxeOS board reports.
MOCK_AXEOS_IDENTITY = {
    "manufacturer": "Bitaxe",
    "model": "gamma",
    "hardware_revision": "v2.0",
    "firmware": "v2.15.1",
}


def verified_config(tmp: str, name: str = "verified-config.json",
                    identities: List[Dict[str, str]] | None = None) -> str:
    """Write a config that allowlists the mock identity for CLI tests.

    The shipped ``config.json`` is deliberately fail-closed, so any CLI test
    that expects a writable device has to opt the mock in explicitly.
    """
    payload = {"support": {"verified": identities or [dict(MOCK_AXEOS_IDENTITY)]}}
    path = os.path.join(tmp, name)
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(payload, fh)
    return path


# ---------------------------------------------------------------------- checks
def test_axeos(tmp: str) -> None:
    print("\n== AxeOS / ESP-Miner ==")
    server, _, sim = mock_miner.start_http("axeos", sim=mock_miner.Sim(500, 1100, 0))
    host, port = server.server_address
    target = f"{host}:{port}"
    settings = fast_settings()
    try:
        detection = detect_mod.detect(target, settings=settings, verbose=False)
        check("detected family is axeos", detection.info.family == "axeos", detection.info.family)
        check("open source flagged", detection.info.open_source is True)
        check("programmable flagged", detection.programmable is True,
              f"auth={detection.auth_required} caps={bool(detection.capabilities)}")
        check("high confidence", detection.confidence == "high", detection.confidence)

        caps = detection.capabilities
        check("has capabilities", caps is not None)
        if caps is None:
            return
        knob_keys = {knob.key for knob in caps.knobs}
        check("frequency + voltage knobs discovered",
              knob_keys == {"frequency", "coreVoltage"}, str(knob_keys))
        freq = caps.knob("frequency")
        volt = caps.knob("coreVoltage")
        check("frequency limits come from the firmware",
              freq is not None and freq.minimum >= 500 and freq.maximum >= freq.minimum,
              f"{freq.minimum if freq else None}-{freq.maximum if freq else None}")
        check("frequency values are clipped to the tool window",
              freq is not None and freq.values and freq.values[0] >= 500,
              str(freq.values if freq else None))
        check("voltage limits come from the firmware",
              volt is not None and volt.minimum >= 1000,
              f"{volt.minimum if volt else None}-{volt.maximum if volt else None}")
        check("voltage values are clipped to the tool window",
              volt is not None and volt.values and volt.values[0] >= 1000,
              str(volt.values if volt else None))
        check("declared default voltage kept", volt is not None and volt.default == 1150,
              str(volt.default if volt else None))

        planner = sweep.make_planner(caps, settings, mode="grid")
        device_path = sweetspot.save_device_config(detection, settings, planner, directory=tmp)
        check("device config written", os.path.exists(device_path), device_path)
        if os.path.exists(device_path):
            with open(device_path, "r", encoding="utf-8") as fh:
                saved = json.load(fh)
            plan = saved.get("sweep_plan") or {}
            check("device config contains a sweep plan", bool(plan.get("points")), str(plan)[:120])
            check("device config marks the firmware programmable",
                  (saved.get("detection") or {}).get("firmware", {}).get("programmable") is True)

        outdir = os.path.join(tmp, "axeos_run")
        engine = sweep.Engine(detection.adapter, caps, settings, outdir, planner)
        result = engine.run()
        check("sweep finished cleanly", result.code == 0, f"code={result.code} {result.message}")
        check("all planned points recorded", len(result.results) == len(planner.initial()),
              f"{len(result.results)} vs {len(planner.initial())}")
        verdicts = {row.get("verdict") for row in result.results}
        check("every point is OK", verdicts == {"OK"}, str(verdicts))
        check("original settings restored", result.restored is True, result.restore_error)
        check("mock is back at 500 MHz / 1100 mV",
              sim.frequency == 500 and sim.voltage == 1100,
              f"{sim.frequency}/{sim.voltage}")

        csv_path = os.path.join(outdir, "sweep.csv")
        check("sweep.csv written", os.path.exists(csv_path))
        if os.path.exists(csv_path):
            with open(csv_path, "r", encoding="utf-8") as fh:
                lines = [line for line in fh.read().splitlines() if line.strip()]
            check("sweep.csv has a header and one row per point",
                  len(lines) == len(result.results) + 1, f"{len(lines)} lines")

        run_path = os.path.join(outdir, "run.json")
        check("run.json written", os.path.exists(run_path))
        if os.path.exists(run_path):
            with open(run_path, "r", encoding="utf-8") as fh:
                state = json.load(fh)
            check("run.json says finished", state.get("status") == "finished", str(state.get("status")))
            check("run.json has the baseline and results",
                  bool(state.get("baseline")) and len(state.get("results") or []) == len(result.results))

        resume_engine = sweep.Engine(detection.adapter, caps, settings, outdir, planner)
        resumed = resume_engine.load_previous()
        check("resume reads the previous run",
              resumed and len(resume_engine.results) == len(result.results),
              f"{len(resume_engine.results)} results")
        check("resume does not repeat finished points",
              len(resume_engine.done) == len(result.results), str(len(resume_engine.done)))

        chosen = report.choose(result.results, "efficiency")
        check("a recommendation was chosen", chosen is not None)
        if chosen:
            check("recommendation has a real efficiency",
                  (chosen.get("j_per_th") or 0) > 0 and (chosen.get("hashrate_th") or 0) > 0,
                  str(chosen))
            best = min((row for row in result.results),
                       key=lambda row: row.get("j_per_th") or 1e9)
            check("recommendation is the most efficient point",
                  abs(float(chosen["j_per_th"]) - float(best["j_per_th"])) < 0.01)

        # A clean run never saves by itself: run.json must not name a saved
        # point until the explicit save step is asked for.
        with open(run_path, "r", encoding="utf-8") as fh:
            before_save = json.load(fh)
        check("a clean run does not save a winner automatically",
              not before_save.get("saved_point") and not before_save.get("saved_label"),
              str({k: before_save.get(k) for k in ("saved_point", "saved_label")}))

        ctx = {"detection": detection, "caps": caps, "run": result, "priority": "efficiency"}
        saved = sweetspot._save_best_point(detection, caps, result, outdir, "efficiency",
                                           assume_yes=True)
        check("a finished run saves its most efficient point",
              bool(saved and saved.get("point")), str(saved))
        if chosen and saved and saved.get("point"):
            check("the saved point is the recommended one",
                  float(saved["point"].get("frequency")) == float(chosen["frequency"]) and
                  float(saved["point"].get("coreVoltage")) == float(chosen["coreVoltage"]),
                  str(saved["point"]))
            check("the saved point is live on the miner",
                  sim.frequency == float(chosen["frequency"]) and
                  sim.voltage == float(chosen["coreVoltage"]),
                  f"{sim.frequency}/{sim.voltage}")
            with open(run_path, "r", encoding="utf-8") as fh:
                state = json.load(fh)
            check("run.json records the saved point",
                  bool(state.get("saved_point")) and bool(state.get("saved_label")) and
                  not state.get("save_error"),
                  str({k: state.get(k) for k in ("saved_point", "saved_label", "save_error")}))
        ctx["saved"] = saved
        paths = report.write_reports(outdir, ctx)
        check("text report written", os.path.exists(paths["text"]))
        check("html report written", os.path.exists(paths["html"]))
        if os.path.exists(paths["text"]):
            with open(paths["text"], "r", encoding="utf-8") as fh:
                text = fh.read()
            check("text report contains a recommendation", "RECOMMENDED" in text)
            check("text report lists the declared limits", "declared" in text.lower())
            check("text report says the winner is already applied", "ALREADY APPLIED" in text)
        if os.path.exists(paths["html"]):
            with open(paths["html"], "r", encoding="utf-8") as fh:
                page = fh.read()
            check("html report is real html", "<html>" in page and "Sweet-Spot" in page)
            check("html report shows the brand gif",
                  "brand-gif" in page or not brand_mod.gif_path(), page[:120])
            check("html report shows the saved point", "Saved to miner" in page)
    finally:
        server.shutdown()
        server.server_close()


def test_failed_run(tmp: str) -> None:
    print("\n== a run with no usable data still writes a report ==")
    sim = mock_miner.Sim(500, 1100, 0)
    sim.no_work = True
    server, _, _ = mock_miner.start_http("axeos", sim=sim)
    host, port = server.server_address
    settings = fast_settings()
    try:
        detection = detect_mod.detect(f"{host}:{port}", settings=settings, verbose=False)
        caps = detection.capabilities
        if not check("capabilities available", caps is not None):
            return
        planner = sweep.make_planner(caps, settings, mode="grid")
        outdir = os.path.join(tmp, "empty_run")
        engine = sweep.Engine(detection.adapter, caps, settings, outdir, planner)
        result = engine.run()
        check("run reports a failure code", result.code in (2, 3, 4), str(result.code))
        check("run explains itself", bool(result.message or result.stop_reason), result.message)
        check("run.json still written", os.path.exists(os.path.join(outdir, "run.json")))
        ctx = {"detection": detection, "caps": caps, "run": result, "priority": "efficiency"}
        paths = report.write_reports(outdir, ctx)
        with open(paths["text"], "r", encoding="utf-8") as fh:
            text = fh.read()
        check("report says NO RECOMMENDATION", "NO RECOMMENDATION" in text)
        check("nothing was written to the device", sim.writes == 0, str(sim.writes))
    finally:
        server.shutdown()
        server.server_close()


def test_guard(tmp: str) -> None:
    print("\n== safety guard stops a hot point ==")
    server, _, sim = mock_miner.start_http("axeos", sim=mock_miner.Sim(500, 1100, 0))
    host, port = server.server_address
    settings = fast_settings()
    settings["safety"]["max_asic_temp_c"] = 50
    settings["axeos"]["max_voltage_points"] = 2
    try:
        detection = detect_mod.detect(f"{host}:{port}", settings=settings, verbose=False)
        caps = detection.capabilities
        if not check("capabilities available", caps is not None):
            return
        planner = sweep.make_planner(caps, settings, mode="grid")
        outdir = os.path.join(tmp, "guard_run")
        engine = sweep.Engine(detection.adapter, caps, settings, outdir, planner)
        result = engine.run()
        check("sweep stopped early", len(result.results) < len(planner.initial()),
              f"{len(result.results)} points")
        check("stop reason mentions the temperature",
              "50C" in (result.stop_reason or ""), result.stop_reason)
        check("a guard verdict was recorded",
              any(row.get("verdict") == "GUARD" for row in result.results),
              str([row.get("verdict") for row in result.results]))
        check("restored after the guard trip", result.restored is True, result.restore_error)
        check("device back at its original setting",
              sim.frequency == 500 and sim.voltage == 1100, f"{sim.frequency}/{sim.voltage}")
        # A guard trip is not a clean run: nothing may be saved and the miner
        # must stay on the settings it booted with.
        saved = sweetspot._save_best_point(detection, caps, result, outdir, "efficiency",
                                           assume_yes=True)
        check("a stopped run saves nothing", saved is None, str(saved))
        check("device still at its original setting after the guard trip",
              sim.frequency == 500 and sim.voltage == 1100 and sim.restored,
              f"{sim.frequency}/{sim.voltage} restored={sim.restored}")
        check("csv written for the partial run",
              os.path.exists(os.path.join(outdir, "sweep.csv")))
    finally:
        server.shutdown()
        server.server_close()


def test_braiinsos(tmp: str) -> None:
    print("\n== BraiinsOS / BOS+ ==")
    sim = mock_miner.Sim(500, 1100, 1200)
    server, _, _ = mock_miner.start_http("braiinsos", sim=sim)
    host, port = server.server_address
    settings = fast_settings()
    try:
        detection = detect_mod.detect(f"{host}:{port}", settings=settings, verbose=False)
        check("detected family is braiinsos", detection.info.family == "braiinsos", detection.info.family)
        check("open source flagged", detection.info.open_source is True)
        check("programmable flagged", detection.programmable is True, str(detection.warnings))
        caps = detection.capabilities
        if not check("capabilities available", caps is not None):
            return
        check("one power-target knob", [k.key for k in caps.knobs] == ["power_target"],
              str([k.key for k in caps.knobs]))
        knob = caps.knob("power_target")
        check("power targets come from the efficiency profile",
              knob is not None and len(knob.values) == 3, str(knob.values if knob else None))
        check("power limits come from the firmware constraints",
              knob is not None and knob.minimum == 400 and knob.maximum == 3600,
              f"{knob.minimum if knob else None}-{knob.maximum if knob else None}")
        check("no false power cap on a power-target device", caps.max_power_w is None,
              str(caps.max_power_w))

        planner = sweep.make_planner(caps, settings, mode="auto")
        check("auto planner falls back to grid for one knob",
              isinstance(planner, sweep.GridPlanner), type(planner).__name__)
        outdir = os.path.join(tmp, "braiins_run")
        engine = sweep.Engine(detection.adapter, caps, settings, outdir, planner)
        result = engine.run()
        check("braiins sweep finished", result.code == 0, f"code={result.code} {result.message}")
        check("power targets measured", len(result.results) == len(knob.values),
              str(len(result.results)))
        check("original power target restored", result.restored and sim.power_target == 1200,
              f"{sim.power_target}")
        ctx = {"detection": detection, "caps": caps, "run": result, "priority": "efficiency"}
        report.write_reports(outdir, ctx)
        with open(os.path.join(outdir, "FINAL_RECOMMENDATION.txt"), "r", encoding="utf-8") as fh:
            text = fh.read()
        check("braiins report suggests a watt target", "Power target" in text)
    finally:
        server.shutdown()
        server.server_close()


def test_auth(tmp: str) -> None:
    print("\n== closed login (BraiinsOS with a password) ==")
    server, _, _ = mock_miner.start_http("braiinsos", sim=mock_miner.Sim(500, 1100, 1200),
                                         auth="root:x")
    host, port = server.server_address
    settings = fast_settings()
    # Credentials only unlock the login; writes still require an exact verified
    # identity.  This fixture supplies one test-only entry for the mock miner.
    settings["support"] = {"verified": [{
        "manufacturer": "Bitmain",
        "model": "Antminer S19j Pro",
        "hardware_revision": "am2-s19jpro",
        "firmware": "v24.8.0",
    }]}
    try:
        detection = detect_mod.detect(f"{host}:{port}", settings=settings, verbose=False)
        check("auth is detected", detection.auth_required is True)
        check("auth blocks the sweep", detection.programmable is False)
        code = sweetspot.main(["--config", os.path.join(ROOT, "config.json"), "scan",
                               f"{host}:{port}", "--no-save", "--no-preflight"])
        check("scan exits with the auth code", code == 6, str(code))

        detection_ok = detect_mod.detect(f"{host}:{port}", user="root", password="x",
                                         settings=settings, verbose=False)
        check("credentials unlock the device",
              detection_ok.programmable is True and detection_ok.info.family == "braiinsos",
              f"{detection_ok.programmable} {detection_ok.info.family}")
    finally:
        server.shutdown()
        server.server_close()


def test_closed(tmp: str) -> None:
    print("\n== closed-source firmware ==")
    server, _, _ = mock_miner.start_http("closed", sim=mock_miner.Sim(500, 1100, 0))
    host, port = server.server_address
    settings = fast_settings()
    try:
        detection = detect_mod.detect(f"{host}:{port}", settings=settings, verbose=False)
        check("detected as Bitmain-style firmware", detection.info.family == "bitmain",
              detection.info.family)
        check("marked as not open source", detection.info.open_source is False)
        check("marked as not programmable", detection.programmable is False)
        code = sweetspot.main(["--config", os.path.join(ROOT, "config.json"), "scan",
                               f"{host}:{port}", "--no-save", "--no-preflight"])
        check("scan refuses with code 5", code == 5, str(code))
    finally:
        server.shutdown()
        server.server_close()


def test_cgminer(tmp: str) -> None:
    print("\n== CGMiner (open source, read-only API) ==")
    try:
        server, _ = mock_miner.start_cgminer(port=4028)
    except OSError as exc:
        print(f"  SKIP  port 4028 is busy ({exc})")
        return
    try:
        detection = detect_mod.detect("127.0.0.1", settings=fast_settings(), verbose=False)
        check("detected as CGMiner", detection.info.family == "cgminer", detection.info.family)
        check("CGMiner is open source", detection.info.open_source is True)
        check("CGMiner is not programmable", detection.programmable is False)
        check("CGMiner telemetry is readable",
              detection.adapter is not None and detection.adapter.read().hashrate_ghs > 0)
        code = sweetspot.main(["--config", os.path.join(ROOT, "config.json"), "scan",
                               "127.0.0.1", "--no-save", "--no-preflight"])
        check("scan refuses with code 5", code == 5, str(code))

        # A stock closed firmware that also runs a CGMiner stats port must be
        # reported as that closed firmware, not as an open-source cgminer build.
        check("stats identify Avalon firmware",
              cgminer_mod.vendor_from_text("ID[AVALON0] BVer[Nano3s-TEST-0001]") == "avalon")
        check("stats identify Bitmain firmware",
              cgminer_mod.vendor_from_text("Type[Antminer S19j Pro]") == "bitmain")
        check("plain cgminer has no vendor",
              cgminer_mod.vendor_from_text("Description[cgminer 4.11.1]") is None)
        check("'Avalon Device' title is classified as Avalon",
              fingerprints_mod.classify({"title": "Avalon Device"})["family"] == "avalon")
    finally:
        server.shutdown()
        server.server_close()


def test_unreachable(tmp: str) -> None:
    print("\n== nothing at the address ==")
    detection = detect_mod.detect("127.0.0.1:1", settings=fast_settings(), verbose=False)
    check("no open ports", detection.open_ports == [], str(detection.open_ports))
    check("an error message is produced", bool(detection.error), detection.error)
    code = sweetspot.main(["--config", os.path.join(ROOT, "config.json"), "scan",
                           "127.0.0.1:1", "--no-save", "--no-preflight"])
    check("scan exits with code 1", code == 1, str(code))


def test_dropout(tmp: str) -> None:
    print("\n== miner reboots in the middle of a sweep ==")
    sim = mock_miner.Sim(500, 1100, 0)
    sim.arm_drop(at=4, seconds=3)
    server, _, _ = mock_miner.start_http("axeos", sim=sim)
    host, port = server.server_address
    settings = fast_settings()
    settings["timing"]["recover_wait_seconds"] = 15
    try:
        detection = detect_mod.detect(f"{host}:{port}", settings=settings, verbose=False)
        caps = detection.capabilities
        if not check("capabilities available", caps is not None):
            return
        planner = sweep.make_planner(caps, settings, mode="grid")
        outdir = os.path.join(tmp, "drop_run")
        engine = sweep.Engine(detection.adapter, caps, settings, outdir, planner)
        result = engine.run()
        check("sweep survived the reboot", len(result.results) >= 5, str(len(result.results)))
        check("settings restored after the reboot", result.restored is True, result.restore_error)
        check("mock is back at its original setting",
              sim.frequency == 500 and sim.voltage == 1100, f"{sim.frequency}/{sim.voltage}")
        with open(os.path.join(outdir, "sweep.csv"), "r", encoding="utf-8") as fh:
            rows = [line for line in fh.read().splitlines() if line.strip()]
        check("csv kept every point across the reboot", len(rows) == len(result.results) + 1,
              f"{len(rows)} lines")
    finally:
        server.shutdown()
        server.server_close()


def test_cli_json(tmp: str) -> None:
    print("\n== scan --json output ==")
    server, _, _ = mock_miner.start_http("axeos", sim=mock_miner.Sim(500, 1100, 0))
    host, port = server.server_address
    buffer = io.StringIO()
    try:
        with contextlib.redirect_stdout(buffer):
            code = sweetspot.main(["--config", verified_config(tmp), "scan",
                                   f"{host}:{port}", "--json", "--no-save"])
        check("scan --json exits 0", code == 0, str(code))
        payload = json.loads(buffer.getvalue())
        check("json has the firmware family", payload.get("firmware", {}).get("family") == "axeos")
        check("json has capabilities", bool((payload.get("capabilities") or {}).get("knobs")))
        check("json is marked programmable",
              (payload.get("firmware") or {}).get("programmable") is True)
    except (ValueError, TypeError) as exc:
        check("scan --json produced valid json", False, f"{exc}: {buffer.getvalue()[:200]}")
    finally:
        server.shutdown()
        server.server_close()


def test_discover(tmp: str) -> None:
    print("\n== finding miners on a network ==")
    settings = fast_settings()

    server, _, sim = mock_miner.start_http("axeos", sim=mock_miner.Sim(500, 1100, 0))
    host, port = server.server_address
    try:
        found = discover_mod.discover(
            subnets=["127.0.0.1/32"], ports=[port], settings=settings, verbose=False
        )
        check("discovery finds the miner", len(found.miners) == 1, str(found.summary()))
        if found.miners:
            miner = found.miners[0]
            check("discovered target keeps the port", miner.target == f"127.0.0.1:{port}", miner.target)
            check("discovered firmware is axeos", miner.family == "axeos", miner.family)
            check("discovered miner is programmable", miner.programmable is True)
            table = "\n".join(discover_mod.format_list(found))
            check("table shows the miner", "AxeOS" in table and "127.0.0.1" in table, table[:160])
            html_doc = discover_mod.build_html(found)
            check("html report names the miner",
                  "AxeOS" in html_doc and "127.0.0.1" in html_doc and "<table>" in html_doc)
            check("html report shows declared limits",
                  "Frequency" in html_doc and "Core voltage" in html_doc, html_doc[:160])
            check("html report is self-contained",
                  "<style>" in html_doc and "src=\"http" not in html_doc)
            check("html report shows the brand gif",
                  "brand-gif" in html_doc or not brand_mod.gif_path())
            check("brand gif is inlined, not linked",
                  "data:image/gif;base64," in html_doc or not brand_mod.gif_path())
        check("discovery wrote nothing to the device", sim.writes == 0, str(sim.writes))

        html_path = os.path.join(tmp, "network-report.html")
        buffer = io.StringIO()
        original_input = builtins.input
        builtins.input = lambda *args, **kwargs: "q"
        try:
            with contextlib.redirect_stdout(buffer):
                code = sweetspot.main(["--config", os.path.join(ROOT, "config.json"), "discover",
                                       "--subnet", "127.0.0.1/32", "--ports", str(port),
                                       "--html", html_path, "--no-save"])
        finally:
            builtins.input = original_input
        check("discover --html exits 0", code == 0, str(code))
        check("discover --html writes the file",
              os.path.exists(html_path) and os.path.getsize(html_path) > 500, html_path)
        if os.path.exists(html_path):
            with open(html_path, "r", encoding="utf-8") as fh:
                written = fh.read()
            check("written html contains the miner", "AxeOS" in written and "127.0.0.1" in written)

        # A console whose generated report went missing must be able to rebuild
        # it without a human at the keyboard: no picker, no sweep.
        auto_path = os.path.join(tmp, "auto-network-report.html")
        def refuse_input(*args, **kwargs):
            raise AssertionError("discover --no-picker must not prompt")
        builtins.input = refuse_input
        try:
            with contextlib.redirect_stdout(io.StringIO()):
                code = sweetspot.main(["--config", os.path.join(ROOT, "config.json"), "discover",
                                       "--subnet", "127.0.0.1/32", "--ports", str(port),
                                       "--html", auto_path, "--no-save", "--no-picker"])
        finally:
            builtins.input = original_input
        check("discover --no-picker exits 0", code == 0, str(code))
        check("discover --no-picker writes the report",
              os.path.isfile(auto_path) and os.path.getsize(auto_path) > 500, auto_path)

        buffer = io.StringIO()
        with contextlib.redirect_stdout(buffer):
            code = sweetspot.main(["--config", os.path.join(ROOT, "config.json"), "discover",
                                   "--subnet", "127.0.0.1/32", "--ports", str(port),
                                   "--json", "--no-save"])
        check("discover --json exits 0", code == 0, str(code))
        payload = json.loads(buffer.getvalue())
        check("discover --json lists the miner",
              len(payload.get("miners") or []) == 1, str(payload.get("miners"))[:120])
    finally:
        server.shutdown()
        server.server_close()

    server, _, sim = mock_miner.start_http("closed", sim=mock_miner.Sim(500, 1100, 0))
    host, port = server.server_address
    try:
        found = discover_mod.discover(
            subnets=["127.0.0.1/32"], ports=[port], settings=settings, verbose=False
        )
        check("discovery finds the closed-source miner", len(found.miners) == 1, str(found.summary()))
        if found.miners:
            miner = found.miners[0]
            check("closed firmware is identified", miner.family == "bitmain", miner.family)
            check("closed firmware is not open source", miner.open_source is False)
            check("closed firmware is not programmable", miner.programmable is False)
    finally:
        server.shutdown()
        server.server_close()

    empty = discover_mod.discover(
        subnets=["127.0.0.1/32"], ports=[1], settings=settings, verbose=False
    )
    check("empty network returns no miners", empty.miners == [], str(empty.summary()))
    check("empty network still reports the scan",
          empty.hosts_scanned == 1 and empty.hosts_answered == 0)
    code = sweetspot.main(["--config", os.path.join(ROOT, "config.json"), "discover",
                           "--subnet", "127.0.0.1/32", "--ports", "1", "--json", "--no-save"])
    check("discover exits 1 when nothing is found", code == 1, str(code))

    try:
        discover_mod.parse_subnet("198.51.0.0/16")
        check("oversized subnets are refused", False, "no error")
    except ValueError:
        check("oversized subnets are refused", True)


def test_console(tmp: str) -> None:
    print("\n== local web console with guarded miner controls ==")
    settings = fast_settings()

    server, _, sim = mock_miner.start_http("axeos", sim=mock_miner.Sim(500, 1100, 0))
    host, port = server.server_address
    target = f"{host}:{port}"
    httpd = None
    saved_report = webui_mod.report_path
    saved_collect = webui_mod.collect
    try:
        found = discover_mod.discover(
            subnets=["127.0.0.1/32"], ports=[port], settings=settings, verbose=False
        )
        check("console test found the miner", len(found.miners) == 1, str(found.summary()))
        if not found.miners:
            return

        plain = discover_mod.build_html(found)
        linked = discover_mod.build_html(found, console_url="http://127.0.0.1:8765/")
        check("report IP links are off by default",
              "iplink" not in plain and "<code>127.0.0.1</code>" in plain)
        check("console url makes the IP clickable",
              'class="iplink"' in linked
              and 'href="http://127.0.0.1:8765/miner/127.0.0.1"' in linked)
        check("console url keeps the report structure",
              linked.count("<table>") == plain.count("<table>")
              and linked.count("<style>") == plain.count("<style>")
              and linked.count("<tr>") == plain.count("<tr>"))

        # The saved report bakes in the console that wrote it.  When the
        # console serves that file from a different port - or was moved since
        # the scan - the baked-in origin must not send the click elsewhere.
        saved = webui_mod.localise_report_links(
            b'<a class="iplink" href="http://127.0.0.1:8765/miner/192.0.2.98" '
            b'target="_blank" rel="noopener"><code>192.0.2.98</code></a>'
            b'<a href="/minerlog/192.0.2.98">log</a>'
            b'<a href="/miner/192.0.2.99">already local</a>'
        )
        check("saved miner links are made console-relative",
              b'href="/miner/192.0.2.98"' in saved and b"127.0.0.1:8765" not in saved,
              saved.decode("utf-8", "replace"))
        check("firmware-log links keep their own route",
              b'href="/minerlog/192.0.2.98"' in saved)
        check("already local miner links are left alone",
              b'href="/miner/192.0.2.99"' in saved)

        # Serve the report exactly as ``discover`` wrote it: links to the
        # default console origin, while this console listens on another port.
        report_file = os.path.join(tmp, "console-network-report.html")
        with open(report_file, "w", encoding="utf-8") as fh:
            fh.write(linked)
        webui_mod.report_path = lambda: report_file

        real_collect = webui_mod.collect

        def fake_collect(ip: str, cfg: Dict[str, Any], timeout: float = 4.0) -> Dict[str, Any]:
            console = real_collect(f"{ip}:{port}", cfg, timeout)
            console["ip"] = ip
            console["target"] = f"{ip}:{port}"
            return console

        webui_mod.collect = fake_collect
        handler = type("TestConsoleHandler", (webui_mod.ConsoleHandler,),
                       {"settings": settings, "timeout": 4.0})
        httpd = webui_mod.ThreadingHTTPServer(("127.0.0.1", 0), handler)
        httpd.daemon_threads = True
        threading.Thread(target=httpd.serve_forever, kwargs={"poll_interval": 0.1},
                         daemon=True).start()
        base = f"http://127.0.0.1:{httpd.server_address[1]}"

        def fetch(path: str, method: str = "GET"):
            request = urllib.request.Request(base + path, method=method)
            try:
                with urllib.request.urlopen(request, timeout=25) as response:
                    return response.status, dict(response.headers), response.read()
            except urllib.error.HTTPError as exc:
                return exc.code, dict(exc.headers), exc.read()

        status, headers, body = fetch("/network")
        check("/network serves the report", status == 200 and b"Miners On This Network" in body, str(status))
        check("/network sets a restrictive CSP",
              "default-src 'none'" in headers.get("Content-Security-Policy", ""),
              headers.get("Content-Security-Policy", ""))

        status, headers, body = fetch("/network", "HEAD")
        check("HEAD /network returns headers only", status == 200 and body == b"", f"{status} {len(body)}")

        # The report on disk is written by ``discover`` and must stay exactly
        # what it wrote; the small activity indicator is added to the copy this
        # console serves, so a run in progress is visible beside each miner IP
        # without touching the generated file.
        with open(report_file, "rb") as fh:
            stored = fh.read()
        status, _, body = fetch("/network")
        decorated = body.decode("utf-8", "replace")
        check("/network adds the activity indicator to the served report",
              status == 200 and ".ul-status{display:inline-flex" in decorated
              and "ul-bb-build" in decorated and "/status?ip=" in decorated,
              str(status))
        check("/network uses the same building-blocks animation as the miner page",
              decorated.count("--sx:") == 4 and decorated.count("--tx:") == 4
              and "td .ul-status{width:26px;height:26px" in decorated
              and "ul-sp" not in decorated,
              str(decorated.count("--sx:")))
        # The cubes are carried into the page by that script as a JS string, so
        # the quoting around it has to stay single quotes; a double-quoted
        # placeholder would silently break the whole script in the browser.
        check("/network script embeds the cubes as a valid JS string",
              "span.innerHTML = '<span class=\"ul-blocks\" aria-hidden=\"true\">"
              in decorated)
        check("/network keeps the miner IP clickable",
              'href="/miner/127.0.0.1"' in decorated)
        with open(report_file, "rb") as fh:
            check("the generated report file is left byte-for-byte untouched",
                  fh.read() == stored)
        check("the activity indicator is added only once",
              webui_mod.inject_activity(body) == body)

        # A click on a detected miner's IP, followed exactly as the browser
        # would from the served report.  The report was written for
        # http://127.0.0.1:8765 while this console listens on another port, so
        # this is the navigation the user actually performs: report -> IP link
        # -> that miner's sweet-spot page.
        status, _, body = fetch("/network")
        served = body.decode("utf-8", "replace")
        clicked = re.search(r'<a class="iplink" href="([^"]+)"', served)
        href = clicked.group(1) if clicked else ""
        check("the served report offers a clickable miner IP", bool(href), served[:200])
        check("the miner IP link stays on this console", href == "/miner/127.0.0.1", href)
        status, _, body = fetch(href or "/miner/127.0.0.1")
        landed = body.decode("utf-8", "replace")
        check("clicking the miner IP opens its sweet-spot page",
              status == 200 and "Sweet-spot console" in landed, str(status))
        check("the opened page belongs to the clicked miner",
              '<span class="ip">127.0.0.1' in landed,
              landed[landed.find('class="ip"'):landed.find('class="ip"') + 40])
        check("the page shows the building-blocks indicator beside the IP",
              landed.count("--sx:") == 4 and landed.count("--tx:") == 4
              and 'class="ul-blocks"' in landed and "ul-bb-build" in landed,
              str(landed.count("--sx:")))
        check("an idle miner is not drawn as running",
              'class="ul-status is-' in landed and "ul-status is-running" not in landed)
        check("the page paints the indicator from the real run state",
              "d.activity" in landed and "setActivity" in landed)
        check("the opened page can start the sweet spot test",
              'id="startBtn"' in landed and "Start Sweet Spot" in landed)
        # Saving is a separate, explicitly confirmed step: the page offers a
        # Save button but never saves just because a run finished.
        check("the page offers an explicit Save button",
              'id="saveBtn"' in landed and "Save best point" in landed,
              landed[landed.find('id="saveBtn"') - 50:landed.find('id="saveBtn"') + 60])
        check("saving the best point asks for confirmation",
              "confirm(" in landed and "/save" in landed)
        check("the page says nothing is saved automatically",
              "Nothing is saved automatically" in landed)
        check("the page auto-opens the report when a run finishes",
              "openReportOnce" in landed)

        # A power-cycled AxeOS miner can come back with overclockEnabled = 0.
        # That is a firmware lock: every frequency/voltage sweep must be
        # refused, never overridden.
        class _FakeCaps:
            writable_knobs = [object()]
            knobs = writable_knobs

        blocked = webui_mod.start_block_reason({
            "reachable": True, "caps": _FakeCaps(), "overclock_disabled": True,
            "plan": {"preview": {"points": 3}},
        })
        check("overclockEnabled = 0 blocks Start",
              bool(blocked) and "overclockEnabled" in blocked, blocked)

        # The page reads the saved point from run.json so it can say which
        # setting the miner is on now (and whether saving it worked).
        saved_runs = webui_mod.RUNS_DIR
        runs_dir = os.path.join(tmp, "activity-runs")
        test_ip = "192.0.2.20"
        state_folder = os.path.join(runs_dir, f"{test_ip}_80_2026-01-01_00-00-00")
        os.makedirs(state_folder, exist_ok=True)
        run_json = os.path.join(state_folder, "run.json")
        lock_path = os.path.join(runs_dir, f".active-{test_ip}.json")
        stop_file = os.path.join(state_folder, "STOP")

        def write_state(payload: Dict[str, Any]) -> None:
            with open(run_json, "w", encoding="utf-8") as fh:
                json.dump(payload, fh)

        def lock_run(pid: int) -> None:
            with open(lock_path, "w", encoding="utf-8") as fh:
                json.dump({"ip": test_ip, "pid": pid, "outdir": state_folder,
                           "log": os.path.join(state_folder, "console.log"),
                           "stop": stop_file}, fh)

        try:
            write_state({
                "status": "finished", "started": "2026-01-01T00:00:00",
                "restored": True, "results": [],
                "saved_label": "600 MHz @ 1200 mV", "saved_point": {"frequency": 600},
            })
            webui_mod.RUNS_DIR = runs_dir
            state = webui_mod.run_state(test_ip)
        finally:
            webui_mod.RUNS_DIR = saved_runs
        check("run_state reports the saved point to the page",
              state.get("saved_label") == "600 MHz @ 1200 mV" and
              bool(state.get("saved_point")), str(state.get("saved_label")))

        # One mapping feeds the miner page, the network page and /status, so
        # every surface draws the same state.  Only the run lock can make an IP
        # look active; the stop file switches it to stopping at once; run.json
        # decides the finished states.
        try:
            webui_mod.RUNS_DIR = runs_dir
            for name, payload, locked, stopped_at in (
                ("waiting", None, False, False),
                ("running", {"status": "running"}, True, False),
                ("stopping", {"status": "running"}, True, True),
                ("done", {"status": "finished",
                          "results": [{"verdict": "OK", "j_per_th": 12.5, "hashrate_th": 1.2}]},
                 False, False),
                ("failed", {"status": "error"}, False, False),
                ("stopped", {"status": "finished", "stop_reason": "interrupted by user"},
                 False, False),
            ):
                for path in (run_json, lock_path, stop_file):
                    if os.path.isfile(path):
                        os.remove(path)
                if payload is not None:
                    write_state(payload)
                if locked:
                    lock_run(os.getpid())
                if stopped_at:
                    with open(stop_file, "w", encoding="utf-8") as fh:
                        fh.write("stop\n")
                live = webui_mod.run_state(test_ip)
                check(f"a {name} run is drawn as {name}",
                      live.get("activity") == name
                      and live.get("activity_label") == webui_mod.ACTIVITY_LABELS[name],
                      f"{live.get('activity')} {live.get('phase')}")
                drawn = webui_mod.render_console(fake_collect(test_ip, settings))
                check(f"the miner page shows the {name} marker beside the IP",
                      f'class="ul-status is-{name}"' in drawn
                      and f'data-ul-ip="{test_ip}"' in drawn
                      and 'class="ul-blocks"' in drawn
                      and drawn.count("--sx:") == 4,
                      name)

            # A lock left behind by a killed console must not look active.
            for path in (stop_file,):
                if os.path.isfile(path):
                    os.remove(path)
            lock_run(0)
            dead = webui_mod.run_state(test_ip)
            check("a dead run lock never shows a running indicator",
                  dead.get("activity") != "running" and not dead.get("running"),
                  str(dead.get("activity")))
        finally:
            webui_mod.RUNS_DIR = saved_runs

        # ``discover --open`` uses this to decide whether the report can be
        # opened through the console (where the IP links work) or has to fall
        # back to the plain file.
        check("a running console is reported as listening",
              sweetspot._console_listening(base) is True, base)
        probe = socket.socket()
        probe.bind(("127.0.0.1", 0))
        closed_port = probe.getsockname()[1]
        probe.close()
        check("a stopped console is reported as not listening",
              sweetspot._console_listening(f"http://127.0.0.1:{closed_port}") is False,
              str(closed_port))

        status, _, body = fetch("/miner/127.0.0.1")
        page = body.decode("utf-8", "replace")
        check("/miner/<ip> renders a console page", status == 200 and "Sweet-spot console" in page, str(status))
        check("console page shows the model and firmware", "AxeOS" in page or "Gamma" in page)
        check("console page shows the live reading", "Operating envelope" in page and "Hashrate" in page)
        check("console page explains controls are guarded",
              "guarded" in page.lower() or "confirm" in page.lower()
              or "read-only device" in page.lower())
        check("console page has no unguarded form or write endpoint",
              "<form" not in page.lower() and "method=\"post\"" not in page.lower()
              and "contenteditable" not in page.lower())
        check("console page never claims a sweet spot without a run",
              "No verified sweet spot" in page or "no verified sweet spot" in page.lower())
        check("the metric tiles were replaced by the real-time card",
              'id="rtCard"' in page and 'class="tiles"' not in page,
              "rt card")
        status, _, body = fetch("/live?ip=127.0.0.1")
        live_json = json.loads(body.decode("utf-8", "replace")) if status == 200 else {}
        check("/live publishes the raw series for the graphs",
              status == 200 and "series" in live_json
              and "hashrate" in live_json["series"] and "guards" in live_json["series"],
              str(status))

        status, _, body = fetch("/status?ip=127.0.0.1")
        status_payload = json.loads(body.decode("utf-8", "replace")) if status == 200 else {}
        check("/status reports the activity shown beside the IP",
              status == 200
              and status_payload.get("activity") in webui_mod.ACTIVITY_LABELS
              and bool(status_payload.get("activity_label"))
              and (status_payload.get("running")
                   or status_payload.get("activity") not in ("running", "stopping")),
              f"{status} {status_payload.get('activity')}")

        for bad, expected in (("/miner/999.1.1.1", 400), ("/miner/not-an-ip", 400),
                              ("/miner/127.0.0.1/../..", 400), ("/nope", 404)):
            status, _, body = fetch(bad)
            check(f"{bad} is refused", status == expected and b"<html" in body.lower(), str(status))

        status, _, body = fetch("/miner/127.0.0.1", "POST")
        check("POST is refused", status == 405 and (b"Only GET and HEAD" in body or b"POST /start" in body), str(status))

        status, headers, body = fetch("/brand.gif")
        if brand_mod.gif_path() or os.path.isfile(webui_mod.DESKTOP_GIF):
            check("/brand.gif serves a GIF",
                  status == 200 and headers.get("Content-Type") == "image/gif"
                  and body[:6] in (b"GIF89a", b"GIF87a"), f"{status} {body[:6]}")
        else:
            check("/brand.gif reports a missing image", status == 404, str(status))

        check("serving pages wrote nothing to the miner", sim.writes == 0, str(sim.writes))

        webui_mod.report_path = lambda: os.path.join(tmp, "does-not-exist.html")
        status, _, body = fetch("/network")
        check("missing report gets a clear page",
              status == 404 and b"Find-Miners.bat" in body, str(status))
    finally:
        if httpd is not None:
            httpd.shutdown()
            httpd.server_close()
        webui_mod.report_path = saved_report
        webui_mod.collect = saved_collect
        server.shutdown()
        server.server_close()

    server, _, sim = mock_miner.start_http("closed", sim=mock_miner.Sim(500, 1100, 0))
    host, port = server.server_address
    try:
        console = webui_mod.collect(f"{host}:{port}", settings)
        page = webui_mod.render_console(console)
        check("closed firmware is rendered as limited", "Closed firmware, statistics only" in page)
        check("closed firmware gets no sweep plan", "No sweep can be planned here" in page)
        check("closed firmware claims no sweet spot", "No sweet spot is measurable" in page)
        check("closed firmware shows no invented efficiency",
              'id="rt-j">\u2014</span>' in page, "efficiency value")
        check("closed page performs no write", sim.writes == 0, str(sim.writes))
    finally:
        server.shutdown()
        server.server_close()

    server, _ = mock_miner.start_cgminer(port=0)
    port = server.server_address[1]
    try:
        console = webui_mod.collect(f"127.0.0.1:{port}", settings)
        page = webui_mod.render_console(console)
        check("a mis-answered port still renders a page",
              "is not answering" in page or "probe failed" in page)
    finally:
        server.shutdown()
        server.server_close()

    from minerscan.model import Reading  # noqa: E402 - local to this check
    zero_power = webui_mod._console_dict(
        "127.0.0.1", settings, __import__("time").time(),
        reachable=True,
        reading=Reading(hashrate_ghs=400_000.0, power_w=0.0, temp_c=45.0,
                        applied={"frequency": 500.0, "coreVoltage": 1100.0}),
    )
    zero_page = webui_mod.render_console(zero_power)
    check("power 0 never becomes a J/TH number",
          'id="rt-j">\u2014</span>' in zero_page, "efficiency value")

    buffer = io.StringIO()
    parser = sweetspot.build_parser()
    try:
        with contextlib.redirect_stderr(buffer):
            parser.parse_args(["web", "--port", "8766", "--host", "127.0.0.1"])
        check("web subcommand accepts host and port", True)
    except SystemExit:
        check("web subcommand accepts host and port", False, buffer.getvalue())

    check("web is documented in --help",
          "serve the local console with guarded miner controls" in parser.format_help())


def test_sweep_window(tmp: str) -> None:
    """The requested 525-1000 MHz / 1100-1300 mV window and report opening."""
    print("\n== sweep window and finish behaviour ==")
    from minerscan import settings as settings_mod  # noqa: E402 - local to these checks
    from minerscan.adapters.axeos import AxeOSAdapter  # noqa: E402

    live = copy.deepcopy(settings_mod.DEFAULT_SETTINGS)
    axeos = live["axeos"]
    check("default frequency window is 525-1000 MHz",
          axeos["frequency_floor"] == 525 and axeos["frequency_ceiling"] == 1000,
          f"{axeos['frequency_floor']}-{axeos['frequency_ceiling']}")
    check("default voltage window is 1100-1300 mV",
          axeos["voltage_floor"] == 1100 and axeos["voltage_ceiling"] == 1300,
          f"{axeos['voltage_floor']}-{axeos['voltage_ceiling']}")
    check("every point is measured for three minutes",
          live["timing"]["measure_time_seconds"] == 180,
          str(live["timing"]["measure_time_seconds"]))
    check("hard minimums stay below the requested floors",
          settings_mod.HARD_MIN_FREQUENCY_MHZ == 500
          and settings_mod.HARD_MIN_CORE_VOLTAGE_MV == 1000,
          f"{settings_mod.HARD_MIN_FREQUENCY_MHZ}/{settings_mod.HARD_MIN_CORE_VOLTAGE_MV}")

    with open(os.path.join(ROOT, "config.json"), "r", encoding="utf-8") as fh:
        shipped = json.load(fh)
    check("config.json ships the same window as the defaults",
          shipped["axeos"]["frequency_floor"] == axeos["frequency_floor"]
          and shipped["axeos"]["frequency_ceiling"] == axeos["frequency_ceiling"]
          and shipped["axeos"]["voltage_floor"] == axeos["voltage_floor"]
          and shipped["axeos"]["voltage_ceiling"] == axeos["voltage_ceiling"],
          str(shipped["axeos"]))
    check("config.json ships the three-minute measurement",
          shipped["timing"]["measure_time_seconds"] == 180,
          str(shipped["timing"].get("measure_time_seconds")))

    # A board like an AxeOS miner at 192.0.2.121: it declares 500-1000 MHz and
    # 1120-1400 mV with an absolute minimum of 1050 mV. The tool window starts
    # lower, so the plan must start at the board's own minimum - never below it.
    asic = {
        "ASICModel": "BM1370",
        "deviceModel": "TEST-AXEOS",
        "defaultFrequency": 600,
        "defaultVoltage": 1150,
        "absMinVoltage": 1050,
        "absMaxVoltage": 1400,
        "frequencyOptions": list(range(500, 1001, 25)),
        "voltageOptions": list(range(1120, 1401, 20)),
    }
    adapter = AxeOSAdapter(None, "192.0.2.1", {}, asic=asic, settings=live)
    caps = adapter.capabilities()
    freq = caps.knob("frequency")
    volt = caps.knob("coreVoltage")
    check("frequencies stay inside 525-1000 MHz",
          freq is not None and freq.values and freq.values[0] >= 525 and freq.values[-1] <= 1000,
          str(freq.values if freq else None))
    check("the frequency stage reaches 1000 MHz",
          freq is not None and freq.values and freq.values[-1] == 1000,
          str(freq.values if freq else None)[:120])
    check("voltages never go below the board's declared minimum",
          volt is not None and volt.values and volt.values[0] == 1120,
          str(volt.values if volt else None))
    check("no voltage below the board minimum is ever planned",
          volt is not None and all(value >= 1120 for value in volt.values)
          and 1000 not in volt.values and 1050 not in volt.values
          and 1100 not in volt.values,
          str(volt.values if volt else None))
    check("voltages stay under the 1300 mV ceiling",
          volt is not None and volt.values and volt.values[-1] == 1300,
          str(volt.values if volt else None))
    lowered = " ".join(caps.notes)
    check("the board's higher minimum is explained, not hidden",
          "1120" in lowered and "1050" in lowered and "board minimum" in lowered,
          lowered[:200])

    # A board that declares options below the window is clipped, not trusted.
    low = dict(asic)
    low["voltageOptions"] = list(range(900, 1401, 20))
    low["frequencyOptions"] = list(range(300, 1001, 25))
    clipped = AxeOSAdapter(None, "192.0.2.2", {}, asic=low, settings=live).capabilities()
    check("declared values below the tool floor are dropped",
          all(value >= 1100 for value in clipped.knob("coreVoltage").values)
          and all(value >= 525 for value in clipped.knob("frequency").values),
          str(clipped.knob("coreVoltage").values))

    # A Gamma-style board: the firmware advertises only part of the configured
    # window (400-625 MHz / 1000-1250 mV).  Only the values it actually declares
    # and that sit inside the safe window may be swept: the grid is never
    # extended above the firmware's own list, because the firmware has not
    # agreed that those values are valid for this board.
    gamma = {
        "ASICModel": "BM1370",
        "deviceModel": "Gamma",
        "defaultFrequency": 525,
        "defaultVoltage": 1150,
        "frequencyOptions": [400, 490, 525, 550, 600, 625],
        "voltageOptions": [1000, 1060, 1100, 1150, 1200, 1250],
    }
    gamma_live = copy.deepcopy(live)
    gamma_live["axeos"]["max_frequency_points"] = 0
    gamma_live["axeos"]["max_voltage_points"] = 0
    g_caps = AxeOSAdapter(None, "192.0.2.3", {}, asic=gamma, settings=gamma_live).capabilities()
    g_freq = g_caps.knob("frequency")
    g_volt = g_caps.knob("coreVoltage")
    check("a Gamma-style grid stays inside the firmware's declared values",
          g_freq is not None and g_volt is not None
          and g_freq.values == [525, 550, 600, 625]
          and g_volt.values == [1100, 1150, 1200, 1250],
          f"{g_freq.values if g_freq else None} MHz, "
          f"{g_volt.values if g_volt else None} mV")
    check("the grid is never extended above the firmware's declared ceiling",
          g_freq is not None and g_freq.values[-1] == 625 and 1000 not in g_freq.values
          and g_volt is not None and g_volt.values[-1] == 1250 and 1300 not in g_volt.values,
          str(g_freq.values if g_freq else None))
    check("the firmware's lower values are dropped and explained",
          any("Dropped" in note and "frequency" in note for note in g_caps.notes)
          and any("Dropped" in note and "core voltage" in note for note in g_caps.notes),
          " | ".join(g_caps.notes)[-240:])
    check("no upward-extension note is produced",
          not any("Extended" in note for note in g_caps.notes),
          " | ".join(g_caps.notes)[-240:])

    gamma3 = dict(gamma)
    gamma3["frequencyOptions"] = list(gamma["frequencyOptions"]) + [690]
    g3_caps = AxeOSAdapter(None, "192.0.2.4", {}, asic=gamma3, settings=gamma_live).capabilities()
    g3_freq = g3_caps.knob("frequency")
    check("a higher declared top is kept as the top of the sweep",
          g3_freq is not None and g3_freq.values == [525, 550, 600, 625, 690],
          str(g3_freq.values if g3_freq else None))

    # Full grid: every declared frequency x every declared voltage, in-window.
    live_grid = copy.deepcopy(live)
    live_grid["plan"]["mode"] = "grid"
    live_grid["plan"]["max_points"] = 0
    live_grid["axeos"]["max_frequency_points"] = 0
    live_grid["axeos"]["max_voltage_points"] = 0
    live_grid["safety"]["power_policy"] = "record"
    grid_caps = AxeOSAdapter(None, "192.0.2.1", {}, asic=asic, settings=live_grid).capabilities()
    grid = sweep.make_planner(grid_caps, live_grid)
    check("grid mode is a GridPlanner", isinstance(grid, sweep.GridPlanner), type(grid).__name__)
    grid_points = grid.initial()
    check("the grid measures every frequency x every voltage",
          len(grid_points) == len(grid_caps.knob("frequency").values) * len(grid_caps.knob("coreVoltage").values)
          and len(grid_points) == 20 * 10,
          f"{len(grid_points)} points from "
          f"{len(grid_caps.knob('frequency').values)} x {len(grid_caps.knob('coreVoltage').values)}")
    check("no grid point leaves the 525-1000 MHz / 1100-1300 mV window",
          all(525 <= point["frequency"] <= 1000 and 1100 <= point["coreVoltage"] <= 1300
              for point in grid_points)
          and all(point["coreVoltage"] >= 1120 for point in grid_points),
          "window")
    check("the grid covers the whole frequency range",
          {point["frequency"] for point in grid_points} == set(grid_caps.knob("frequency").values)
          and min(p["frequency"] for p in grid_points) == 525
          and max(p["frequency"] for p in grid_points) == 1000,
          "frequency coverage")
    check("the grid covers every allowed voltage",
          {point["coreVoltage"] for point in grid_points} == set(grid_caps.knob("coreVoltage").values)
          and min(p["coreVoltage"] for p in grid_points) == 1120
          and max(p["coreVoltage"] for p in grid_points) == 1300,
          "voltage coverage")

    gamma_grid_caps = AxeOSAdapter(None, "192.0.2.3", {}, asic=gamma,
                                   settings=live_grid).capabilities()
    gamma_grid = sweep.make_planner(gamma_grid_caps, live_grid).initial()
    check("the Gamma full grid uses only firmware-declared values",
          len(gamma_grid) == 16
          and {p["frequency"] for p in gamma_grid} == {525, 550, 600, 625}
          and {p["coreVoltage"] for p in gamma_grid} == {1100, 1150, 1200, 1250},
          f"{len(gamma_grid)} points from "
          f"{len(gamma_grid_caps.knob('frequency').values)} x "
          f"{len(gamma_grid_caps.knob('coreVoltage').values)}")

    # Power policy: "stop" ends the sweep, "record" keeps the point and moves on.
    over_cap = sweep.Reading(hashrate_ghs=3000.0, power_w=130.0, temp_c=55.0)
    hot = sweep.Reading(hashrate_ghs=3000.0, power_w=90.0, temp_c=80.0)
    power_caps = AxeOSAdapter(None, "192.0.2.1", {"maxPower": 100}, asic=asic,
                              settings=live).capabilities()
    engine_stop = sweep.Engine(adapter, power_caps, live, os.path.join(tmp, "stop-policy"), grid)
    engine_record = sweep.Engine(adapter, power_caps, live_grid, os.path.join(tmp, "record-policy"), grid)
    check("the default power policy stops the sweep", engine_stop.power_policy == "stop",
          engine_stop.power_policy)
    check("a record policy is read from config", engine_record.power_policy == "record",
          engine_record.power_policy)
    check("an over-cap point is a power trip, not a hard trip",
          engine_stop._power_over_cap(over_cap) is not None
          and engine_stop._hard_guard_trip(over_cap) is None,
          str(engine_stop._power_over_cap(over_cap)))
    check("temperature is always a hard trip",
          engine_record._hard_guard_trip(hot) is not None
          and engine_record._power_over_cap(hot) is None,
          str(engine_record._hard_guard_trip(hot)))

    # Saving is opt-in and only for a clean run.  A guard trip, Ctrl-C, an
    # error, or a run whose originals were not verified as restored must never
    # write anything, even when the caller asks to save.
    class _FakeAdapter:
        def __init__(self) -> None:
            self.applied_point = None

        def apply(self, point):
            self.applied_point = dict(point)

        def read(self):
            applied = self.applied_point or {}
            return sweep.Reading(
                hashrate_ghs=4000.0, power_w=60.0,
                applied={
                    "frequency": applied.get("frequency"),
                    "coreVoltage": applied.get("coreVoltage"),
                },
            )

        def restore(self, snapshot):
            self.applied_point = dict(snapshot or {})

    class _FakeDetection:
        def __init__(self, adapter) -> None:
            self.adapter = adapter
            self.target = "192.0.2.9"

    savedir = os.path.join(tmp, "save-after-stop")
    os.makedirs(savedir, exist_ok=True)
    rows = [
        {"frequency": 600, "coreVoltage": 1150, "hashrate_th": 4.57, "power_w": 70.0,
         "j_per_th": 15.3, "temp_c": 51, "verdict": "OK"},
        {"frequency": 525, "coreVoltage": 1150, "hashrate_th": 4.05, "power_w": 62.0,
         "j_per_th": 15.27, "temp_c": 49, "verdict": "OK"},
        {"frequency": 850, "coreVoltage": 1150, "hashrate_th": 2.2, "power_w": 102.0,
         "j_per_th": 46.4, "temp_c": 56, "verdict": "POWER"},
    ]
    stopped = sweep.RunResult(
        code=4, outdir=savedir, results=rows,
        original={"frequency": 800, "coreVoltage": 1260},
        stop_reason="power 102W over cap 100W at 850 MHz @ 1150 mV",
        restored=True,
    )
    fake = _FakeAdapter()
    saved = sweetspot._save_best_point(
        _FakeDetection(fake), power_caps, stopped, savedir, "efficiency",
        assume_yes=True)
    check("a stopped sweep saves nothing", saved is None, str(saved))
    check("a stopped sweep writes nothing to the miner",
          fake.applied_point is None, str(fake.applied_point))

    declining = _FakeAdapter()
    real_confirm = sweetspot._confirm
    try:
        sweetspot._confirm = lambda prompt: False
        declined = sweetspot._save_best_point(
            _FakeDetection(declining), power_caps,
            sweep.RunResult(code=0, outdir=savedir, results=rows,
                            original={"frequency": 800, "coreVoltage": 1260},
                            restored=True),
            savedir, "efficiency")
    finally:
        sweetspot._confirm = real_confirm
    check("declining the save prompt writes nothing",
          declined is None and declining.applied_point is None,
          f"{declined} {declining.applied_point}")

    opted_in = _FakeAdapter()
    saved = sweetspot._save_best_point(
        _FakeDetection(opted_in), power_caps,
        sweep.RunResult(code=0, outdir=savedir, results=rows,
                        original={"frequency": 800, "coreVoltage": 1260},
                        restored=True),
        savedir, "efficiency", assume_yes=True)
    check("an opted-in clean run saves its most efficient point",
          bool(saved and saved.get("point")), str(saved))
    check("the saved point is the most efficient one, never the over-cap point",
          opted_in.applied_point is not None
          and opted_in.applied_point.get("frequency") == 525
          and opted_in.applied_point.get("coreVoltage") == 1150,
          str(opted_in.applied_point))
    check("a run with no usable point saves nothing",
          sweetspot._save_best_point(
              _FakeDetection(_FakeAdapter()), power_caps,
              sweep.RunResult(code=0, results=[], restored=True), savedir, "efficiency",
              assume_yes=True) is None)
    check("a run that could not restore the originals is not overwritten",
          sweetspot._save_best_point(
              _FakeDetection(_FakeAdapter()), power_caps,
              sweep.RunResult(code=0, outdir=savedir, results=rows,
                              original={"frequency": 800, "coreVoltage": 1260},
                              restore_error="timeout", restored=False),
              savedir, "efficiency", assume_yes=True) is None)

    parser = sweetspot.build_parser()
    run = parser.parse_args(["run", "192.0.2.3"])
    run_off = parser.parse_args(["run", "192.0.2.3", "--no-open"])
    run_save = parser.parse_args(["run", "192.0.2.3", "--save"])
    run_yes = parser.parse_args(["run", "192.0.2.3", "--yes-save"])
    resume = parser.parse_args(["resume", "--dir", tmp])
    resume_off = parser.parse_args(["resume", "--dir", tmp, "--no-open"])
    save_cmd = parser.parse_args(["save", "--dir", tmp])
    check("a manual run opens its report by default", run.open is True)
    check("--no-open disables that for run", run_off.open is False)
    check("a run does not save unless asked", run.save is False and run.yes_save is False)
    check("--save is opt-in", run_save.save is True and run_save.yes_save is False)
    check("--yes-save is an explicit opt-in without a prompt",
          run_yes.save is False and run_yes.yes_save is True)
    check("the old --keep flag is gone", not hasattr(run, "keep"))
    check("a resumed run opens its report by default", resume.open is True)
    check("--no-open disables that for resume", resume_off.open is False)
    check("a resumed run does not save unless asked",
          resume.save is False and resume.yes_save is False)
    check("save is a separate subcommand", save_cmd.func is sweetspot.cmd_save)
    check("save asks for confirmation unless --yes", save_cmd.yes is False)

    with open(os.path.join(ROOT, "minerscan", "webui.py"), "r", encoding="utf-8") as fh:
        console_source = fh.read()
    check("the console's background run passes --no-open (the page opens the report)",
          '"--no-open"' in console_source)

    # A disk that fills up mid-run must not abort a sweep or be misreported as
    # a failed apply; it must stop early with a clear message instead.
    engine = sweep.Engine(adapter, caps, live, os.path.join(tmp, "disk"), sweep.make_planner(caps, live))
    real_disk_usage = sweep.shutil.disk_usage
    real_write = sweep.atomic_write_json
    try:
        sweep.shutil.disk_usage = lambda path: real_disk_usage(ROOT)._replace(free=5 * 1024 * 1024)
        problem = engine._disk_problem()
        check("a run refuses to start with almost no free space",
              bool(problem) and "resume" in problem, problem)
        sweep.shutil.disk_usage = lambda path: real_disk_usage(ROOT)._replace(free=50 * 1024 ** 3)
        check("a healthy disk raises no disk warning", engine._disk_problem() == "")

        def _full(*args, **kwargs):
            raise OSError(28, "No space left on device")

        sweep.atomic_write_json = _full
        ok = True
        try:
            engine._write_run_json("running")
            engine._write_run_json("running")
        except OSError:
            ok = False
        check("a failed run.json write is not fatal (results stay in memory)",
              ok and engine._json_failures == 2, str(getattr(engine, "_json_failures", None)))
    finally:
        sweep.shutil.disk_usage = real_disk_usage
        sweep.atomic_write_json = real_write


def test_safety_gates(tmp: str) -> None:
    """Every fail-closed gate: unknown hardware, missing telemetry, faults."""
    print("\n== fail-closed safety gates ==")
    from minerscan.adapters.base import UnsupportedSetting  # noqa: E402

    settings = fast_settings()
    sim = mock_miner.Sim(500, 1100, 0)
    server, _, _ = mock_miner.start_http("axeos", sim=sim)
    host, port = server.server_address
    target = f"{host}:{port}"

    def refused(call) -> bool:
        try:
            call()
        except UnsupportedSetting:
            return True
        except Exception:
            return False
        return False

    try:
        # ---------------------------------------------------- support allowlist
        closed = copy.deepcopy(settings)
        closed["support"] = {"verified": []}
        detection = detect_mod.detect(target, settings=closed, verbose=False)
        check("a complete but unverified identity is read-only",
              detection.programmable is False
              and detection.support is not None
              and detection.support.known is True
              and detection.support.allowed is False,
              str(detection.support))
        check("the read-only reason points at support.verified",
              any("support.verified" in reason for reason in detection.refusal_reasons),
              " | ".join(detection.refusal_reasons)[:200])
        check("an unverified device is never written to", sim.writes == 0, str(sim.writes))

        # ------------------------------------------------ overclock disabled
        sim.overclock_enabled = False
        detection = detect_mod.detect(target, settings=settings, verbose=False)
        check("overclockEnabled = 0 refuses the sweep",
              detection.programmable is False
              and any("overclockEnabled" in reason
                      for reason in detection.refusal_reasons),
              " | ".join(detection.refusal_reasons)[:200])
        caps = detection.capabilities
        check("overclockEnabled = 0 exposes no writable knob",
              caps is None or not caps.writable,
              str([knob.key for knob in caps.knobs]) if caps else "no capabilities")
        check("a direct apply is refused while overclocking is disabled",
              refused(lambda: detection.adapter.apply(
                  {"frequency": 525, "coreVoltage": 1150})))
        check("overclock-disabled device was never written to", sim.writes == 0, str(sim.writes))
        sim.overclock_enabled = True

        # ------------------------------------------------ missing telemetry
        required = {
            "temp": "ASIC temperature",
            "power": "power draw",
            "hashRate": "hashrate",
            "maxPower": "the firmware's maximum power",
            "frequency": "the current frequency",
            "coreVoltage": "the current core voltage",
        }
        for key, label in required.items():
            sim.omit = {key}
            detection = detect_mod.detect(target, settings=settings, verbose=False)
            reasons = " | ".join(detection.refusal_reasons)
            check(f"missing {key} telemetry blocks the sweep",
                  detection.programmable is False and f"{label} is not reported" in reasons,
                  reasons[:200])
            check(f"missing {key} telemetry writes nothing", sim.writes == 0, str(sim.writes))
        sim.omit = set()

        # ---------------------------------------------------- baseline faults
        faults = [
            ("overheat", True, False, "overheat"),
            ("power_fault", 1, 0, "power fault"),
            ("hardware_fault", 1, 0, "hardware fault"),
        ]
        real_sleep = sweep.time.sleep
        try:
            sweep.time.sleep = lambda seconds: None
            for field, on, off, word in faults:
                setattr(sim, field, on)
                detection = detect_mod.detect(target, settings=settings, verbose=False)
                check(f"baseline {word} blocks the sweep",
                      detection.programmable is False
                      and any(word in reason for reason in detection.refusal_reasons),
                      " | ".join(detection.refusal_reasons)[:200])
                caps = detection.capabilities
                if caps is not None and caps.writable:
                    planner = sweep.make_planner(caps, settings, mode="grid")
                    engine = sweep.Engine(detection.adapter, caps, settings,
                                          os.path.join(tmp, f"fault-{field}"), planner)
                    result = engine.run()
                    check(f"baseline {word} aborts before the first write",
                          result.code == 4 and sim.writes == 0,
                          f"code={result.code} writes={sim.writes} {result.stop_reason}")
                    check(f"the stop reason names the {word}",
                          word in (result.stop_reason or "").lower(), result.stop_reason)
                setattr(sim, field, off)
        finally:
            sweep.time.sleep = real_sleep

        # ------------------------------------- declared limits are never exceeded
        detection = detect_mod.detect(target, settings=settings, verbose=False)
        check("the recovered mock is writable again", detection.programmable is True,
              " | ".join(detection.refusal_reasons)[:200])
        caps = detection.capabilities
        freq = caps.knob("frequency") if caps else None
        volt = caps.knob("coreVoltage") if caps else None
        check("frequency values stay inside the declared safe window",
              freq is not None and freq.values
              and min(freq.values) >= 525 and max(freq.values) <= 900,
              str(freq.values if freq else None))
        check("voltage values stay inside the declared safe window",
              volt is not None and volt.values
              and min(volt.values) >= 1100 and max(volt.values) <= 1250,
              str(volt.values if volt else None))
        before = sim.writes
        too_high = {"frequency": 1000, "coreVoltage": 1200}
        too_low = {"frequency": 500, "coreVoltage": 1200}
        too_much_voltage = {"frequency": 700, "coreVoltage": 1300}
        undeclared = {"frequency": 530, "coreVoltage": 1150}
        for name, point in (("above the ceiling", too_high),
                            ("below the floor", too_low),
                            ("above the voltage ceiling", too_much_voltage),
                            ("not a firmware-declared value", undeclared)):
            check(f"apply refuses a point {name}",
                  refused(lambda point=point: detection.adapter.apply(point)), str(point))
        check("refused points never reached the firmware", sim.writes == before,
              f"{before} -> {sim.writes}")
    finally:
        server.shutdown()
        server.server_close()

    # ------------------------------------------- BraiinsOS power-target bounds
    bsim = mock_miner.Sim(500, 1100, 1200)
    bserver, _, _ = mock_miner.start_http("braiinsos", sim=bsim)
    bhost, bport = bserver.server_address
    try:
        detection = detect_mod.detect(f"{bhost}:{bport}", settings=settings, verbose=False)
        check("the BraiinsOS mock is writable", detection.programmable is True,
              " | ".join(detection.refusal_reasons)[:200])
        caps = detection.capabilities
        knob = caps.knob("power_target") if caps else None
        check("power targets stay inside the firmware's declared range",
              knob is not None and knob.values
              and min(knob.values) >= 400 and max(knob.values) <= 3600,
              str(knob.values if knob else None))
        before = bsim.writes
        check("a power target above the validated range is refused",
              refused(lambda: detection.adapter.apply({"power_target": 3800})))
        check("a power target below the validated range is refused",
              refused(lambda: detection.adapter.apply({"power_target": 300})))
        check("refused power targets never reached the firmware", bsim.writes == before,
              f"{before} -> {bsim.writes}")

        bsim.omit = {"power_max"}
        detection = detect_mod.detect(f"{bhost}:{bport}", settings=settings, verbose=False)
        check("a missing declared power maximum blocks the sweep",
              detection.programmable is False
              and any("valid power-target range" in reason
                      for reason in detection.refusal_reasons),
              " | ".join(detection.refusal_reasons)[:200])
        check("the blocked BraiinsOS device was never written to", bsim.writes == before,
              str(bsim.writes))
        bsim.omit = set()
    finally:
        bserver.shutdown()
        bserver.server_close()

    # ------------------------------------- multi-miner runs need each approval
    class _ApprovalDetection:
        def __init__(self, target: str) -> None:
            self.target = target
            self.programmable = True
            self.capabilities = object()

    def approval_run(two_miners: bool):
        calls: List[str] = []
        prompts: List[str] = []

        def fake_discover(**kwargs):
            targets = ["192.0.2.11", "192.0.2.12"] if two_miners else ["192.0.2.11"]
            return discover_mod.Discovery(
                subnets=["192.0.2.0/24"],
                miners=[discover_mod.Found(ip=item, target=item, family="axeos",
                                           label="AxeOS") for item in targets],
            )

        def fake_detect(item, **kwargs):
            return _ApprovalDetection(item)

        def fake_run(detection, run_settings, run_args):
            calls.append(detection.target)
            return 0

        def fake_confirm(prompt):
            prompts.append(prompt)
            return False

        real = (discover_mod.discover, detect_mod.detect, sweetspot._show_detection,
                sweetspot._run_detection, sweetspot._confirm)
        try:
            discover_mod.discover = fake_discover
            detect_mod.detect = fake_detect
            sweetspot._show_detection = lambda *args, **kwargs: None
            sweetspot._run_detection = fake_run
            sweetspot._confirm = fake_confirm
            args = sweetspot.build_parser().parse_args(
                ["discover", "--all", "--yes", "--no-html", "--subnet", "192.0.2.0/24"])
            code = sweetspot.cmd_discover(args)
        finally:
            (discover_mod.discover, detect_mod.detect, sweetspot._show_detection,
             sweetspot._run_detection, sweetspot._confirm) = real
        return code, calls, prompts

    code, calls, prompts = approval_run(two_miners=True)
    check("two miners are each asked for approval, even with --yes",
          len(prompts) == 2 and code == 0 and calls == [],
          f"code={code} prompts={len(prompts)} calls={calls}")
    check("declining every miner sweeps nothing", calls == [], str(calls))
    code, calls, prompts = approval_run(two_miners=False)
    check("--yes may skip the prompt only for exactly one miner",
          len(prompts) == 0 and code == 0 and calls == ["192.0.2.11"],
          f"code={code} prompts={len(prompts)} calls={calls}")


def test_qr(tmp: str) -> None:
    """The phone card's QR code must render with no OpenCV installed."""
    url = "http://192.0.2.121:8765/miner/192.0.2.131"
    svg = webui_mod._qr_svg(url)
    check("phone card QR is an inline SVG", "<svg" in svg and "pc-qr-svg" in svg,
          svg[:80])
    check("phone card QR has dark modules", svg.count("M") > 100,
          str(svg.count("M")))
    check("phone card QR is labelled with the link", url in svg)

    card = webui_mod.phone_card("192.0.2.131", "127.0.0.1:8765")
    check("phone card embeds a real QR, not a placeholder",
          "pc-qr-svg" in card and "OpenCV" not in card)

    matrix = qr_mod.matrix_for(url)
    check("QR matrix is a square of the expected size",
          bool(matrix) and len(matrix) == len(matrix[0]) == 29,
          f"{len(matrix)}x{len(matrix[0]) if matrix else 0}")
    finder = [[matrix[y][x] for x in range(7)] for y in range(7)]
    check("QR has a finder pattern in the top-left corner",
          all(finder[0]) and all(finder[6])
          and all(finder[y][0] and finder[y][6] for y in range(7))
          and bool(finder[3][3]))
    check("QR generation is deterministic", qr_mod.matrix_for(url) == matrix)

    with open(os.path.join(ROOT, "minerscan", "webui.py"), "r", encoding="utf-8") as fh:
        source = fh.read()
    check("QR rendering has no OpenCV dependency",
          "import cv2" not in source and "cv2." not in source)


def main(argv: List[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Self-test the sweet-spot finder.")
    parser.add_argument("--full", action="store_true", help="also test reboot recovery")
    parser.add_argument("--keep", action="store_true", help="keep the temporary folder")
    args = parser.parse_args(argv)

    tests = [test_axeos, test_failed_run, test_guard, test_braiinsos, test_auth, test_closed,
             test_cgminer, test_unreachable, test_discover, test_console, test_cli_json,
             test_sweep_window, test_safety_gates, test_qr]
    if args.full:
        tests.append(test_dropout)

    tmp = tempfile.mkdtemp(prefix="sweetspot-selftest-")
    print(f"self-test working folder: {tmp}")
    started = __import__("time").time()
    try:
        for test in tests:
            try:
                test(tmp)
            except Exception:
                FAILED.append(f"{test.__name__} crashed")
                print(f"  FAIL  {test.__name__} crashed")
                traceback.print_exc()
    finally:
        elapsed = __import__("time").time() - started

    print("\n" + "=" * 70)
    print(f"  {len(PASSED)} passed, {len(FAILED)} failed  ({elapsed:.1f}s)")
    if FAILED:
        print("\n  failures:")
        for line in FAILED:
            print(f"   - {line}")
        print("\n  temporary folder kept for inspection:")
        print(f"   {tmp}")
    print("=" * 70)
    if not args.keep and not FAILED:
        shutil.rmtree(tmp, ignore_errors=True)
    return 0 if not FAILED else 1


if __name__ == "__main__":
    sys.exit(main())
