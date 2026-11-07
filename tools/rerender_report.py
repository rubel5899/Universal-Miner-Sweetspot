#!/usr/bin/env python3
"""Re-render an existing run's report without sweeping again.

Reads ``run.json`` from a run folder, re-detects the miner (read-only), and
rewrites ``FINAL_RECOMMENDATION.txt`` and ``report.html`` from the recorded
results.  Useful after a report-layout change, or to rebuild a report whose
HTML was lost.

    python tools/rerender_report.py runs\\192.168.0.121_2026-11-04_14-35-15
    python tools/rerender_report.py runs\\<folder> --open
"""

from __future__ import annotations

import argparse
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

import sweetspot  # noqa: E402
from minerscan import detect as detect_mod  # noqa: E402
from minerscan import report, sweep  # noqa: E402


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="Re-render a run's report from its run.json.")
    parser.add_argument("dir", help="run folder containing run.json")
    parser.add_argument("--config", dest="config", default=None,
                        help="path to config.json (default: next to sweetspot.py)")
    parser.add_argument("--open", action="store_true", help="open the HTML report afterwards")
    args = parser.parse_args(argv)

    outdir = os.path.abspath(args.dir)
    run_path = os.path.join(outdir, "run.json")
    if not os.path.isfile(run_path):
        print(f"no run.json in {outdir}")
        return 2
    with open(run_path, "r", encoding="utf-8") as fh:
        data = json.load(fh)

    target = str(data.get("ip") or "")
    if not target:
        print("run.json has no IP - cannot re-detect the miner")
        return 2

    settings = sweetspot._load(args.config)
    detection = detect_mod.detect(target, settings=settings, verbose=False)
    if not detection.capabilities:
        print(f"could not re-read {target}: {detection.reason or 'no capabilities'}")
        return 3

    run = sweep.RunResult(
        code=0 if not data.get("stop_reason") else 4,
        outdir=outdir,
        results=list(data.get("results") or []),
        original=dict(data.get("original") or {}),
        baseline=dict(data.get("baseline") or {}),
        stop_reason=str(data.get("stop_reason") or ""),
        restored=bool(data.get("restored")),
        restore_error=str(data.get("restore_error") or ""),
    )
    ctx = {
        "detection": detection,
        "caps": detection.capabilities,
        "run": run,
        "priority": str(data.get("priority") or "efficiency"),
        "saved": {
            "point": data.get("saved_point"),
            "label": str(data.get("saved_label") or ""),
            "error": str(data.get("save_error") or ""),
        },
    }
    paths = report.write_reports(outdir, ctx)
    for key, path in paths.items():
        print(f"{key}: {path}")
    if args.open and paths.get("html"):
        sweetspot._open_file(paths["html"])
    return 0


if __name__ == "__main__":
    sys.exit(main())
