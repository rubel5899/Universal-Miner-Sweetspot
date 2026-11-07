"""Plain-text + HTML reports.

The report is written even when the sweep collected nothing, so a failed run
still explains itself instead of leaving an empty folder.
"""

from __future__ import annotations

import html
import os
from datetime import datetime
from typing import Any, Dict, List, Optional

from . import brand
from .model import Capabilities
from .util import atomic_write_text, fmt, num, pct_change


def _value(row: Dict[str, Any], key: str, digits: int = 1, unit: str = "") -> str:
    value = row.get(key)
    if value is None or value == "":
        return "-"
    try:
        return f"{float(value):.{digits}f}{unit}"
    except (TypeError, ValueError):
        return f"{value}{unit}"


def _good(results: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    return [
        row
        for row in results
        if row.get("verdict") == "OK"
        and num(row.get("j_per_th"), 0) > 0
        and num(row.get("hashrate_th"), 0) > 0
    ]


def recommendations(results: List[Dict[str, Any]]) -> Optional[Dict[str, Any]]:
    good = _good(results)
    if not good:
        return None
    best_eff = min(good, key=lambda row: num(row["j_per_th"], 1e12))
    best_hash = max(good, key=lambda row: num(row["hashrate_th"]))
    top = num(best_hash["hashrate_th"])
    near_top = [row for row in good if num(row["hashrate_th"]) >= top * 0.9] or [best_hash]
    balanced = min(near_top, key=lambda row: num(row["j_per_th"], 1e12))
    lowest_power = min(good, key=lambda row: num(row["power_w"], 1e12))
    return {
        "efficiency": best_eff,
        "hashrate": best_hash,
        "balanced": balanced,
        "lowest_power": lowest_power,
        "top_hashrate": top,
    }


def choose(results: List[Dict[str, Any]], priority: str) -> Optional[Dict[str, Any]]:
    picks = recommendations(results)
    if not picks:
        return None
    return picks["efficiency"] if priority == "efficiency" else picks["hashrate"]


def apply_hint(family: str, row: Dict[str, Any], caps: Capabilities) -> str:
    labels = {knob.key: knob for knob in caps.knobs}
    if family == "axeos":
        freq = row.get("frequency")
        volt = row.get("coreVoltage")
        return (
            f"AxeOS > Settings > Overclock: Frequency {fmt(freq, 0)} MHz, "
            f"Core Voltage {fmt(volt, 0)} mV. Save and let it restart mining."
        )
    if family == "braiinsos":
        watt = row.get("power_target")
        return (
            f"Braiins OS > Performance > Power target = {fmt(watt, 0)} W "
            f"(or: braiins-toolbox tuner target --power {fmt(watt, 0)} <ip>)."
        )
    parts = []
    for key, knob in labels.items():
        parts.append(f"{knob.label} {fmt(row.get(key), 0)} {knob.unit}")
    return "Apply in the firmware UI: " + ", ".join(parts)


def _row_label(row: Dict[str, Any], caps: Capabilities) -> str:
    bits = []
    for knob in caps.knobs:
        value = row.get(knob.key)
        if value is not None and value != "":
            bits.append(knob.format(value))
    return " @ ".join(bits) if bits else "-"


def build_text(ctx: Dict[str, Any]) -> str:
    detection = ctx["detection"]
    caps: Capabilities = ctx["caps"]
    run = ctx["run"]
    priority = ctx["priority"]
    saved = ctx.get("saved") or {}
    saved_point = saved.get("point") or None
    saved_label = str(saved.get("label") or "")
    save_error = str(saved.get("error") or "")
    results = run.results
    picks = recommendations(results)
    chosen = choose(results, priority)
    lines: List[str] = []
    add = lines.append

    add("=" * 70)
    add(f" MINER SWEET-SPOT REPORT - {detection.info.ip}")
    add(f" Generated : {datetime.now():%Y-%m-%d %H:%M:%S}")
    add("=" * 70)
    add("")
    add(f" Device        : {detection.info.label}")
    add(f" Firmware      : {detection.info.firmware}")
    add(f" Open source   : {'yes' if detection.info.open_source else 'no'} ({detection.info.license or 'unknown'})")
    add(f" Algorithm     : {detection.info.algorithm} ({detection.info.coin})")
    add(f" Tuning knob   : {', '.join(k.label for k in caps.knobs) or 'none'}")
    for knob in caps.knobs:
        add(
            f" Declared {knob.label.lower():<14}: "
            f"{fmt(knob.minimum, 0)}-{fmt(knob.maximum, 0)} {knob.unit} "
            f"(default {fmt(knob.default, 0)}, {len(knob.values)} tested)"
        )
    if caps.max_power_w:
        add(f" Power cap     : {fmt(caps.max_power_w, 0)} W (declared by firmware)")
    baseline = run.baseline or {}
    if baseline:
        add(
            f" Baseline      : {fmt(baseline.get('hashrate_th'), 2)} TH/s | "
            f"{fmt(baseline.get('power_w'), 1)} W | "
            f"{fmt(baseline.get('j_per_th'), 1)} J/TH | "
            f"{fmt(baseline.get('temp_c'), 0)} C"
        )
    add(f" Points run    : {len(results)} (valid {len(_good(results))})")
    add(f" Original      : {_describe_original(run.original, caps)}")
    add(f" Restored      : {'yes' if run.restored else 'NO - set it back by hand'}")
    if saved_point:
        add(f" Saved to miner: {saved_label} (most efficient point, read back and confirmed)")
    elif save_error:
        add(f" Not saved     : {save_error} - the original settings are still in place")
    if run.stop_reason:
        add(f" Stopped       : {run.stop_reason}")
    if run.message:
        add(f" Note          : {run.message}")
    add("")

    if chosen is None:
        add(">>> NO RECOMMENDATION")
        add("-" * 70)
        add(" No measured point produced a usable hashrate + power reading.")
        if run.stop_reason:
            add(f" Reason: {run.stop_reason}")
        add("")
        add(" Things to check:")
        add("   - is the miner actually submitting shares? (hashrate must be > 0)")
        add("   - does the firmware report power draw?")
        add("   - were the settings accepted? (see the log above)")
        add("")
        add(" Raw data and the run state are still in this folder (sweep.csv / run.json).")
        add("=" * 70)
        return "\n".join(lines)

    add(f">>> RECOMMENDED (priority: {priority})")
    add("-" * 70)
    for knob in caps.knobs:
        add(f"    {knob.label:<14}: {knob.format(chosen.get(knob.key))}")
    add(f"    Hashrate      : {fmt(chosen.get('hashrate_th'), 2)} TH/s")
    add(f"    Power         : {fmt(chosen.get('power_w'), 0)} W")
    add(f"    Efficiency    : {fmt(chosen.get('j_per_th'), 1)} J/TH")
    add(f"    ASIC temp     : {fmt(chosen.get('temp_c'), 0)} C")
    add(f"    Fan           : {fmt(chosen.get('fan_rpm'), 0)} rpm")
    if baseline:
        eff_delta = pct_change(num(chosen.get("j_per_th")), num(baseline.get("j_per_th")))
        hash_delta = pct_change(num(chosen.get("hashrate_th")), num(baseline.get("hashrate_th")))
        if eff_delta is not None and hash_delta is not None:
            add(f"    vs baseline   : {eff_delta:+.1f}% J/TH, {hash_delta:+.1f}% hashrate")
    add("")

    if picks:
        add(">>> OTHER CANDIDATES")
        add("-" * 70)
        for label, key in (
            ("Most efficient", "efficiency"),
            ("Max hashrate", "hashrate"),
            ("Balanced (90% of max)", "balanced"),
            ("Lowest power", "lowest_power"),
        ):
            row = picks[key]
            add(
                f"    {label:<22}: {_row_label(row, caps)} -> "
                f"{fmt(row.get('hashrate_th'), 2)} TH/s, "
                f"{fmt(row.get('power_w'), 0)} W, "
                f"{fmt(row.get('j_per_th'), 1)} J/TH"
            )
        add("")

    add(">>> FULL TABLE (sorted by efficiency, best first)")
    add("-" * 70)
    header = f"    {'Setting':<28}{'TH/s':>8}{'Watts':>8}{'J/TH':>8}{'C':>6}{'err%':>7}  Status"
    add(header)
    for row in sorted(_good(results), key=lambda r: num(r.get("j_per_th"), 1e12)):
        add(
            f"    {_row_label(row, caps):<28}"
            f"{_value(row, 'hashrate_th', 2):>8}"
            f"{_value(row, 'power_w', 0):>8}"
            f"{_value(row, 'j_per_th', 1):>8}"
            f"{_value(row, 'temp_c', 0):>6}"
            f"{_value(row, 'error_pct', 2):>7}  {row.get('verdict')}"
        )
    add("")
    if saved_point:
        add(">>> ALREADY APPLIED")
        add("-" * 70)
        add(f" The miner is running {saved_label} - the most efficient point.")
        add(" The write was read back from the firmware and confirmed.")
    else:
        add(">>> HOW TO APPLY")
        add("-" * 70)
        add(" " + apply_hint(detection.info.family, chosen, caps))
    add("")
    if not run.restored:
        add(" !! The original settings could not be restored. Set them back manually:")
        add(f"    {_describe_original(run.original, caps)}")
        add("")
    add("=" * 70)
    return "\n".join(lines)


def _describe_original(original: Dict[str, Any], caps: Capabilities) -> str:
    if not original:
        return "unknown"
    bits = []
    for knob in caps.knobs:
        if knob.key in original and original[knob.key] is not None:
            bits.append(knob.format(original[knob.key]))
    return " @ ".join(bits) if bits else str(original)


def build_html(ctx: Dict[str, Any]) -> str:
    detection = ctx["detection"]
    caps: Capabilities = ctx["caps"]
    run = ctx["run"]
    priority = ctx["priority"]
    saved = ctx.get("saved") or {}
    saved_point = saved.get("point") or None
    saved_label = str(saved.get("label") or "")
    save_error = str(saved.get("error") or "")
    results = run.results
    picks = recommendations(results)
    chosen = choose(results, priority)
    baseline = run.baseline or {}

    def esc(value: Any) -> str:
        return html.escape(str(value if value is not None else ""))

    def card(label: str, value: str, sub: str = "", best: bool = False,
             tone: str = "") -> str:
        css = "card"
        if tone:
            css += f" tone-{tone}"
        if best:
            css += " best"
        sub_html = f'<div class="sub" style="margin:6px 0 0">{esc(sub)}</div>' if sub else ""
        return (
            f'<div class="{css}"><div class="lab">{esc(label)}</div>'
            f'<div class="val">{value}</div>{sub_html}</div>'
        )

    knob_cards = ""
    if chosen:
        # Each measurement gets its own colour so the summary reads as a set of
        # distinct facts instead of one white wall of numbers.
        tones = ["orange", "violet", "cyan", "amber", "green", "red"]
        for index, knob in enumerate(caps.knobs):
            knob_cards += card(
                knob.label, esc(knob.format(chosen.get(knob.key))),
                tone=tones[index % len(tones)],
            )
        knob_cards += card("Hashrate", f"{fmt(chosen.get('hashrate_th'), 2)} TH/s", tone="cyan")
        knob_cards += card("Power", f"{fmt(chosen.get('power_w'), 0)} W", tone="amber")
        knob_cards += card("Efficiency", f"{fmt(chosen.get('j_per_th'), 1)} J/TH", tone="green")
        knob_cards += card("ASIC temp", f"{fmt(chosen.get('temp_c'), 0)} &deg;C", tone="red")

    def _verdict_class(verdict: Any) -> str:
        value = str(verdict or "").upper()
        if value == "OK":
            return "v-ok"
        if value in ("HOT", "ERR", "ABORT"):
            return "v-bad"
        if value in ("OFFLINE", "NO_DATA"):
            return "v-mute"
        return "v-warn"

    def row_html(row: Dict[str, Any], best: bool = False) -> str:
        cells = "".join(f"<td>{esc(row.get(knob.key))}</td>" for knob in caps.knobs)
        tr = ' class="best-row"' if best else ""
        return (
            f"<tr{tr}>{cells}"
            f"<td>{_value(row, 'hashrate_th', 2)}</td>"
            f"<td>{_value(row, 'power_w', 0)}</td>"
            f'<td class="v-strong">{_value(row, "j_per_th", 1)}</td>'
            f"<td>{_value(row, 'temp_c', 0)}</td>"
            f"<td>{_value(row, 'error_pct', 2)}</td>"
            f'<td class="{_verdict_class(row.get("verdict"))}">{esc(row.get("verdict"))}</td></tr>'
        )

    headers = "".join(f"<th>{esc(knob.label)} ({esc(knob.unit)})</th>" for knob in caps.knobs)
    good_rows = sorted(_good(results), key=lambda r: num(r.get("j_per_th"), 1e12))
    table_rows = "\n".join(
        row_html(row, best=(index == 0)) for index, row in enumerate(good_rows)
    )

    candidate_cards = ""
    if picks:
        for label, key, tone in (
            ("Most efficient", "efficiency", "green"),
            ("Max hashrate", "hashrate", "cyan"),
            ("Balanced", "balanced", "violet"),
            ("Lowest power", "lowest_power", "amber"),
        ):
            row = picks[key]
            candidate_cards += card(
                label,
                esc(_row_label(row, caps)),
                f"{fmt(row.get('hashrate_th'), 2)} TH/s &middot; {fmt(row.get('j_per_th'), 1)} J/TH",
                tone=tone,
            )

    evidence = "".join(f"<li>{esc(item)}</li>" for item in detection.info.evidence)
    notes = "".join(f"<li>{esc(item)}</li>" for item in detection.info.notes)
    warnings = "".join(f"<li>{esc(item)}</li>" for item in detection.warnings)
    caps_evidence = "".join(f"<li>{esc(item)}</li>" for item in caps.evidence)

    status_html = ""
    if run.stop_reason:
        status_html = f'<p class="sub">Stopped: {esc(run.stop_reason)}</p>'
    if saved_point:
        status_html += (
            '<p class="ok">Saved to the miner: '
            f"<b>{esc(saved_label)}</b> &middot; most efficient point, read back and confirmed.</p>"
        )
    elif save_error:
        status_html += (
            f'<p class="warn">Could not save the recommended point ({esc(save_error)}) - '
            "the original settings are still in place.</p>"
        )
    if not run.restored:
        status_html += (
            '<p class="warn">Original settings could NOT be restored. Set them back by hand: '
            f"{esc(_describe_original(run.original, caps))}</p>"
        )

    if chosen is None:
        body = f"""
        <div class="card best"><div class="lab">No recommendation</div>
        <div class="val" style="font-size:18px;color:var(--red)">The sweep collected no usable point</div>
        <div class="sub" style="margin:8px 0 0">{esc(run.stop_reason or 'see run.json')}</div></div>
        <p>Check that the miner is submitting shares and reports power draw.</p>
        """
    else:
        body = f"""
        <div class="grid">{knob_cards}</div>
        <h2 class="sec sec-candidates">Other candidates</h2>
        <div class="grid">{candidate_cards}</div>
        <h2 class="sec sec-points">All points (best efficiency first)</h2>
        <table>
        <tr>{headers}<th>TH/s</th><th>Watts</th><th>J/TH</th><th>&deg;C</th><th>err %</th><th>Status</th></tr>
        {table_rows}
        </table>
        <p class="sub" style="margin-top:18px">{esc(apply_hint(detection.info.family, chosen, caps)) if not saved_point else 'Saved and confirmed on the miner: ' + esc(saved_label) + ' (most efficient point).'}</p>
        """

    return f"""<!doctype html>
<html><head><meta charset="utf-8"><title>Sweet-spot {esc(detection.info.ip)}</title>
<style>
 :root{{
  --ink:#dbe4f0; --muted:#8fa0b5; --line:#243044; --panel:#151c26;
  --orange:#f7931a; --cyan:#38bdf8; --violet:#a78bfa;
  --green:#34d399; --red:#f87171; --amber:#fbbf24;
 }}
 body{{font-family:system-ui,Segoe UI,Arial,sans-serif;background:#0d1117;color:var(--ink);margin:0;padding:28px}}
 .brand{{display:flex;align-items:center;gap:16px}}
 .brand h1{{margin:0}}
 img.brand-gif{{width:64px;height:64px;border-radius:8px;border:1px solid var(--line);object-fit:cover}}
 h1{{color:var(--orange);margin:0 0 4px;letter-spacing:.2px}}
 h2.sec{{font-size:13px;letter-spacing:1px;text-transform:uppercase;margin-top:30px;
   padding:2px 0 2px 12px;border-left:4px solid currentColor}}
 .sec-candidates{{color:var(--cyan)}}
 .sec-points{{color:var(--violet)}}
 .sub{{color:var(--muted)}}
 .warn{{color:var(--red);font-weight:600}}
 .ok{{color:var(--green);font-weight:600}}
 .grid{{display:flex;gap:14px;flex-wrap:wrap;margin:18px 0}}
 .card{{background:var(--panel);border:1px solid var(--line);border-radius:12px;
   padding:14px 18px;min-width:170px;border-top:3px solid var(--line)}}
 .card .lab{{color:var(--muted);font-size:12px;text-transform:uppercase;letter-spacing:.6px}}
 .card .val{{font-size:22px;font-weight:600;color:var(--ink);margin-top:4px}}
 .tone-orange{{border-top-color:var(--orange)}} .tone-orange .val{{color:var(--orange)}}
 .tone-violet{{border-top-color:var(--violet)}} .tone-violet .val{{color:var(--violet)}}
 .tone-cyan{{border-top-color:var(--cyan)}}     .tone-cyan .val{{color:var(--cyan)}}
 .tone-green{{border-top-color:var(--green)}}   .tone-green .val{{color:var(--green)}}
 .tone-amber{{border-top-color:var(--amber)}}   .tone-amber .val{{color:var(--amber)}}
 .tone-red{{border-top-color:var(--red)}}       .tone-red .val{{color:var(--red)}}
 .best{{border-color:var(--orange);box-shadow:0 0 0 1px rgba(247,147,26,.28)}}
 table{{border-collapse:collapse;width:100%;background:var(--panel);
   border:1px solid var(--line);border-radius:10px;overflow:hidden}}
 th,td{{padding:8px 11px;text-align:right;border-bottom:1px solid #202b3a;font-size:14px}}
 th{{background:#1b2430;color:#9fb3c8;font-weight:600;font-size:11px;
   text-transform:uppercase;letter-spacing:.7px}}
 td:first-child,th:first-child{{text-align:left}}
 tbody tr:hover td,tr:hover td{{background:#1e2836}}
 tr.best-row td{{background:rgba(247,147,26,.09)}}
 td.v-strong{{color:var(--ink);font-weight:600}}
 td.v-ok{{color:var(--green);font-weight:600}}
 td.v-bad{{color:var(--red);font-weight:600}}
 td.v-warn{{color:var(--amber);font-weight:600}}
 td.v-mute{{color:var(--muted)}}
 details{{margin-top:24px;color:var(--muted);border-top:1px solid var(--line);padding-top:14px}}
 details summary{{color:var(--green);font-weight:600;cursor:pointer}}
 code{{color:var(--orange)}}
</style></head><body>
<div class="brand">
 {brand.gif_img()}
 <div>
  <h1>Miner Sweet-Spot Report</h1>
  <div class="sub">
   {esc(detection.info.ip)} &middot; {esc(detection.info.label)} &middot; firmware {esc(detection.info.firmware)}
   &middot; {esc(detection.info.algorithm)} &middot; generated {datetime.now():%Y-%m-%d %H:%M}
  </div>
 </div>
</div>
<div class="grid">
 {card("Open source", "yes" if detection.info.open_source else "no", detection.info.license, tone="green" if detection.info.open_source else "red")}
 {card("Baseline J/TH", fmt(baseline.get("j_per_th"), 1), f'{fmt(baseline.get("hashrate_th"), 2)} TH/s @ {fmt(baseline.get("power_w"), 0)} W', tone="cyan")}
 {card("Points", str(len(results)), f"{len(_good(results))} valid", tone="violet")}
 {card("Restored", "yes" if run.restored else "NO", _describe_original(run.original, caps), tone="green" if run.restored else "red")}
 {card("Saved to miner", esc(saved_label), "most efficient, confirmed", tone="green") if saved_point else ""}
</div>
{body}
{status_html}
<details><summary>Detection evidence</summary>
 <p class="sub">Firmware family: {esc(detection.info.family)} (confidence {esc(detection.confidence)})</p>
 <ul>{evidence}</ul>
 <p class="sub">Capability discovery</p>
 <ul>{caps_evidence}</ul>
 <p class="sub">Notes</p><ul>{notes}</ul>
 <p class="sub">Warnings</p><ul>{warnings}</ul>
</details>
</body></html>"""


def write_reports(outdir: str, ctx: Dict[str, Any]) -> Dict[str, str]:
    text = build_text(ctx)
    html_doc = build_html(ctx)
    text_path = os.path.join(outdir, "FINAL_RECOMMENDATION.txt")
    html_path = os.path.join(outdir, "report.html")
    atomic_write_text(text_path, text + "\n")
    atomic_write_text(html_path, html_doc)
    return {"text": text_path, "html": html_path}
