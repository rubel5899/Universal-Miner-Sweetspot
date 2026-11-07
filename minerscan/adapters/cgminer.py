"""CGMiner / BFGMiner adapter - detection and telemetry only.

CGMiner's TCP JSON API (port 4028) is a read-only statistics interface on every
firmware that implements it. There is no portable "set frequency" command, so
this adapter deliberately refuses to write.

It still matters for detection: finding port 4028 open and answering proves the
device is a CGMiner-family miner, which is open source but not tunable here.
"""

from __future__ import annotations

import re
from typing import Any, Dict, List, Optional

from .. import fingerprints
from ..http import TransportError, parse_cgminer, tcp_json
from ..model import Capabilities, DeviceInfo, Reading
from ..util import num, num_or_none
from .base import AdapterError, BaseAdapter, NotWritable


def probe(host: str, port: int = 4028) -> Optional[Dict[str, Any]]:
    try:
        text = tcp_json(host, port, {"command": "summary"}, timeout=4)
    except TransportError:
        return None
    payload = parse_cgminer(text)
    summary = payload.get("SUMMARY")
    if isinstance(summary, list) and summary:
        return summary[0]
    if isinstance(summary, dict) and summary:
        return summary
    return None


# CGMiner's own JSON carries no vendor field, but the stats block does mention
# the board/firmware ("AVALON0", "Antminer S19", "Nano3s", ...).  That is enough
# to tell stock closed firmware apart from a plain open-source cgminer build.
VENDOR_HINTS = (
    ("avalon", ("avalon", "canaan", "nano3", "nano 3", "avalonminer")),
    ("whatsminer", ("whatsminer", "whats miner", "m30s", "m31s", "m50s", "m60s")),
    ("innosilicon", ("innosilicon", "terminator", "t2t", "t3t")),
    ("bitmain", ("antminer", "bitmain", "s19", "s17", "t19", "t17", "s21", "s9")),
    ("luxos", ("luxos",)),
    ("vnish", ("vnish",)),
    ("braiinsos", ("braiins", "bosminer", "bos+")),
)

# Families that are closed source: seeing one of these in the CGMiner stats
# means the *firmware* is closed even though the stats daemon is open source.
CLOSED_VENDORS = {"avalon", "whatsminer", "innosilicon", "bitmain", "luxos", "vnish"}


def vendor_from_text(text: str) -> Optional[str]:
    lowered = (text or "").lower()
    if not lowered:
        return None
    for family, needles in VENDOR_HINTS:
        if any(needle in lowered for needle in needles):
            return family
    return None


def _stats_row(host: str, port: int) -> Dict[str, Any]:
    try:
        payload = parse_cgminer(tcp_json(host, port, {"command": "stats"}, timeout=4))
    except TransportError:
        return {}
    rows = payload.get("STATS")
    if isinstance(rows, list) and rows:
        return rows[0] if isinstance(rows[0], dict) else {}
    return rows if isinstance(rows, dict) else {}


def probe_details(host: str, port: int = 4028) -> Dict[str, Any]:
    """Summary + stats + a best-guess firmware vendor. Never raises."""
    summary = probe(host, port) or {}
    stats = _stats_row(host, port)
    blob = " ".join(
        str(value)
        for row in (summary, stats)
        for value in row.values()
        if isinstance(value, (str, int, float))
    )
    vendor = vendor_from_text(blob)
    stats_id = str(stats.get("ID") or stats.get("Type") or "")
    board = str(stats.get("BVer") or stats.get("Type") or "")
    if not board or board in ("None", "0"):
        match = re.search(r"Ver\[([^\]]+)\]", blob)
        if match:
            board = match.group(1)
    return {
        "summary": summary,
        "stats": stats,
        "vendor": vendor,
        "stats_id": stats_id,
        "board": board.strip(),
    }


def _find_key(row: Dict[str, Any], *needles: str) -> Optional[float]:
    for key, value in row.items():
        lowered = str(key).lower()
        if all(needle in lowered for needle in needles):
            found = num_or_none(value)
            if found is not None:
                return found
    return None


class CGMinerAdapter(BaseAdapter):
    family = "cgminer"

    def __init__(self, host: str, port: int = 4028, settings: Optional[Dict[str, Any]] = None) -> None:
        super().__init__(None, host, settings)
        self.port = port
        self.summary = probe(host, port) or {}
        self._stats: Dict[str, Any] = {}

    def _command(self, command: str) -> Dict[str, Any]:
        try:
            text = tcp_json(self.ip, self.port, {"command": command}, timeout=5)
        except TransportError as exc:
            raise AdapterError(f"CGMiner {command} failed: {exc}") from None
        return parse_cgminer(text)

    # ---------------------------------------------------------------- identity
    def describe(self) -> DeviceInfo:
        fw = fingerprints.describe(self.family)
        device = DeviceInfo(
            ip=self.ip,
            family=self.family,
            family_label=fw.label,
            firmware=str(self.summary.get("Description") or self.summary.get("Type") or "cgminer"),
            model=str(self.summary.get("Type") or "unknown"),
            asic="unknown",
            coin="unknown",
            algorithm="unknown",
            open_source=fw.open_source,
            license=fw.license,
            source_url=fw.source_url,
            writable=False,
        )
        device.evidence.append(f"TCP {self.port} answered CGMiner 'summary' JSON")
        device.notes.append(fw.notes)
        return device

    # ------------------------------------------------------------- capabilities
    def capabilities(self) -> Capabilities:
        fw = fingerprints.describe(self.family)
        return Capabilities(
            knobs=[],
            notes=[fw.notes, "A sweep needs a writable frequency/voltage/power knob; none exists here."],
            evidence=[f"TCP {self.port} CGMiner API is statistics-only"],
        )

    # ---------------------------------------------------------------- telemetry
    def read(self) -> Reading:
        summary = self.summary
        try:
            payload = self._command("summary")
            rows = payload.get("SUMMARY")
            if isinstance(rows, list) and rows:
                summary = rows[0]
                self.summary = summary
        except AdapterError:
            pass

        try:
            stats = self._command("stats")
            rows = stats.get("STATS")
            self._stats = rows[0] if isinstance(rows, list) and rows else (rows or {})
        except AdapterError:
            self._stats = {}

        mhs = num(summary.get("MHS av") or summary.get("MHS 1m") or summary.get("MHS 5m"))
        # MHS = megahash/s -> GH/s is /1000
        hashrate_ghs = mhs / 1000.0

        power_w = _find_key(self._stats, "power") or _find_key(self.summary, "power") or 0.0
        temp_c = _find_key(self._stats, "temp") or _find_key(self.summary, "temp")
        fan_rpm = _find_key(self._stats, "fan")

        errors = num(summary.get("Hardware Errors"))
        accepted = num(summary.get("Accepted"))
        rejected = num(summary.get("Rejected"))
        total = errors + accepted + rejected
        error_pct = (errors / total * 100.0) if total > 0 else None

        return Reading(
            hashrate_ghs=hashrate_ghs,
            power_w=num(power_w),
            temp_c=temp_c,
            vr_temp_c=None,
            error_pct=error_pct,
            fan_rpm=fan_rpm,
            shares_accepted=accepted or None,
            shares_rejected=rejected or None,
            applied={},
            extra={"elapsed_s": num_or_none(summary.get("Elapsed"))},
        )

    # ------------------------------------------------------------------- writes
    def snapshot(self) -> Dict[str, Any]:
        raise NotWritable("CGMiner exposes no portable tuning command; refusing to write")

    def apply(self, point: Dict[str, float]) -> None:
        raise NotWritable("CGMiner exposes no portable tuning command; refusing to write")

    def restore(self, snapshot: Dict[str, Any]) -> None:
        return None
