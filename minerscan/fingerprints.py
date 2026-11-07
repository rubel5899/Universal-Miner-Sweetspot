"""Firmware fingerprint knowledge base.

This is the part that answers "what father [firmware] is this miner using, and
is it open source?".  Detection never guesses from a single byte: probes feed
evidence (HTTP titles, API replies, auth realms, SSH banners, port maps) and
this module scores the evidence into a family plus a confidence level.

Only families marked ``programmable=True`` here are allowed to be swept.
Closed firmware is reported explicitly instead of being poked at blindly.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Tuple


@dataclass
class Firmware:
    family: str
    label: str
    open_source: bool
    license: str
    source_url: str
    programmable: bool
    tuning: str
    notes: str = ""


FIRMWARES: Dict[str, Firmware] = {
    "axeos": Firmware(
        family="axeos",
        label="AxeOS / ESP-Miner",
        open_source=True,
        license="GPL-3.0",
        source_url="https://github.com/bitaxeorg/ESP-Miner",
        programmable=True,
        tuning="frequency + core voltage (enumerated by the firmware)",
        notes="Bitaxe Gamma/Supra/Hex/602/650, NerdQAxe, NerdOctaxe, Lucky Miner "
              "and other ESP-Miner forks share this API.",
    ),
    "braiinsos": Firmware(
        family="braiinsos",
        label="BraiinsOS / BOS+",
        open_source=True,
        license="GPL-3.0",
        source_url="https://github.com/braiins/braiins-os",
        programmable=True,
        tuning="power target in watts (the firmware autotunes frequency/voltage)",
        notes="Antminer S17/S19/T19/S21 and some Whatsminer models. The tuner does "
              "its own frequency/voltage work, so the sweet spot is a watt target.",
    ),
    "cgminer": Firmware(
        family="cgminer",
        label="CGMiner / BFGMiner",
        open_source=True,
        license="GPL-3.0",
        source_url="https://github.com/ckolivas/cgminer",
        programmable=False,
        tuning="none over the standard API",
        notes="Open source, but the TCP 4028 API only reads statistics. No "
              "frequency/voltage/power target can be set, so a sweep is refused.",
    ),
    "nerdminer": Firmware(
        family="nerdminer",
        label="NerdMiner",
        open_source=True,
        license="GPL-3.0",
        source_url="https://github.com/BitMaker-hub/NerdMiner_v2",
        programmable=False,
        tuning="none",
        notes="Lottery miner with no overclock API. Nothing to sweep.",
    ),
    "luxos": Firmware(
        family="luxos",
        label="LuxOS",
        open_source=False,
        license="closed",
        source_url="https://luxos.com",
        programmable=False,
        tuning="vendor only",
        notes="Closed firmware. Not programmable by this tool.",
    ),
    "vnish": Firmware(
        family="vnish",
        label="VNish",
        open_source=False,
        license="closed",
        source_url="https://vnish.net",
        programmable=False,
        tuning="vendor only",
        notes="Closed firmware. Not programmable by this tool.",
    ),
    "bitmain": Firmware(
        family="bitmain",
        label="Bitmain stock (Antminer)",
        open_source=False,
        license="closed",
        source_url="https://www.bitmain.com",
        programmable=False,
        tuning="vendor only",
        notes="Stock Antminer firmware. Flash BraiinsOS to make it tunable.",
    ),
    "whatsminer": Firmware(
        family="whatsminer",
        label="Whatsminer stock",
        open_source=False,
        license="closed",
        source_url="https://www.whatsminer.com",
        programmable=False,
        tuning="vendor only",
        notes="Stock Whatsminer firmware. Supports some BraiinsOS builds on selected models.",
    ),
    "innosilicon": Firmware(
        family="innosilicon",
        label="Innosilicon stock",
        open_source=False,
        license="closed",
        source_url="https://www.innosilicon.com",
        programmable=False,
        tuning="vendor only",
        notes="Closed firmware. Not programmable by this tool.",
    ),
    "avalon": Firmware(
        family="avalon",
        label="Canaan Avalon stock",
        open_source=False,
        license="closed",
        source_url="https://www.canaan.io",
        programmable=False,
        tuning="vendor only",
        notes="Closed firmware. Not programmable by this tool.",
    ),
    "unknown": Firmware(
        family="unknown",
        label="unknown",
        open_source=False,
        license="unknown",
        source_url="",
        programmable=False,
        tuning="unknown",
        notes="Could not identify the firmware. Nothing will be written to this device.",
    ),
}


# (family, regex, weight, where)
# `where` is any of: title, body, server, header, realm, ssh, redirect.
SIGNATURES: List[Tuple[str, str, int, Tuple[str, ...]]] = [
    ("axeos", r"axe\s*os", 5, ("title", "body", "header")),
    ("axeos", r"esp-?miner", 4, ("title", "body", "header", "server")),
    ("axeos", r"bitaxe", 4, ("title", "body", "header")),
    ("axeos", r"nerd\s*q\s*axe", 5, ("title", "body")),
    ("axeos", r"nerd\s*octaxe", 5, ("title", "body")),
    ("axeos", r"lucky\s*miner", 2, ("title", "body")),
    ("braiinsos", r"braiins", 5, ("title", "body", "header", "realm", "redirect")),
    ("braiinsos", r"bos\+?miner", 5, ("title", "body", "header")),
    ("braiinsos", r"bos\s*api", 4, ("title", "body", "realm")),
    ("luxos", r"lux\s*os", 6, ("title", "body", "header")),
    ("vnish", r"vnish", 6, ("title", "body", "header")),
    ("bitmain", r"ant\s*miner", 4, ("title", "body", "header")),
    ("bitmain", r"bitmain", 4, ("title", "body", "header", "realm")),
    ("whatsminer", r"whats\s*miner", 5, ("title", "body", "header")),
    ("innosilicon", r"innosilicon", 5, ("title", "body", "header")),
    ("avalon", r"avalon", 4, ("title", "body", "header")),
    ("avalon", r"canaan", 3, ("title", "body", "header")),
    ("nerdminer", r"nerd\s*miner", 5, ("title", "body")),
    ("cgminer", r"cgminer", 3, ("title", "body", "header")),
    ("cgminer", r"bfgminer", 3, ("title", "body", "header")),
]

# AP/closed-firmware families that are definitely not tunable by us.
CLOSED_FAMILIES = {"luxos", "vnish", "bitmain", "whatsminer", "innosilicon", "avalon"}

_ALGO_BY_ASIC = {
    "bm1366": ("Bitcoin", "SHA-256"),
    "bm1368": ("Bitcoin", "SHA-256"),
    "bm1370": ("Bitcoin", "SHA-256"),
    "bm1397": ("Bitcoin", "SHA-256"),
    "bm1398": ("Bitcoin", "SHA-256"),
    "bm1387": ("Bitcoin", "SHA-256"),
    "bm1485": ("Litecoin / Dogecoin", "Scrypt"),
    "bm1489": ("Litecoin / Dogecoin", "Scrypt"),
    "bm1491": ("Litecoin / Dogecoin", "Scrypt"),
}


def algo_for_asic(model: str) -> Tuple[str, str]:
    key = (model or "").strip().lower()
    return _ALGO_BY_ASIC.get(key, ("unknown", "unknown"))


def classify(evidence: Dict[str, Any]) -> Dict[str, Any]:
    """Score evidence into a firmware family.

    Returns ``{"family", "confidence", "score", "reasons"}`` where confidence is
    high / medium / low / none.
    """
    scores: Dict[str, int] = {}
    reasons: Dict[str, List[str]] = {}

    for family, pattern, weight, where in SIGNATURES:
        for source in where:
            text = evidence.get(source) or ""
            if not text:
                continue
            if re.search(pattern, str(text), re.IGNORECASE):
                scores[family] = scores.get(family, 0) + weight
                reasons.setdefault(family, []).append(f"{source} matched /{pattern}/")
                break

    # Hard signals beat text guessing.
    if evidence.get("api_axeos"):
        scores["axeos"] = scores.get("axeos", 0) + 10
        reasons.setdefault("axeos", []).append("GET /api/system/info returned AxeOS JSON")
    if evidence.get("api_braiinsos"):
        scores["braiinsos"] = scores.get("braiinsos", 0) + 10
        reasons.setdefault("braiinsos", []).append("GET /api/v1/... returned BraiinsOS JSON")
    if evidence.get("api_braiinsos_auth"):
        scores["braiinsos"] = scores.get("braiinsos", 0) + 7
        reasons.setdefault("braiinsos", []).append("GET /api/v1/... answered 401 (BraiinsOS auth)")
    if evidence.get("cgminer"):
        scores["cgminer"] = scores.get("cgminer", 0) + 8
        reasons.setdefault("cgminer", []).append("TCP 4028 answered a CGMiner JSON command")

    ssh = (evidence.get("ssh") or "").lower()
    if "dropbear" in ssh:
        for family in ("braiinsos", "luxos", "vnish", "bitmain"):
            if scores.get(family):
                scores[family] += 1
                reasons.setdefault(family, []).append("Dropbear SSH banner")

    if not scores:
        return {"family": "unknown", "confidence": "none", "score": 0, "reasons": []}

    ranked = sorted(scores.items(), key=lambda item: item[1], reverse=True)
    family, score = ranked[0]
    runner_up = ranked[1][1] if len(ranked) > 1 else 0

    if score >= 9 and (score - runner_up) >= 3:
        confidence = "high"
    elif score >= 5:
        confidence = "medium"
    else:
        confidence = "low"

    # A weak text match must never unlock write access to a closed device.
    if family in CLOSED_FAMILIES and confidence == "low":
        confidence = "medium"

    return {
        "family": family,
        "confidence": confidence,
        "score": score,
        "reasons": reasons.get(family, []),
        "runner_up": ranked[1][0] if len(ranked) > 1 else None,
    }


def describe(family: str) -> Firmware:
    return FIRMWARES.get(family, FIRMWARES["unknown"])
