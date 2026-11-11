"""Firmware + firewall audit.

Given an IP (or ``ip:port``), this module answers four questions:

1. Which ports answer, and what is behind them?          -> firewall / port map
2. Which firmware family is running?                     -> fingerprint scoring
3. Is that firmware open source?                         -> knowledge base
4. Can this tool safely change settings on it?           -> adapter + capabilities

It never writes to a device. ``detect()`` is pure reconnaissance.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from html import unescape
from typing import Any, Dict, List, Optional

from . import fingerprints
from . import support as support_mod
from .adapters import HTTP_ADAPTERS, axeos, braiinsos, cgminer
from .adapters.base import AdapterError, AuthRequired, BaseAdapter
from .http import Http, HttpError, TransportError, probe_tcp, tcp_banner
from .model import Capabilities, DeviceInfo
from .util import log, parse_target

# Ports worth asking about. 22/50051 are supporting evidence; 4028 is CGMiner.
SCAN_PORTS = (22, 80, 443, 8080, 4028, 50051)


@dataclass
class Detection:
    info: DeviceInfo
    ports: Dict[int, bool] = field(default_factory=dict)
    open_ports: List[int] = field(default_factory=list)
    ssh_banner: str = ""
    http_evidence: Dict[str, Any] = field(default_factory=dict)
    classification: Dict[str, Any] = field(default_factory=dict)
    adapter: Optional[BaseAdapter] = None
    capabilities: Optional[Capabilities] = None
    support: Optional[support_mod.SupportVerdict] = None
    http: Optional[Http] = None
    confidence: str = "none"
    auth_required: bool = False
    error: str = ""
    warnings: List[str] = field(default_factory=list)
    preflight_blockers: List[str] = field(default_factory=list)
    attempts: List[str] = field(default_factory=list)

    @property
    def identified(self) -> bool:
        return self.info.family != "unknown"

    @property
    def refusal_reasons(self) -> List[str]:
        """Every hard reason this device must not be written to."""
        reasons: List[str] = []
        if self.capabilities is not None:
            reasons.extend(self.capabilities.refusal_reasons)
        reasons.extend(self.preflight_blockers)
        if self.support is not None and not self.support.allowed:
            reasons.append("support policy: " + self.support.reason)
        return reasons

    @property
    def programmable(self) -> bool:
        return (
            self.adapter is not None
            and self.capabilities is not None
            and self.capabilities.writable
            and not self.auth_required
            and self.support is not None
            and self.support.allowed
            and not self.refusal_reasons
        )

    @property
    def target(self) -> str:
        if self.http and self.http.port:
            return f"{self.info.ip}:{self.http.port}"
        return self.info.ip


def _title_of(body: str) -> str:
    match = re.search(r"<title[^>]*>(.*?)</title>", body or "", re.IGNORECASE | re.DOTALL)
    if not match:
        return ""
    return unescape(re.sub(r"\s+", " ", match.group(1))).strip()[:160]


def _header_blob(headers: Dict[str, str]) -> str:
    return " ".join(f"{key}: {value}" for key, value in (headers or {}).items())[:2000]


def _realm_of(headers: Dict[str, str]) -> str:
    for key, value in (headers or {}).items():
        if key.lower() == "www-authenticate":
            return str(value)
    return ""


def fingerprint_http(http: Http) -> Dict[str, Any]:
    """Fetch the landing page for text evidence. Never raises."""
    evidence: Dict[str, Any] = {}
    try:
        status, headers, body, final = http.get("/", timeout=6)
        evidence.update(
            {
                "status": status,
                "title": _title_of(body),
                "body": (body or "")[:8000],
                "server": (headers or {}).get("Server", ""),
                "header": _header_blob(headers),
                "redirect": final if final and final.rstrip("/") != http._origin().rstrip("/") else "",
            }
        )
        realm = _realm_of(headers)
        if realm:
            evidence["realm"] = realm
    except HttpError as exc:
        evidence["status"] = exc.status
        evidence["header"] = _header_blob(exc.headers)
        evidence["body"] = (exc.body or "")[:8000]
        evidence["title"] = _title_of(exc.body or "")
        realm = _realm_of(exc.headers)
        if realm:
            evidence["realm"] = realm
    except TransportError:
        pass
    return evidence


def _fallback_info(host: str, family: str, evidence: Optional[Dict[str, Any]] = None,
                   reasons: Optional[List[str]] = None) -> DeviceInfo:
    fw = fingerprints.describe(family)
    evidence = evidence or {}
    info = DeviceInfo(
        ip=host,
        family=family,
        family_label=fw.label,
        firmware=str(evidence.get("title") or fw.label),
        model=str(evidence.get("title") or "unknown"),
        open_source=fw.open_source,
        license=fw.license,
        source_url=fw.source_url,
        writable=False,
    )
    info.evidence.extend(reasons or [])
    if evidence.get("title"):
        info.evidence.append(f"HTTP title: {evidence['title']}")
    if evidence.get("server"):
        info.evidence.append(f"HTTP server header: {evidence['server']}")
    if fw.notes:
        info.notes.append(fw.notes)
    return info


def _http_candidates(host: str, port_hint: Optional[int], ports: Dict[int, bool]) -> List[tuple]:
    candidates: List[tuple] = []
    if port_hint:
        candidates.append((port_hint, "https" if port_hint in (443, 8443) else "http"))
        if port_hint not in (443, 8443):
            candidates.append((port_hint, "https"))
    else:
        if ports.get(80):
            candidates.append((80, "http"))
        if ports.get(443):
            candidates.append((443, "https"))
        if ports.get(8080):
            candidates.append((8080, "http"))
        if ports.get(8080):
            candidates.append((8080, "https"))
    seen = set()
    unique = []
    for entry in candidates:
        if entry not in seen:
            seen.add(entry)
            unique.append(entry)
    return unique


def detect(
    raw_target: str,
    user: Optional[str] = None,
    password: Optional[str] = None,
    timeout: float = 6.0,
    settings: Optional[Dict[str, Any]] = None,
    preflight: bool = True,
    verbose: bool = True,
) -> Detection:
    host, port_hint = parse_target(raw_target)
    say = log if verbose else (lambda message: None)
    detection = Detection(info=DeviceInfo(ip=host))

    ports_to_scan = [port_hint] if port_hint else list(SCAN_PORTS)
    say(f"scanning {host} -> ports {', '.join(str(p) for p in ports_to_scan)}")
    for port in ports_to_scan:
        if not port:
            continue
        is_open = probe_tcp(host, port, 1.2)
        detection.ports[int(port)] = is_open
        detection.attempts.append(f"{port}/tcp {'open' if is_open else 'closed/filtered'}")
    detection.open_ports = sorted(p for p, is_open in detection.ports.items() if is_open)

    if not detection.open_ports:
        detection.error = (
            "nothing answered on ports "
            + ", ".join(str(p) for p in ports_to_scan)
            + " - wrong IP, device offline, or a firewall is dropping connections"
        )
        return detection

    say(f"open ports: {', '.join(str(p) for p in detection.open_ports)}")

    if detection.ports.get(22):
        detection.ssh_banner = tcp_banner(host, 22)
        if detection.ssh_banner:
            detection.attempts.append(f"22/tcp banner: {detection.ssh_banner[:90]}")

    exploited = False
    for port, scheme in _http_candidates(host, port_hint, detection.ports):
        if not detection.ports.get(port) and port != port_hint:
            continue
        http = Http(host, port=port, scheme=scheme, timeout=timeout, user=user, password=password)
        label = f"{scheme}://{host}:{port}"
        say(f"probing {label}")
        detection.attempts.append(f"probe {label}")

        for module in HTTP_ADAPTERS:
            try:
                evidence = module.probe(http)
            except AuthRequired as exc:
                detection.attempts.append(f"{label} -> auth challenge on {module.__name__}")
                detection.auth_required = True
                if module is braiinsos:
                    detection.info = _fallback_info(host, "braiinsos", reasons=[str(exc)])
                    detection.confidence = "medium"
                continue
            except Exception as exc:  # a probe must never kill detection
                detection.attempts.append(f"{label} -> {module.__name__} probe error: {type(exc).__name__}")
                continue

            if not evidence:
                continue

            if module is axeos:
                try:
                    adapter = axeos.AxeOSAdapter(http, host, evidence, settings=settings)
                except Exception as exc:
                    detection.attempts.append(f"{label} -> AxeOS adapter error: {exc}")
                    continue
                detection.http = http
                detection.adapter = adapter
                detection.classification = {
                    "family": "axeos",
                    "confidence": "high",
                    "reasons": ["GET /api/system/info returned AxeOS JSON"],
                }
                try:
                    detection.info = adapter.describe()
                except Exception as exc:
                    detection.info = _fallback_info(host, "axeos", reasons=[f"describe failed: {exc}"])
                detection.confidence = "high"
                try:
                    detection.capabilities = adapter.capabilities()
                except Exception as exc:
                    detection.warnings.append(f"could not read declared limits: {exc}")
                exploited = True
                break

            if module is braiinsos:
                auth_only = "api_braiinsos_auth" in evidence and "api_braiinsos" not in evidence
                version = evidence.get("api_braiinsos") or {}
                adapter = braiinsos.BraiinsOSAdapter(http, host, settings=settings, version=version)
                detection.http = http
                detection.classification = {
                    "family": "braiinsos",
                    "confidence": "high",
                    "reasons": ["GET /api/v1/version/ answered like BraiinsOS"],
                }
                try:
                    detection.info = adapter.describe()
                    detection.adapter = adapter
                    detection.confidence = "high"
                    try:
                        detection.capabilities = adapter.capabilities()
                    except Exception as exc:
                        detection.warnings.append(f"could not read declared limits: {exc}")
                except AuthRequired as exc:
                    detection.auth_required = True
                    detection.info = _fallback_info(host, "braiinsos", reasons=[str(exc)])
                    detection.info.notes.append(str(exc))
                    detection.confidence = "medium"
                except AdapterError as exc:
                    detection.info = _fallback_info(host, "braiinsos", reasons=[str(exc)])
                    detection.confidence = "medium"
                exploited = True
                break

        if not exploited:
            evidence = fingerprint_http(http)
            if evidence:
                detection.http_evidence = evidence
                detection.attempts.append(
                    f"{label} -> HTTP {evidence.get('status')} title={evidence.get('title')!r}"
                )
                verdict = fingerprints.classify(
                    {
                        **evidence,
                        "ssh": detection.ssh_banner,
                    }
                )
                detection.classification = verdict
                if verdict["family"] != "unknown":
                    detection.info = _fallback_info(
                        host, verdict["family"], evidence=evidence, reasons=verdict["reasons"]
                    )
                    detection.confidence = verdict["confidence"]

        if exploited:
            break

    # CGMiner only if nothing HTTP identified a tunable firmware.
    if detection.adapter is None and detection.ports.get(4028):
        say("probing TCP 4028 (CGMiner)")
        detection.attempts.append("probe tcp://%s:4028 (CGMiner summary)" % host)
        details = cgminer.probe_details(host)
        summary = details.get("summary") or {}
        if summary:
            adapter = cgminer.CGMinerAdapter(host, 4028, settings)
            detection.adapter = adapter
            detection.capabilities = adapter.capabilities()

            http_family = detection.info.family
            vendor = details.get("vendor")
            closed = fingerprints.CLOSED_FAMILIES
            if vendor in closed:
                firmware_family = vendor
            elif http_family in closed:
                firmware_family = http_family
            else:
                firmware_family = "cgminer"

            if firmware_family == "cgminer":
                detection.info = adapter.describe()
                detection.confidence = "high"
                detection.classification = {
                    "family": "cgminer",
                    "confidence": "high",
                    "reasons": ["TCP 4028 answered a CGMiner JSON command"],
                }
            else:
                # The stats port is open source, the firmware behind it is not.
                # Keep the real vendor so the report says "closed", not "tunable".
                reasons = ["TCP 4028 answered a CGMiner JSON command"]
                if details.get("stats_id") or details.get("board"):
                    reasons.append(
                        "TCP 4028 stats identify the firmware as "
                        f"{fingerprints.describe(firmware_family).label} "
                        f"({details.get('stats_id') or details.get('board')})"
                    )
                detection.info = _fallback_info(
                    host, firmware_family, evidence=detection.http_evidence, reasons=reasons
                )
                if details.get("board"):
                    board = str(details["board"])
                    detection.info.firmware = board
                    short = board.split("-")[0].strip()
                    if short and detection.info.model.lower() in ("avalon device", "unknown", ""):
                        detection.info.model = short
                detection.info.notes.append(
                    "The CGMiner stats port is open source, but the firmware that runs the "
                    "miner is not. There is no documented way to change its limits, so it is "
                    "reported as closed and is not swept."
                )
                if vendor == firmware_family or http_family == firmware_family:
                    detection.confidence = "high"
                else:
                    detection.confidence = "medium"
                detection.classification = {
                    "family": firmware_family,
                    "confidence": detection.confidence,
                    "reasons": reasons,
                }

    # Final classification pass using everything we learned.
    if detection.info.family == "unknown" and not detection.classification:
        verdict = fingerprints.classify(
            {
                **(detection.http_evidence or {}),
                "ssh": detection.ssh_banner,
                "cgminer": bool(detection.ports.get(4028)),
            }
        )
        detection.classification = verdict
        detection.confidence = verdict["confidence"]
        if verdict["family"] != "unknown":
            detection.info = _fallback_info(
                host, verdict["family"], evidence=detection.http_evidence, reasons=verdict["reasons"]
            )

    # Fail-closed support policy.  The complete identity must be explicitly
    # verified before anything may be written; unknown hardware and firmware
    # stay read-only.  A policy failure must never open the write path.
    try:
        detection.support = support_mod.evaluate(detection.info, settings or {})
    except Exception as exc:  # pragma: no cover - defensive
        detection.support = support_mod.SupportVerdict(
            allowed=False,
            known=False,
            reason=f"support policy could not be evaluated: {type(exc).__name__}: {exc}",
        )

    if detection.info.family != "unknown":
        detection.info.ip = host
        detection.info.writable = detection.programmable
        fw = fingerprints.describe(detection.info.family)
        if fw.open_source:
            detection.info.open_source = True
        if detection.auth_required and not detection.info.notes:
            detection.info.notes.append("Device needs a login before it can be read or tuned.")

    if detection.adapter is None and detection.info.family == "unknown":
        if detection.open_ports:
            detection.error = (
                "ports answered but no known miner API was found - the firmware is either closed, "
                "custom, or sitting behind a firewall that allows TCP but blocks HTTP"
            )
        else:
            detection.error = "no usable interface found"

    # Read-only sanity checks (never writes).  Any blocker here prevents the
    # first write; warnings stay advisory.
    if preflight and detection.adapter is not None and not detection.auth_required:
        try:
            blockers = detection.adapter.preflight_blockers()
            if blockers:
                detection.preflight_blockers.extend(blockers)
        except AdapterError as exc:
            detection.preflight_blockers.append(str(exc))
        except Exception as exc:
            detection.preflight_blockers.append(
                f"could not complete the safety preflight: {type(exc).__name__}: {exc}"
            )
        try:
            detection.warnings.extend(detection.adapter.preflight())
        except AdapterError as exc:
            detection.warnings.append(str(exc))
        except Exception as exc:
            detection.warnings.append(f"preflight failed: {type(exc).__name__}: {exc}")

    # Recompute after preflight: a blocker discovered here must also mark the
    # DeviceInfo read-only, not just the Detection.
    if detection.info.family != "unknown":
        detection.info.writable = detection.programmable

    return detection


def detection_summary(detection: Detection) -> Dict[str, Any]:
    """JSON-friendly view for ``scan --json`` and the generated config file."""
    info = detection.info
    fw = fingerprints.describe(info.family)
    capabilities = detection.capabilities
    return {
        "target": detection.target,
        "reachable": bool(detection.open_ports),
        "open_ports": detection.open_ports,
        "ssh_banner": detection.ssh_banner,
        "firmware": {
            "family": info.family,
            "label": info.family_label,
            "version": info.firmware,
            "manufacturer": info.manufacturer,
            "model": info.model,
            "hardware_revision": info.hardware_revision,
            "asic": info.asic,
            "coin": info.coin,
            "algorithm": info.algorithm,
            "open_source": info.open_source,
            "license": info.license,
            "source_url": info.source_url,
            "programmable": detection.programmable,
            "tuning": fw.tuning,
            "confidence": detection.confidence,
            "evidence": info.evidence,
            "notes": info.notes,
        },
        "support": None
        if detection.support is None
        else {
            "allowed": detection.support.allowed,
            "known": detection.support.known,
            "reason": detection.support.reason,
        },
        "refusal_reasons": detection.refusal_reasons,
        "access": {
            "auth_required": detection.auth_required,
            "writable": detection.programmable,
            "warnings": detection.warnings,
            "preflight_blockers": detection.preflight_blockers,
        },
        "capabilities": None
        if capabilities is None
        else {
            "hash_unit": capabilities.hash_unit,
            "max_power_w": capabilities.max_power_w,
            "knobs": [
                {
                    "key": knob.key,
                    "label": knob.label,
                    "unit": knob.unit,
                    "min": knob.minimum,
                    "max": knob.maximum,
                    "default": knob.default,
                    "step": knob.step,
                    "values": knob.values,
                    "writable": knob.writable,
                }
                for knob in capabilities.knobs
            ],
            "notes": capabilities.notes,
            "evidence": capabilities.evidence,
        },
        "error": detection.error,
        "attempts": detection.attempts,
    }


def save_json(path: str, payload: Dict[str, Any]) -> None:
    from .util import atomic_write_json

    atomic_write_json(path, payload)
    log(f"config written: {path}")


def _unused(value: Any) -> None:  # pragma: no cover - keeps linters quiet
    return None
