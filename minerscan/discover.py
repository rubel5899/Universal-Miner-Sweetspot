"""Find miners on the local network.

Nothing here writes to a device.  The flow is:

1. work out which subnets this PC is on (or use the ones you gave it)
2. connect to the miner-ish ports of every address, in parallel
3. for every address that answered, run the normal read-only ``detect()``
4. return the devices that look like miners, plus the ones that did not

The result is what ``sweetspot.py discover`` prints as a numbered list, so a
user can pick a miner instead of typing an IP they had to look up first.
"""

from __future__ import annotations

import html
import ipaddress
import socket
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, Callable, Dict, Iterable, List, Optional, Sequence, Tuple

from . import brand
from . import detect as detect_mod
from .util import atomic_write_text, log

# Ports worth asking about when looking for a miner.  22 is deliberately *not*
# here: almost every computer, phone and printer has it, and it tells us
# nothing about a miner.  Use ``--ports`` if you want it.
DISCOVERY_PORTS = (80, 8080, 443, 4028, 50051)

# Where ``discover --html`` writes the browser-viewable report by default.
DEFAULT_HTML = "network-report.html"

# Ports that usually carry a web UI.  If one of these is open, detection can
# scan the whole usual port map from the bare IP.
WEB_PORTS = (80, 443, 8080, 8443)

MAX_HOSTS = 4096          # refuse anything bigger than a /20 by accident
DEFAULT_TIMEOUT = 0.35    # connect timeout per port during the sweep
DEFAULT_WORKERS = 128     # parallel connect attempts
IDENTIFY_WORKERS = 6      # parallel full detections


# --------------------------------------------------------------------- targets
def local_ipv4() -> str:
    """The address this PC uses to reach the internet (no packets are sent)."""
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.settimeout(0.3)
        try:
            sock.connect(("8.8.8.8", 80))
            return str(sock.getsockname()[0])
        finally:
            sock.close()
    except OSError:
        return ""


def local_addresses() -> List[str]:
    """Every plausible IPv4 address on this machine."""
    found: List[str] = []
    candidates = []
    try:
        candidates.extend(info[4][0] for info in socket.getaddrinfo(socket.gethostname(), None, socket.AF_INET))
    except OSError:
        pass
    candidates.append(local_ipv4())
    for text in candidates:
        try:
            address = ipaddress.ip_address((text or "").strip())
        except ValueError:
            continue
        if address.version != 4 or address.is_loopback or address.is_link_local or address.is_unspecified:
            continue
        if not address.is_private:
            continue
        if str(address) not in found:
            found.append(str(address))
    return found


def parse_subnet(text: str) -> ipaddress.IPv4Network:
    """Accept ``192.168.0.0/24``, ``192.168.0``, ``192.168.0.154`` or ``10.0.0.0/16``."""
    value = (text or "").strip()
    if not value:
        raise ValueError("empty subnet")
    if "/" not in value:
        parts = value.split(".")
        if len(parts) == 3:
            value = value + ".0/24"
        elif len(parts) == 4:
            value = value + "/24"
        else:
            raise ValueError(f"cannot read subnet {text!r}")
    network = ipaddress.ip_network(value, strict=False)
    if network.version != 4:
        raise ValueError(f"{text!r} is not IPv4")
    if network.num_addresses > MAX_HOSTS:
        raise ValueError(
            f"{network} has {network.num_addresses} addresses - refine it "
            f"(at most {MAX_HOSTS}, e.g. a /20)"
        )
    return network


def default_subnets() -> List[ipaddress.IPv4Network]:
    """One /24 around each local address, de-duplicated."""
    networks: List[ipaddress.IPv4Network] = []
    seen = set()
    for address in local_addresses():
        try:
            network = ipaddress.ip_network(address + "/24", strict=False)
        except ValueError:
            continue
        if network in seen:
            continue
        seen.add(network)
        networks.append(network)
    return networks


def hosts_of(network: ipaddress.IPv4Network) -> List[str]:
    if network.prefixlen >= 31:
        return [str(network.network_address)]
    return [str(host) for host in network.hosts()]


# --------------------------------------------------------------------- probing
def _connect(host: str, port: int, timeout: float) -> bool:
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except OSError:
        return False


def sweep_ports(
    hosts: Sequence[str],
    ports: Sequence[int],
    timeout: float = DEFAULT_TIMEOUT,
    workers: int = DEFAULT_WORKERS,
    on_open: Optional[Callable[[str, int], None]] = None,
) -> Dict[str, List[int]]:
    """Return ``{host: [open ports]}`` for every address that answered."""
    open_ports: Dict[str, List[int]] = {}
    if not hosts or not ports:
        return open_ports
    tasks = [(host, int(port)) for host in hosts for port in ports]
    workers = max(1, min(int(workers), len(tasks), 512))
    with ThreadPoolExecutor(max_workers=workers) as pool:
        futures = {pool.submit(_connect, host, port, timeout): (host, port) for host, port in tasks}
        for future in as_completed(futures):
            host, port = futures[future]
            try:
                answered = future.result()
            except Exception:
                answered = False
            if not answered:
                continue
            open_ports.setdefault(host, []).append(port)
            if on_open is not None:
                try:
                    on_open(host, port)
                except Exception:
                    pass
    for host in open_ports:
        open_ports[host].sort()
    return open_ports


@dataclass
class Found:
    """One address that answered, and what it turned out to be."""

    ip: str
    ports: List[int] = field(default_factory=list)
    target: str = ""
    family: str = "unknown"
    label: str = "unknown"
    model: str = ""
    version: str = ""
    open_source: bool = False
    programmable: bool = False
    confidence: str = "none"
    auth_required: bool = False
    tuning: str = ""
    error: str = ""
    notes: List[str] = field(default_factory=list)
    detection: Optional[detect_mod.Detection] = None

    @property
    def is_miner(self) -> bool:
        return self.family != "unknown"

    def summary(self) -> Dict[str, Any]:
        return {
            "ip": self.ip,
            "target": self.target or self.ip,
            "open_ports": self.ports,
            "family": self.family,
            "label": self.label,
            "model": self.model,
            "version": self.version,
            "open_source": self.open_source,
            "programmable": self.programmable,
            "confidence": self.confidence,
            "auth_required": self.auth_required,
            "tuning": self.tuning,
            "error": self.error,
            "notes": self.notes,
        }


@dataclass
class Discovery:
    subnets: List[str] = field(default_factory=list)
    ports: List[int] = field(default_factory=list)
    hosts_scanned: int = 0
    hosts_answered: int = 0
    duration_s: float = 0.0
    miners: List[Found] = field(default_factory=list)
    others: List[Found] = field(default_factory=list)

    def summary(self) -> Dict[str, Any]:
        return {
            "subnets": self.subnets,
            "ports": self.ports,
            "hosts_scanned": self.hosts_scanned,
            "hosts_answered": self.hosts_answered,
            "duration_s": round(self.duration_s, 1),
            "miners": [found.summary() for found in self.miners],
            "others": [found.summary() for found in self.others],
        }


def _sort_key(found: Found):
    try:
        address = ipaddress.ip_address(found.ip)
    except ValueError:
        return (1, found.ip)
    return (0, int(address))


def _targets_for(ip: str, ports: List[int]) -> List[str]:
    """The addresses worth trying for one host, best first."""
    web = [port for port in ports if port in WEB_PORTS]
    odd = [port for port in ports if port not in WEB_PORTS and port != 22]
    targets: List[str] = []
    if web:
        targets.append(ip)
    targets.extend(f"{ip}:{port}" for port in odd)
    if not targets:
        targets.append(ip)
    return targets[:5]


def _identify(
    ip: str,
    ports: List[int],
    settings: Optional[Dict[str, Any]],
    user: Optional[str],
    password: Optional[str],
    deep_timeout: float,
) -> Found:
    """Full read-only detection for one address that answered."""
    found = Found(ip=ip, ports=list(ports), target=_targets_for(ip, ports)[0])
    first: Optional[Found] = None
    for target in _targets_for(ip, ports):
        candidate = Found(ip=ip, ports=list(ports), target=target)
        try:
            detection = detect_mod.detect(
                target,
                user=user,
                password=password,
                timeout=deep_timeout,
                settings=settings,
                preflight=False,
                verbose=False,
            )
        except Exception as exc:  # discovery must never die on one bad device
            candidate.error = f"detection failed: {type(exc).__name__}: {exc}"
            first = first or candidate
            continue

        candidate.detection = detection
        candidate.family = detection.info.family
        candidate.label = detection.info.family_label
        candidate.model = detection.info.model
        candidate.version = detection.info.firmware
        candidate.open_source = bool(detection.info.open_source)
        candidate.programmable = bool(detection.programmable)
        candidate.confidence = detection.confidence
        candidate.auth_required = bool(detection.auth_required)
        candidate.tuning = fingerprints_tuning(candidate.family)
        candidate.error = detection.error or ""
        candidate.notes = list(detection.info.notes)
        if candidate.auth_required:
            candidate.notes.append("needs a login (--user / --password)")
        if candidate.is_miner:
            return candidate
        first = first or candidate
    return first or found


def fingerprints_tuning(family: str) -> str:
    from . import fingerprints

    return fingerprints.describe(family).tuning


def discover(
    subnets: Optional[Iterable[str]] = None,
    ports: Optional[Sequence[int]] = None,
    timeout: float = DEFAULT_TIMEOUT,
    workers: int = DEFAULT_WORKERS,
    deep_timeout: float = 4.0,
    settings: Optional[Dict[str, Any]] = None,
    user: Optional[str] = None,
    password: Optional[str] = None,
    verbose: bool = True,
    on_open: Optional[Callable[[str, int], None]] = None,
) -> Discovery:
    """Find miners on the given subnets (default: the ones this PC is on)."""
    start = __import__("time").monotonic()
    say = log if verbose else (lambda message: None)

    if subnets:
        networks = [parse_subnet(text) for text in subnets]
    else:
        networks = default_subnets()
    if not networks:
        raise ValueError(
            "could not work out the local network - pass --subnet, e.g. --subnet 192.168.0.0/24"
        )

    port_list = [int(port) for port in (ports or DISCOVERY_PORTS)]
    hosts: List[str] = []
    seen = set()
    for network in networks:
        for host in hosts_of(network):
            if host not in seen:
                seen.add(host)
                hosts.append(host)

    result = Discovery(
        subnets=[str(network) for network in networks],
        ports=port_list,
        hosts_scanned=len(hosts),
    )
    say(
        f"looking for miners on {', '.join(result.subnets)} "
        f"({len(hosts)} addresses x {len(port_list)} ports)"
    )

    open_ports = sweep_ports(hosts, port_list, timeout=timeout, workers=workers, on_open=on_open)
    result.hosts_answered = len(open_ports)
    candidates = sorted(open_ports.items(), key=lambda item: _sort_key(Found(item[0])))
    say(f"{len(candidates)} address(es) answered; identifying them")

    found_list: List[Found] = []
    if candidates:
        with ThreadPoolExecutor(max_workers=max(1, min(IDENTIFY_WORKERS, len(candidates)))) as pool:
            futures = {
                pool.submit(
                    _identify, ip, ports, settings, user, password, deep_timeout
                ): ip
                for ip, ports in candidates
            }
            for future in as_completed(futures):
                ip = futures[future]
                try:
                    found = future.result()
                except Exception as exc:
                    found = Found(ip=ip, error=f"detection failed: {type(exc).__name__}: {exc}")
                found_list.append(found)
                if found.is_miner:
                    say(
                        f"  {ip:<16} {found.label}"
                        + ("  (programmable)" if found.programmable else "")
                    )

    result.miners = sorted((f for f in found_list if f.is_miner), key=_sort_key)
    result.others = sorted((f for f in found_list if not f.is_miner), key=_sort_key)
    result.duration_s = __import__("time").monotonic() - start
    say(
        f"done in {result.duration_s:.1f}s: {len(result.miners)} miner(s), "
        f"{len(result.others)} other device(s)"
    )
    return result


def format_list(discovery: Discovery, show_others: bool = False) -> List[str]:
    """The numbered table a user chooses from."""
    lines: List[str] = []
    if not discovery.miners:
        lines.append("No miner was found.")
        if discovery.others:
            lines.append(
                f"{len(discovery.others)} other device(s) answered but no known miner firmware."
            )
        return lines

    lines.append(f"Found {len(discovery.miners)} miner(s):")
    lines.append("")
    lines.append(f"  {'#':>2}  {'IP':<16}{'Firmware':<26}{'Tune':<6}{'Open':<6}{'Details'}")
    lines.append(f"  {'-'*2}  {'-'*16}{'-'*26}{'-'*6}{'-'*6}{'-'*30}")
    for index, found in enumerate(discovery.miners, 1):
        details = found.model or ""
        if found.version and found.version != found.label and not found.version.startswith(details):
            details = (details + " " if details else "") + found.version
        if found.auth_required:
            details = (details + " " if details else "") + "[login]"
        if not details:
            details = ", ".join(str(port) for port in found.ports)
        lines.append(
            f"  {index:>2}  {found.ip:<16}{found.label[:25]:<26}"
            f"{'yes' if found.programmable else 'no':<6}"
            f"{'yes' if found.open_source else 'no':<6}{details[:48]}"
        )
    if discovery.others and show_others:
        lines.append("")
        lines.append(f"  Other devices that answered ({len(discovery.others)}), not miners:")
        for found in discovery.others:
            lines.append(
                f"      {found.ip:<16}{', '.join(str(p) for p in found.ports):<20}"
                f"{found.error[:60]}"
            )
    elif discovery.others:
        lines.append("")
        lines.append(
            f"  ({len(discovery.others)} other device(s) answered and were ignored - "
            "use --show-unknown to list them)"
        )
    return lines


# ------------------------------------------------------------------- HTML view
def _detail(found: Found) -> str:
    """Model and firmware build, without repeating the family label."""
    bits: List[str] = []
    for value in (found.model, found.version):
        text = (value or "").strip()
        if text and text.lower() not in ("unknown", "none") and text not in bits:
            bits.append(text)
    return " / ".join(bits)


def _knob_range(knob: Any) -> str:
    if knob.minimum is None or knob.maximum is None:
        return "n/a"
    low = knob.format(knob.minimum)
    high = knob.format(knob.maximum)
    if low == high:
        return low
    return f"{low} &ndash; {high}"


def build_html(discovery: Discovery, show_others: bool = False,
               console_url: str = "") -> str:
    """One self-contained page listing every miner that was found.

    When *console_url* is given (for example ``http://127.0.0.1:8765``) each
    miner IP becomes a link to that miner's page in the read-only console.
    With the default empty string the page is byte-for-byte what it always was.
    """

    def esc(value: Any) -> str:
        return html.escape(str(value if value is not None else ""))

    console = str(console_url or "").rstrip("/")

    def ip_cell(found: Found) -> str:
        text = f"<code>{esc(found.ip)}</code>"
        if not console:
            return text
        href = f"{console}/miner/{esc(found.ip)}"
        return (
            f'<a class="iplink" href="{esc(href)}" target="_blank" rel="noopener" '
            f'title="open the sweet-spot console in a new tab">{text}</a>'
        )

    def card(label: str, value: str, sub: str = "", best: bool = False) -> str:
        css = "card best" if best else "card"
        sub_html = f'<div class="sub" style="margin:6px 0 0">{sub}</div>' if sub else ""
        return (
            f'<div class="{css}"><div class="lab">{esc(label)}</div>'
            f'<div class="val">{value}</div>{sub_html}</div>'
        )

    miners = discovery.miners
    programmable = sum(1 for found in miners if found.programmable)
    closed = sum(1 for found in miners if not found.open_source)
    read_only = len(miners) - programmable

    def port_list(found: Found) -> str:
        return ", ".join(str(port) for port in found.ports) or "&mdash;"

    def yes_no(value: bool) -> str:
        return '<span class="yes">yes</span>' if value else '<span class="no">no</span>'

    rows = []
    for index, found in enumerate(miners, 1):
        details = _detail(found) or "&mdash;"
        if found.auth_required:
            details += ' <span class="tag">login</span>'
        rows.append(
            f"<tr><td>{index}</td><td>{ip_cell(found)}</td>"
            f"<td>{esc(found.label)}</td><td>{details}</td>"
            f"<td>{yes_no(found.open_source)}</td>"
            f"<td>{yes_no(found.programmable)}</td>"
            f"<td>{esc(found.confidence)}</td>"
            f"<td>{port_list(found)}</td></tr>"
        )
    miner_table = (
        "<table><tr><th>#</th><th>IP</th><th>Firmware</th><th>Model / build</th>"
        "<th>Open</th><th>Tune</th><th>Confidence</th><th>Ports</th></tr>"
        + "\n".join(rows)
        + "</table>"
        if rows
        else '<p class="sub">No miner was found on these networks.</p>'
    )

    limits_cards = ""
    for found in miners:
        detection = found.detection
        caps = getattr(detection, "capabilities", None) if detection else None
        if not caps or not caps.knobs:
            continue
        knob_rows = "".join(
            f"<tr><td>{esc(knob.label)}</td><td>{_knob_range(knob)}</td>"
            f"<td>{esc(knob.format(knob.default))}</td>"
            f"<td>{len(knob.values)}</td></tr>"
            for knob in caps.knobs
        )
        power = (
            f'<p class="sub">Power cap {esc(f"{caps.max_power_w:.0f}")} W</p>'
            if caps.max_power_w
            else ""
        )
        limits_cards += (
            '<div class="panel">'
            f'<div class="panel-head"><code>{esc(found.ip)}</code>'
            f" {esc(found.label)}</div>"
            + power
            + "<table><tr><th>Setting</th><th>Declared range</th><th>Default</th>"
            "<th>Values</th></tr>"
            + knob_rows
            + "</table></div>"
        )

    notes_html = ""
    for found in miners:
        if not found.notes:
            continue
        items = "".join(f"<li>{esc(item)}</li>" for item in found.notes)
        notes_html += f'<p class="sub"><code>{esc(found.ip)}</code></p><ul>{items}</ul>'

    others_html = ""
    if show_others and discovery.others:
        other_rows = "".join(
            f"<tr><td><code>{esc(found.ip)}</code></td><td>{port_list(found)}</td>"
            f"<td>{esc(found.error or 'answered, but no known miner API')}</td></tr>"
            for found in discovery.others
        )
        others_html = (
            "<h2>Other devices that answered</h2>"
            '<p class="sub">These are not miners (or not miners this tool knows). '
            "Nothing was changed on them.</p>"
            "<table><tr><th>IP</th><th>Ports</th><th>Result</th></tr>"
            + other_rows
            + "</table>"
        )

    subnets = ", ".join(discovery.subnets) or "automatic"
    ports = ", ".join(str(port) for port in discovery.ports) or "default"
    generated = datetime.now().strftime("%Y-%m-%d %H:%M")

    links_note = (
        '<p class="sub">Click a miner IP to open that miner\'s sweet-spot page in '
        f"the console (<code>{esc(console)}</code>). The console has to be running: "
        "start it with <code>Open-Console.bat</code>, or let "
        "<code>Find-Miners.bat</code> start it for you.</p>"
        if console else ""
    )

    iplink_css = (
        "\n .iplink{text-decoration:none;border-bottom:1px dotted #3a3a3a}"
        "\n .iplink:hover{border-bottom-color:#f7931a}"
        "\n .iplink:hover code{color:#ffb457}"
        if console else ""
    )

    return f"""<!doctype html>
<html><head><meta charset="utf-8"><title>Miners on this network</title>
<meta name="viewport" content="width=device-width, initial-scale=1">
<style>
 body{{font-family:system-ui,Segoe UI,Arial,sans-serif;background:#111;color:#ddd;margin:0;padding:28px}}
 .brand{{display:flex;align-items:center;gap:16px}}
 .brand h1{{margin:0}}
 img.brand-gif{{width:64px;height:64px;border-radius:8px;border:1px solid #2e2e2e;object-fit:cover}}
 h1{{color:#f7931a;margin:0 0 4px}}
 h2{{margin-top:26px;font-size:16px;color:#ccc}}
 .sub{{color:#888}}
 .yes{{color:#4ade80;font-weight:600}}
 .no{{color:#f87171;font-weight:600}}
 .muted{{color:#777}}
 .tag{{background:#2a2a2a;border:1px solid #3a3a3a;border-radius:4px;padding:1px 6px;font-size:12px;color:#bbb}}
 .grid{{display:flex;gap:14px;flex-wrap:wrap;margin:18px 0}}
 .card{{background:#1c1c1c;border:1px solid #2e2e2e;border-radius:10px;padding:14px 18px;min-width:170px}}
 .card .lab{{color:#888;font-size:12px;text-transform:uppercase;letter-spacing:.5px}}
 .card .val{{font-size:22px;font-weight:600;color:#fff;margin-top:4px}}
 .best{{border-color:#f7931a}}
 .panel{{background:#1c1c1c;border:1px solid #2e2e2e;border-radius:10px;padding:14px 18px;margin:14px 0}}
 .panel-head{{font-weight:600;color:#fff;margin-bottom:10px}}
 table{{border-collapse:collapse;width:100%;background:#1c1c1c;border-radius:8px;overflow:hidden;margin-top:10px}}
 th,td{{padding:8px 11px;text-align:left;border-bottom:1px solid #262626;font-size:14px}}
 th{{background:#222;color:#aaa;font-weight:600}}
 td:nth-child(n+5){{white-space:nowrap}}
 tr:hover td{{background:#232323}}
 code{{color:#f7931a}}{iplink_css}
 ul{{color:#aaa}}
 footer{{margin-top:26px;color:#666;font-size:12px}}
</style></head><body>
<div class="brand">
 {brand.gif_img()}
 <div>
  <h1>Miners On This Network</h1>
  <div class="sub">
   {esc(subnets)} &middot; {discovery.hosts_scanned} address(es) scanned &middot;
   {discovery.hosts_answered} answered &middot; ports {esc(ports)} &middot;
   generated {esc(generated)}
  </div>
 </div>
</div>
<div class="grid">
 {card("Miners found", str(len(miners)), f"{discovery.hosts_scanned} addresses searched")}
 {card("Programmable", str(programmable), "open source with writable limits", best=programmable > 0)}
 {card("Read-only", str(read_only), f"{closed} closed-source", best=False)}
 {card("Scan time", f"{discovery.duration_s:.1f} s", "nothing was written")}
</div>
<h2>Detected miners</h2>
{links_note}
{miner_table}
<h2>Declared limits (read from the firmware itself)</h2>
{limits_cards or '<p class="sub">No firmware on this network declared a writable setting, so there is nothing to sweep.</p>'}
{('<h2>Notes</h2>' + notes_html) if notes_html else ''}
{others_html}
<footer>Generated by Universal Miner Sweet-Spot &middot; {esc(generated)} &middot;
 read-only discovery - no miner settings were changed.</footer>
</body></html>"""


def write_html(
    discovery: Discovery,
    path: Optional[str] = None,
    show_others: bool = False,
    console_url: str = "",
) -> str:
    """Write ``build_html()`` to *path* and return the path that was written."""
    target = path or DEFAULT_HTML
    atomic_write_text(
        target,
        build_html(discovery, show_others=show_others, console_url=console_url),
    )
    return target
