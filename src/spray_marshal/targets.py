"""Target and protocol discovery.

A protocol is only sprayed against a host that actually exposes it. We learn
"what a host runs" from, in order of preference:
  1. explicit per-host protocols/ports in the targets file,
  2. an nmap import (.gnmap greppable, or .xml), and
  3. a built-in lightweight TCP connect probe (opt-in) of nxc's protocol ports.

All parsing treats file contents as hostile input: bounded sizes, no eval, and
XML is hardened against entity-expansion attacks.
"""

from __future__ import annotations

import ipaddress
import re
import socket
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Iterable, Optional

from .models import ALL_PROTOCOLS, DC_HINT_PORTS, PROTOCOL_PORTS, Target

MAX_FILE_BYTES = 16 * 1024 * 1024
MAX_LINES = 500_000

# A host token must be an IP, CIDR, or hostname label set. Crucially it must
# not begin with '-' (which nxc would read as a flag) and must contain no shell
# metacharacters or whitespace.
_HOSTNAME_RE = re.compile(r"^(?=.{1,253}$)(?!-)[A-Za-z0-9_-]{1,63}(\.[A-Za-z0-9_-]{1,63})*$")

_PORT_TO_PROTOS: dict[int, tuple[str, ...]] = {}
for _proto, _ports in PROTOCOL_PORTS.items():
    for _p in _ports:
        _PORT_TO_PROTOS.setdefault(_p, tuple())
        _PORT_TO_PROTOS[_p] = _PORT_TO_PROTOS[_p] + (_proto,)


class TargetError(ValueError):
    pass


def validate_host(token: str) -> str:
    """Validate a single host token (not CIDR). Returns it unchanged or raises.

    Guards against argument injection (leading '-') and any value that is not a
    plain IP or hostname.
    """
    token = token.strip()
    if not token or token.startswith("-"):
        raise TargetError(f"Unsafe/empty host token: {token!r}")
    try:
        ipaddress.ip_address(token)
        return token
    except ValueError:
        pass
    if _HOSTNAME_RE.match(token):
        return token
    raise TargetError(f"Not a valid IP or hostname: {token!r}")


def validate_domain(token: str) -> str:
    """Validate a domain value before it is passed to nxc's -d flag.

    Blocks argument injection (leading '-') and anything that is not a plain
    NetBIOS name or FQDN. Does not accept whitespace or shell metacharacters.
    """
    token = (token or "").strip()
    if not token or token.startswith("-"):
        raise TargetError(f"Unsafe/empty domain: {token!r}")
    if _HOSTNAME_RE.match(token):
        return token
    raise TargetError(f"Not a valid domain name: {token!r}")


def _expand_host_or_cidr(token: str) -> list[str]:
    token = token.strip()
    if token.startswith("-"):
        raise TargetError(f"Unsafe host token: {token!r}")
    if "/" in token:
        try:
            net = ipaddress.ip_network(token, strict=False)
        except ValueError as exc:
            raise TargetError(f"Invalid CIDR {token!r}: {exc}") from exc
        if net.num_addresses > 65536:
            raise TargetError(f"CIDR {token!r} too large (> /16).")
        hosts = [str(h) for h in net.hosts()] or [str(net.network_address)]
        return hosts
    return [validate_host(token)]


def _ports_to_protocols(ports: Iterable[int]) -> tuple[frozenset[str], bool]:
    protos: set[str] = set()
    is_dc = False
    for port in ports:
        for proto in _PORT_TO_PROTOS.get(port, ()):  # type: ignore[arg-type]
            protos.add(proto)
        if port in DC_HINT_PORTS:
            is_dc = True
    return frozenset(protos), is_dc


def _parse_proto_or_port_spec(spec: str) -> tuple[set[str], set[int]]:
    """Parse the trailing spec of a targets-file line: ``smb,winrm`` or
    ``445,5985`` or a mix."""
    protos: set[str] = set()
    ports: set[int] = set()
    for item in re.split(r"[,\s]+", spec.strip()):
        if not item:
            continue
        low = item.lower()
        if low in PROTOCOL_PORTS:
            protos.add(low)
        elif item.isdigit():
            port = int(item)
            if 0 < port <= 65535:
                ports.add(port)
            else:
                raise TargetError(f"Port out of range: {item}")
        else:
            raise TargetError(f"Unknown protocol/port token: {item!r}")
    return protos, ports


def _read_text(path: str) -> str:
    p = Path(path).expanduser()
    if not p.is_file():
        raise TargetError(f"File not found: {path}")
    if p.stat().st_size > MAX_FILE_BYTES:
        raise TargetError(f"File too large: {path}")
    return p.read_text(encoding="utf-8", errors="replace")


def parse_targets_file(path: str) -> dict[str, Target]:
    """Parse a targets file.

    Each non-comment line is: ``<host-or-cidr> [proto,proto|port,port] [dc]``
    The trailing ``dc`` token (case-insensitive) marks a Domain Controller.
    A line with only a host leaves protocol detection to nmap/probe.
    """
    text = _read_text(path)
    targets: dict[str, Target] = {}
    for n, raw in enumerate(text.splitlines(), 1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if n > MAX_LINES:
            raise TargetError("Targets file too long.")
        parts = line.split()
        host_tok = parts[0]
        rest = parts[1:]
        explicit_dc = False
        rest = [r for r in rest if not (r.lower() == "dc" and (explicit_dc := True))]
        protos: set[str] = set()
        ports: set[int] = set()
        if rest:
            p, pr = _parse_proto_or_port_spec(" ".join(rest))
            protos |= p
            ports |= pr
        proto_from_ports, dc_from_ports = _ports_to_protocols(ports)
        all_protos = frozenset(protos | set(proto_from_ports))
        for host in _expand_host_or_cidr(host_tok):
            existing = targets.get(host)
            merged = all_protos | (existing.protocols if existing else frozenset())
            targets[host] = Target(
                host=host,
                protocols=merged,
                is_dc=explicit_dc or dc_from_ports or (existing.is_dc if existing else False),
            )
    if not targets:
        raise TargetError(f"No usable targets found in {path}.")
    return targets


# ---------------------------------------------------------------------------
# nmap import
# ---------------------------------------------------------------------------

def _hardened_xml_root(text: str):
    # Real nmap XML begins with a harmless "<!DOCTYPE nmaprun>" (no internal
    # subset), so we must NOT reject DOCTYPEs outright. The actual attack
    # vector is an ENTITY declaration (billion-laughs / entity expansion), so
    # we reject any "<!ENTITY" anywhere in the document. Python's stdlib parser
    # does not fetch external DTDs or resolve external entities, so blocking
    # internal entity declarations is sufficient without a third-party parser.
    if "<!entity" in text.lower():
        raise TargetError("Refusing nmap XML containing an ENTITY declaration.")
    try:
        return ET.fromstring(text)
    except ET.ParseError as exc:
        raise TargetError(f"Could not parse nmap XML: {exc}") from exc


def parse_nmap(path: str) -> dict[str, Target]:
    text = _read_text(path)
    stripped = text.lstrip()
    if stripped.startswith("<?xml") or stripped.startswith("<nmaprun"):
        return _parse_nmap_xml(text)
    return _parse_nmap_gnmap(text)


def _parse_nmap_xml(text: str) -> dict[str, Target]:
    root = _hardened_xml_root(text)
    targets: dict[str, Target] = {}
    for host_el in root.findall("host"):
        status = host_el.find("status")
        if status is not None and status.get("state") == "down":
            continue
        addr = None
        for a in host_el.findall("address"):
            if a.get("addrtype") in ("ipv4", "ipv6"):
                addr = a.get("addr")
                break
        if not addr:
            continue
        try:
            addr = validate_host(addr)
        except TargetError:
            continue
        open_ports: set[int] = set()
        ports_el = host_el.find("ports")
        if ports_el is not None:
            for port_el in ports_el.findall("port"):
                state = port_el.find("state")
                if state is None or state.get("state") != "open":
                    continue
                if port_el.get("protocol") not in (None, "tcp"):
                    continue
                try:
                    open_ports.add(int(port_el.get("portid", "")))
                except ValueError:
                    continue
        protos, is_dc = _ports_to_protocols(open_ports)
        if protos or addr not in targets:
            targets[addr] = Target(host=addr, protocols=protos, is_dc=is_dc)
    if not targets:
        raise TargetError(f"No open-port hosts found in nmap XML {path}.")
    return targets


_GNMAP_PORTS_RE = re.compile(r"Ports:\s*(.*?)(?:\tIgnored|$)")


def _parse_nmap_gnmap(text: str) -> dict[str, Target]:
    targets: dict[str, Target] = {}
    for line in text.splitlines():
        if not line.startswith("Host:"):
            continue
        m = re.match(r"Host:\s+(\S+)", line)
        if not m:
            continue
        try:
            host = validate_host(m.group(1))
        except TargetError:
            continue
        open_ports: set[int] = set()
        pm = _GNMAP_PORTS_RE.search(line)
        if pm:
            for chunk in pm.group(1).split(","):
                fields = chunk.strip().split("/")
                if len(fields) >= 2 and fields[1] == "open":
                    try:
                        open_ports.add(int(fields[0]))
                    except ValueError:
                        continue
        protos, is_dc = _ports_to_protocols(open_ports)
        if protos or host not in targets:
            prev = targets.get(host)
            merged = protos | (prev.protocols if prev else frozenset())
            targets[host] = Target(host=host, protocols=frozenset(merged),
                                   is_dc=is_dc or (prev.is_dc if prev else False))
    if not targets:
        raise TargetError(f"No open-port hosts found in gnmap {path}.")
    return targets


# ---------------------------------------------------------------------------
# Built-in TCP probe (opt-in fallback)
# ---------------------------------------------------------------------------

def probe_host(host: str, timeout: float = 1.5,
               ports: Optional[Iterable[int]] = None) -> tuple[frozenset[str], bool]:
    """TCP-connect probe of nxc protocol ports (+DC-hint ports). No data sent."""
    validate_host(host)
    check_ports = set(ports) if ports else set(_PORT_TO_PROTOS) | set(DC_HINT_PORTS)
    open_ports: set[int] = set()
    for port in sorted(check_ports):
        try:
            with socket.create_connection((host, port), timeout=timeout):
                open_ports.add(port)
        except (OSError, socket.timeout):
            continue
    return _ports_to_protocols(open_ports)


def detect_protocols(targets: dict[str, Target], do_probe: bool,
                     probe_timeout: float = 1.5,
                     restrict: Optional[set[str]] = None) -> dict[str, Target]:
    """Fill in protocols for hosts that have none yet, optionally via probe.

    ``restrict`` limits the protocol universe (e.g. user passed --protocols).
    """
    out: dict[str, Target] = {}
    for host, t in targets.items():
        protos = set(t.protocols)
        is_dc = t.is_dc
        if do_probe and not protos:
            detected, dc = probe_host(host, timeout=probe_timeout)
            protos |= set(detected)
            is_dc = is_dc or dc
        if restrict is not None:
            protos &= restrict
        out[host] = Target(host=host, protocols=frozenset(protos), is_dc=is_dc,
                           label=t.label)
    return out


def choose_domain_target(targets: dict[str, Target]) -> Optional[str]:
    """Pick the single host to run domain spray against (minimise lockout).

    Prefer a Domain Controller; else a host exposing LDAP; else a host exposing
    SMB. Spraying unknown domain passwords at ONE host keeps the per-account
    bad-password count to one increment per round.
    """
    dcs = [h for h, t in targets.items() if t.is_dc]
    if dcs:
        return sorted(dcs)[0]
    ldap = [h for h, t in targets.items() if "ldap" in t.protocols]
    if ldap:
        return sorted(ldap)[0]
    smb = [h for h, t in targets.items() if "smb" in t.protocols]
    if smb:
        return sorted(smb)[0]
    return None
