"""Safe, deterministic parser for nmap -oX XML output."""

from __future__ import annotations

import hashlib
import ipaddress
import json
import math
import re
from pathlib import Path
from typing import Any
from xml.etree.ElementTree import Element, ParseError

import defusedxml.ElementTree as DefusedET
from defusedxml.common import DefusedXmlException, DTDForbidden

from net_exposure.errors import NmapParseError, UsageError
from net_exposure.schema import validate_inventory

SCHEMA_VERSION = "1"
_SHA256_RE = re.compile(r"\A[0-9a-f]{64}\Z")
_ASCII_DIGITS_RE = re.compile(r"\A[0-9]+\Z")


class _NmapXMLParser(DefusedET.DefusedXMLParser):
    """Defused XML parser allowing only a bare `<!DOCTYPE nmaprun>` declaration."""

    def __init__(self) -> None:
        super().__init__(
            forbid_dtd=True,
            forbid_entities=True,
            forbid_external=True,
        )

    def defused_start_doctype_decl(
        self,
        name: str,
        sysid: str | None,
        pubid: str | None,
        has_internal_subset: int,
    ) -> None:
        if (
            name == "nmaprun"
            and sysid is None
            and pubid is None
            and not has_internal_subset
        ):
            return
        raise DTDForbidden(name, sysid, pubid)


def normalize_profile_hash(profile_hash: str | None) -> str | None:
    """Validate and normalize an optional SHA-256 hex profile hash."""
    if profile_hash is None:
        return None
    normalized = profile_hash.lower()
    if _SHA256_RE.fullmatch(normalized) is None:
        raise UsageError(
            "Invalid --profile-hash: expected a 64-character hexadecimal SHA-256 digest."
        )
    return normalized


def _optional_str(value: str | None) -> str | None:
    if value is None or value == "":
        return None
    return value


def _parse_optional_int(value: str | None, field_name: str) -> int | None:
    if value is None or value == "":
        return None
    if _ASCII_DIGITS_RE.fullmatch(value) is None:
        raise NmapParseError(f"Invalid integer for {field_name}: {value!r}")
    try:
        return int(value, 10)
    except ValueError as exc:
        raise NmapParseError(f"Invalid integer for {field_name}: {value!r}") from exc


def _parse_optional_float(value: str | None, field_name: str) -> float | None:
    if value is None or value == "":
        return None
    try:
        parsed = float(value)
    except ValueError as exc:
        raise NmapParseError(f"Invalid number for {field_name}: {value!r}") from exc
    if not math.isfinite(parsed):
        raise NmapParseError(f"Non-finite number for {field_name}: {value!r}")
    return parsed


def _parse_ip(
    addr: str,
) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    try:
        return ipaddress.ip_address(addr)
    except ValueError:
        return None


def _address_sort_key(entry: dict[str, Any]) -> tuple[int, int, int, str, str, str]:
    addr = entry["addr"]
    addrtype = entry["addrtype"]
    vendor = entry["vendor"] or ""
    ip = _parse_ip(addr)
    if ip is not None:
        return (0, ip.version, int(ip), addrtype, addr, vendor)
    return (1, 99, 0, addrtype, addr, vendor)


def _host_sort_key(
    host: dict[str, Any],
) -> tuple[int, int, int, tuple[str, ...], tuple[str, ...], str]:
    # Prefer IPv4 then IPv6 numeric address key; non-IP hosts sort after.
    ip_keys: list[tuple[int, int]] = []
    for entry in host["addresses"]:
        ip = _parse_ip(entry["addr"])
        if ip is not None:
            ip_keys.append((ip.version, int(ip)))
    if ip_keys:
        best_version, best_int = min(ip_keys)
        ip_rank = 0
    else:
        best_version, best_int = (99, 0)
        ip_rank = 1

    addrs = tuple(f"{a['addrtype']}:{a['addr']}" for a in host["addresses"])
    names = tuple(f"{h['name']}:{h['type'] or ''}" for h in host["hostnames"])
    canonical_tie = json.dumps(host, sort_keys=True, separators=(",", ":"))
    return (ip_rank, best_version, best_int, addrs, names, canonical_tie)


def _parse_scripts(parent: Element) -> list[dict[str, str]]:
    scripts: list[dict[str, str]] = []
    for elem in parent.findall("script"):
        script_id = elem.attrib.get("id", "").strip()
        if not script_id:
            raise NmapParseError(
                "NSE <script> element missing non-empty 'id' attribute."
            )
        output = elem.attrib.get("output", "")
        digest = hashlib.sha256(output.encode("utf-8")).hexdigest()
        scripts.append(
            {
                "id": script_id,
                "output": output,
                "sha256": digest,
            }
        )
    scripts.sort(key=lambda s: (s["id"], s["sha256"], s["output"]))
    return scripts


def _parse_service(port_elem: Element) -> tuple[dict[str, Any] | None, list[str]]:
    cpes: set[str] = set()
    for cpe_elem in port_elem.findall("cpe"):
        text = (cpe_elem.text or "").strip()
        if text:
            cpes.add(text)

    svc_elem = port_elem.find("service")
    if svc_elem is None:
        return None, sorted(cpes)

    for cpe_elem in svc_elem.findall("cpe"):
        text = (cpe_elem.text or "").strip()
        if text:
            cpes.add(text)

    name = svc_elem.attrib.get("name", "").strip() or "unknown"
    conf = _parse_optional_int(svc_elem.attrib.get("conf"), "service.conf")
    if conf is not None and not (0 <= conf <= 10):
        raise NmapParseError(f"service.conf out of range [0, 10]: {conf}")

    service: dict[str, Any] = {
        "name": name,
        "product": _optional_str(svc_elem.attrib.get("product")),
        "version": _optional_str(svc_elem.attrib.get("version")),
        "extrainfo": _optional_str(svc_elem.attrib.get("extrainfo")),
        "method": _optional_str(svc_elem.attrib.get("method")),
        "conf": conf,
    }
    tunnel = _optional_str(svc_elem.attrib.get("tunnel"))
    if tunnel is not None:
        service["tunnel"] = tunnel
    ostype = _optional_str(svc_elem.attrib.get("ostype"))
    if ostype is not None:
        service["ostype"] = ostype

    return service, sorted(cpes)


def _parse_port(port_elem: Element) -> dict[str, Any]:
    protocol = port_elem.attrib.get("protocol", "").strip().lower()
    if not protocol:
        raise NmapParseError("<port> element missing non-empty 'protocol' attribute.")

    portid_raw = port_elem.attrib.get("portid")
    portid = _parse_optional_int(portid_raw, "port.portid")
    if portid is None or not (0 <= portid <= 65535):
        raise NmapParseError(f"Invalid or out-of-range port.portid: {portid_raw!r}")

    state_elem = port_elem.find("state")
    if state_elem is None:
        raise NmapParseError(f"<port {protocol}/{portid}> missing <state> element.")
    state = state_elem.attrib.get("state", "").strip()
    if not state:
        raise NmapParseError(
            f"<port {protocol}/{portid}> <state> missing non-empty 'state' attribute."
        )
    reason = _optional_str(state_elem.attrib.get("reason"))

    service, cpe_list = _parse_service(port_elem)
    scripts = _parse_scripts(port_elem)

    return {
        "protocol": protocol,
        "portid": portid,
        "state": state,
        "reason": reason,
        "service": service,
        "cpe": cpe_list,
        "scripts": scripts,
    }


def _parse_host(host_elem: Element) -> dict[str, Any]:
    addr_seen: set[tuple[str, str, str | None]] = set()
    addresses: list[dict[str, Any]] = []
    for addr_elem in host_elem.findall("address"):
        addr = addr_elem.attrib.get("addr", "").strip()
        if not addr:
            raise NmapParseError(
                "<address> element missing non-empty 'addr' attribute."
            )
        addrtype = addr_elem.attrib.get("addrtype", "").strip() or "unknown"
        vendor = _optional_str(addr_elem.attrib.get("vendor"))
        key = (addr, addrtype, vendor)
        if key not in addr_seen:
            addr_seen.add(key)
            addresses.append({"addr": addr, "addrtype": addrtype, "vendor": vendor})
    addresses.sort(key=_address_sort_key)

    hostname_seen: set[tuple[str, str | None]] = set()
    hostnames: list[dict[str, Any]] = []
    hostnames_container = host_elem.find("hostnames")
    if hostnames_container is not None:
        for hn_elem in hostnames_container.findall("hostname"):
            name = hn_elem.attrib.get("name", "").strip()
            if not name:
                continue
            hn_type = _optional_str(hn_elem.attrib.get("type"))
            key = (name, hn_type)
            if key not in hostname_seen:
                hostname_seen.add(key)
                hostnames.append({"name": name, "type": hn_type})
    hostnames.sort(key=lambda h: (h["name"], h["type"] or ""))

    status_elem = host_elem.find("status")
    status: dict[str, Any] | None = None
    if status_elem is not None:
        state_val = status_elem.attrib.get("state", "").strip()
        if state_val:
            status = {
                "state": state_val,
                "reason": _optional_str(status_elem.attrib.get("reason")),
            }

    ports: list[dict[str, Any]] = []
    ports_container = host_elem.find("ports")
    if ports_container is not None:
        for port_elem in ports_container.findall("port"):
            ports.append(_parse_port(port_elem))
    ports.sort(
        key=lambda p: (
            p["protocol"],
            p["portid"],
            json.dumps(p, sort_keys=True, separators=(",", ":")),
        )
    )

    host_scripts: list[dict[str, str]] = []
    hostscript_container = host_elem.find("hostscript")
    if hostscript_container is not None:
        host_scripts = _parse_scripts(hostscript_container)

    return {
        "addresses": addresses,
        "hostnames": hostnames,
        "status": status,
        "ports": ports,
        "host_scripts": host_scripts,
    }


def _parse_run_metadata(root: Element) -> dict[str, Any]:
    run_meta: dict[str, Any] = {
        "args": _optional_str(root.attrib.get("args")),
        "start": _parse_optional_int(root.attrib.get("start"), "nmaprun.start"),
        "start_str": _optional_str(root.attrib.get("startstr")),
        "finished_time": None,
        "finished_str": None,
        "elapsed_seconds": None,
        "summary": None,
        "exit": None,
        "hosts_up": None,
        "hosts_down": None,
        "hosts_total": None,
    }

    runstats = root.find("runstats")
    if runstats is not None:
        finished = runstats.find("finished")
        if finished is not None:
            run_meta["finished_time"] = _parse_optional_int(
                finished.attrib.get("time"), "runstats.finished.time"
            )
            run_meta["finished_str"] = _optional_str(finished.attrib.get("timestr"))
            elapsed = _parse_optional_float(
                finished.attrib.get("elapsed"), "runstats.finished.elapsed"
            )
            if elapsed is not None and elapsed < 0:
                raise NmapParseError(
                    f"Negative value for runstats.finished.elapsed: {elapsed}"
                )
            if elapsed == 0.0:
                elapsed = 0.0
            run_meta["elapsed_seconds"] = elapsed
            run_meta["summary"] = _optional_str(finished.attrib.get("summary"))
            run_meta["exit"] = _optional_str(finished.attrib.get("exit"))

        hosts_stats = runstats.find("hosts")
        if hosts_stats is not None:
            for attr, field_name in (
                ("up", "hosts_up"),
                ("down", "hosts_down"),
                ("total", "hosts_total"),
            ):
                val = _parse_optional_int(
                    hosts_stats.attrib.get(attr), f"runstats.hosts.{attr}"
                )
                if val is not None and val < 0:
                    raise NmapParseError(
                        f"Negative count for runstats.hosts.{attr}: {val}"
                    )
                run_meta[field_name] = val

    return run_meta


def _safe_parse_xml(xml_bytes: bytes) -> Element:
    if not xml_bytes or not xml_bytes.strip():
        raise NmapParseError("Empty XML input.")

    parser = _NmapXMLParser()
    try:
        parser.feed(xml_bytes)
        return parser.close()
    except DefusedXmlException as exc:
        raise NmapParseError(f"Unsafe XML rejected: {exc}") from exc
    except (ParseError, ValueError, UnicodeDecodeError) as exc:
        raise NmapParseError(f"Malformed XML: {exc}") from exc


def parse_nmap_xml(
    xml_data: bytes | str,
    *,
    profile_hash: str | None = None,
) -> dict[str, Any]:
    """Parse nmap -oX XML bytes or text into a validated canonical v1 inventory dict.

    Unknown or drifting XML elements (such as ``<hosthint>`` or ``<taskprogress>``)
    are ignored so parsing tolerates upstream DTD drift across nmap releases.
    """
    normalized_hash = normalize_profile_hash(profile_hash)
    if isinstance(xml_data, str):
        xml_bytes = xml_data.encode("utf-8")
    elif isinstance(xml_data, (bytes, bytearray)):
        xml_bytes = bytes(xml_data)
    else:
        raise UsageError(
            f"Expected bytes or str XML input, got {type(xml_data).__name__}"
        )

    root = _safe_parse_xml(xml_bytes)
    if root.tag != "nmaprun":
        raise NmapParseError(f"Expected root element <nmaprun>, got <{root.tag}>.")

    nmap_version = root.attrib.get("version", "").strip()
    if not nmap_version:
        raise NmapParseError(
            "<nmaprun> missing required non-empty 'version' attribute."
        )

    xml_output_version = root.attrib.get("xmloutputversion", "").strip()
    if not xml_output_version:
        raise NmapParseError(
            "<nmaprun> missing required non-empty 'xmloutputversion' attribute."
        )

    scanner = root.attrib.get("scanner", "").strip() or "nmap"

    # Parse only direct <host> children; ignore <hosthint>, <taskprogress>, etc.
    hosts = [_parse_host(host_elem) for host_elem in root.findall("host")]
    hosts.sort(key=_host_sort_key)

    inventory: dict[str, Any] = {
        "schema_version": SCHEMA_VERSION,
        "scan_metadata": {
            "scanner": scanner,
            "nmap_version": nmap_version,
            "xml_output_version": xml_output_version,
            "profile_hash": normalized_hash,
        },
        "run_metadata": _parse_run_metadata(root),
        "hosts": hosts,
    }
    validate_inventory(inventory)
    return inventory


def parse_nmap_xml_file(
    path: Path,
    *,
    profile_hash: str | None = None,
) -> dict[str, Any]:
    """Read and parse an nmap -oX XML file into a canonical v1 inventory dict."""
    if not path.exists():
        raise UsageError(f"Input file not found: {path}")
    if path.is_dir():
        raise UsageError(f"Input path is a directory, expected a file: {path}")
    try:
        xml_bytes = path.read_bytes()
    except OSError as exc:
        raise UsageError(f"Failed to read input file {path}: {exc}") from exc
    return parse_nmap_xml(xml_bytes, profile_hash=profile_hash)


def serialize_inventory(inventory: dict[str, Any]) -> bytes:
    """Serialize an inventory dict deterministically as UTF-8 LF JSON bytes."""
    text = json.dumps(
        inventory,
        indent=2,
        sort_keys=True,
        ensure_ascii=False,
        allow_nan=False,
    )
    return (text + "\n").encode("utf-8")
