"""Offline drift diff engine and minimal local baseline helper.

Zero network calls and zero nmap subprocess calls. Compares two validated
inventory-v1 documents and emits deterministic Findings Envelope v0 JSON.
"""

from __future__ import annotations

import hashlib
import ipaddress
import json
import math
from dataclasses import dataclass
from pathlib import Path
from typing import Any, NoReturn

from net_exposure import __version__
from net_exposure.capture import _reject_reparse_or_symlink, serialize_json_bytes
from net_exposure.errors import NmapParseError, UsageError
from net_exposure.parser import serialize_inventory
from net_exposure.schema import (
    normalize_rfc3339_utc,
    validate_findings_envelope,
    validate_inventory,
)

ENGINE_NAME = "koality-net-exposure"
ENVELOPE_VERSION = "0"
OUTPUT_DIALECT = "nmap-drift-diff"
DIALECT_VERSION = "1"
PACK_NAME = "net-exposure-drift"
PACK_VERSION = "0.1.0"
RULE_VERSION = "1"
EPOCH_SENTINEL = "1970-01-01T00:00:00Z"
SCHEMA_PROVENANCE = "Koality-Assured/koality-findings-normalizer@fb3e585"
MAX_JSON_DEPTH = 64

RULE_HOST_ADDED = "net-host-added"
RULE_HOST_REMOVED = "net-host-removed"
RULE_PORT_ADDED = "net-port-added"
RULE_PORT_REMOVED = "net-port-removed"
RULE_PORT_STATE_CHANGED = "net-port-state-changed"
RULE_SERVICE_CHANGED = "net-service-changed"
RULE_SCRIPT_ADDED = "net-script-added"
RULE_SCRIPT_REMOVED = "net-script-removed"

_LOCATION_HASH_FIELDS = (
    "path",
    "start_line",
    "start_column",
    "end_line",
    "purl",
    "method",
    "endpoint",
)


@dataclass(frozen=True)
class DiffResult:
    """Structured output of an offline baseline-to-current inventory diff."""

    envelope: dict[str, Any]
    payload: bytes
    drift_count: int
    exit_code: int


def _canonical_json(obj: Any) -> str:
    return json.dumps(
        obj,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    )


def _sha256_hex(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    obj: dict[str, Any] = {}
    for key, value in pairs:
        if key in obj:
            raise NmapParseError(f"Duplicate key in inventory JSON: {key!r}")
        obj[key] = value
    return obj


def _reject_json_constant(token: str) -> NoReturn:
    raise NmapParseError(f"Invalid JSON constant in inventory: {token}")


def _parse_finite_float(token: str) -> float:
    try:
        value = float(token)
    except ValueError as exc:
        raise NmapParseError(f"Invalid float in inventory JSON: {token}") from exc
    if not math.isfinite(value):
        raise NmapParseError(f"Non-finite float in inventory JSON: {token}")
    return value


def _check_json_depth(raw_text: str, *, max_depth: int = MAX_JSON_DEPTH) -> None:
    depth = 0
    in_string = False
    escape = False
    for ch in raw_text:
        if in_string:
            if escape:
                escape = False
            elif ch == "\\":
                escape = True
            elif ch == '"':
                in_string = False
            continue
        if ch == '"':
            in_string = True
        elif ch in "{[":
            depth += 1
            if depth > max_depth:
                raise NmapParseError(
                    f"Inventory JSON exceeds maximum nesting depth of {max_depth}."
                )
        elif ch in "}]":
            depth -= 1


def _has_surrogate(text: str) -> bool:
    return any(0xD800 <= ord(ch) <= 0xDFFF for ch in text)


def _reject_surrogates(obj: Any) -> None:
    stack: list[Any] = [obj]
    while stack:
        current = stack.pop()
        if isinstance(current, str):
            if _has_surrogate(current):
                raise NmapParseError(
                    "Inventory JSON contains disallowed lone UTF-16 surrogate character."
                )
        elif isinstance(current, dict):
            for key, value in current.items():
                stack.append(key)
                stack.append(value)
        elif isinstance(current, list):
            stack.extend(current)


def _strict_load_inventory_json(raw_text: str, *, label: str) -> dict[str, Any]:
    _check_json_depth(raw_text, max_depth=MAX_JSON_DEPTH)
    try:
        data = json.loads(
            raw_text,
            object_pairs_hook=_reject_duplicate_keys,
            parse_constant=_reject_json_constant,
            parse_float=_parse_finite_float,
        )
    except (json.JSONDecodeError, RecursionError, ValueError) as exc:
        raise NmapParseError(f"Malformed JSON in {label}: {exc}") from exc

    _reject_surrogates(data)
    if not isinstance(data, dict):
        raise NmapParseError(f"{label} JSON root must be an object.")
    validate_inventory(data)
    return data


def load_inventory_file(path: Path, *, label: str = "inventory") -> dict[str, Any]:
    """Load and validate an inventory-v1 JSON file, refusing reparse points."""
    _reject_reparse_or_symlink(path, label=label)
    if not path.exists():
        raise UsageError(f"{label.capitalize()} file not found: {path}")
    if path.is_dir():
        raise UsageError(
            f"{label.capitalize()} path is a directory, expected a file: {path}"
        )
    try:
        raw_bytes = path.read_bytes()
    except OSError as exc:
        raise UsageError(f"Failed to read {label} file {path}: {exc}") from exc
    try:
        raw_text = raw_bytes.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise NmapParseError(
            f"{label.capitalize()} file is not valid UTF-8: {exc}"
        ) from exc
    return _strict_load_inventory_json(raw_text, label=label)


def write_baseline_file(inventory_path: Path, out_path: Path) -> bytes:
    """Validate an inventory JSON file and write a deterministic local baseline copy."""
    _reject_reparse_or_symlink(out_path, label="baseline output")
    if out_path.exists() and out_path.is_dir():
        raise UsageError(
            f"Baseline output path is a directory, expected a file: {out_path}"
        )
    inventory = load_inventory_file(inventory_path, label="inventory")
    payload = serialize_inventory(inventory)
    _reject_reparse_or_symlink(out_path, label="baseline output")
    try:
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_bytes(payload)
    except OSError as exc:
        raise UsageError(f"Failed to write baseline file {out_path}: {exc}") from exc
    return payload


def show_baseline_file(baseline_path: Path) -> bytes:
    """Validate a local baseline JSON file and return canonical UTF-8 LF bytes."""
    inventory = load_inventory_file(baseline_path, label="baseline")
    return serialize_inventory(inventory)


def _normalize_ip(addr: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    try:
        return ipaddress.ip_address(addr)
    except ValueError:
        return None


def _host_identity(host: dict[str, Any]) -> str:
    """Derive a canonical normalized IP (or fallback identifier) for a host."""
    ip_entries: list[tuple[int, int, str]] = []
    non_ip_entries: list[str] = []
    for entry in host.get("addresses", []):
        addr = entry["addr"]
        ip = _normalize_ip(addr)
        if ip is not None:
            ip_entries.append((ip.version, int(ip), str(ip)))
        else:
            non_ip_entries.append(f"{entry['addrtype']}/{addr.replace(':', '-')}")
    if ip_entries:
        ip_entries.sort()
        return ip_entries[0][2]
    if non_ip_entries:
        non_ip_entries.sort()
        return non_ip_entries[0]
    hostnames = sorted(h["name"] for h in host.get("hostnames", []))
    if hostnames:
        return hostnames[0]
    return "unknown"


def _host_sort_key(host_id: str) -> tuple[int, int, int, str]:
    ip = _normalize_ip(host_id)
    if ip is not None:
        return (0, ip.version, int(ip), host_id)
    return (1, 99, 0, host_id)


def _index_hosts(inventory: dict[str, Any], *, label: str) -> dict[str, dict[str, Any]]:
    indexed: dict[str, dict[str, Any]] = {}
    for host in inventory.get("hosts", []):
        host_id = _host_identity(host)
        if host_id in indexed:
            raise NmapParseError(
                f"Duplicate host identity {host_id!r} in {label} inventory."
            )
        indexed[host_id] = host
    return indexed


def _index_ports(
    host: dict[str, Any], *, host_id: str, label: str
) -> dict[tuple[str, int], dict[str, Any]]:
    indexed: dict[tuple[str, int], dict[str, Any]] = {}
    for port in host.get("ports", []):
        key = (port["protocol"], port["portid"])
        if key in indexed:
            raise NmapParseError(
                f"Duplicate port {key[0]}/{key[1]} on host {host_id!r} in {label} inventory."
            )
        indexed[key] = port
    return indexed


def _index_scripts(scripts: list[dict[str, str]]) -> dict[str, list[str]]:
    """Map NSE script id -> sorted unique SHA-256 digests."""
    by_id: dict[str, set[str]] = {}
    for script in scripts:
        by_id.setdefault(script["id"], set()).add(script["sha256"])
    return {script_id: sorted(hashes) for script_id, hashes in sorted(by_id.items())}


def _service_fingerprint(
    service: dict[str, Any] | None,
) -> tuple[str | None, ...] | None:
    if service is None:
        return None
    return (
        service.get("name"),
        service.get("product"),
        service.get("version"),
        service.get("extrainfo"),
        service.get("tunnel"),
    )


def _format_service(service: dict[str, Any] | None) -> str:
    if service is None:
        return "none"
    parts = [service["name"]]
    if service.get("tunnel"):
        parts.append(f"[{service['tunnel']}]")
    if service.get("product"):
        parts.append(service["product"])
    if service.get("version"):
        parts.append(service["version"])
    if service.get("extrainfo"):
        parts.append(f"({service['extrainfo']})")
    return " ".join(parts)


def _compute_finding_id(
    *,
    rule_id: str,
    location: dict[str, Any],
    evidence_hash: str,
) -> str:
    normalized_location = {
        key: location[key]
        for key in _LOCATION_HASH_FIELDS
        if key in location and location[key] is not None
    }
    payload = {
        "evidence_hash": evidence_hash,
        "location": normalized_location,
        "rule_id": rule_id,
        "rule_version": RULE_VERSION,
        "scanner_name": ENGINE_NAME,
    }
    return _sha256_hex(_canonical_json(payload))


def _make_finding(
    *,
    host_ip: str,
    rule_id: str,
    severity: str,
    confidence: str,
    evidence_class: str,
    change_type: str,
    message: str,
    evidence_payload: dict[str, Any],
    current_nmap_version: str,
    baseline_nmap_version: str,
    ingested_at: str,
    portid: int | None = None,
    protocol: str | None = None,
    extra_ext: dict[str, Any] | None = None,
) -> dict[str, Any]:
    location: dict[str, Any] = {"path": host_ip}
    evidence_hash = _sha256_hex(_canonical_json(evidence_payload))
    finding_id = _compute_finding_id(
        rule_id=rule_id,
        location=location,
        evidence_hash=evidence_hash,
    )
    finding: dict[str, Any] = {
        "confidence": confidence,
        "envelope_version": ENVELOPE_VERSION,
        "evidence_hash": evidence_hash,
        "ext_net_baseline_nmap_version": baseline_nmap_version,
        "ext_net_change_type": change_type,
        "ext_net_evidence_class": evidence_class,
        "ext_net_nmap_version": current_nmap_version,
        "ext_net_portid": portid,
        "ext_net_protocol": protocol,
        "finding_id": finding_id,
        "location": location,
        "message": message,
        "rule_id": rule_id,
        "rule_version": RULE_VERSION,
        "scanner": {
            "dialect_version": DIALECT_VERSION,
            "name": ENGINE_NAME,
            "output_dialect": OUTPUT_DIALECT,
            "version": __version__,
        },
        "severity": severity,
        "timestamps": {
            "ingested_at": ingested_at,
        },
    }
    if extra_ext:
        finding.update(extra_ext)
    return finding


def _emit_script_findings(
    *,
    findings: list[dict[str, Any]],
    host_ip: str,
    baseline_scripts: dict[str, list[str]],
    current_scripts: dict[str, list[str]],
    scope: str,
    current_nmap_version: str,
    baseline_nmap_version: str,
    ingested_at: str,
    portid: int | None = None,
    protocol: str | None = None,
) -> None:
    """Emit drift findings based solely on NSE script id presence sets."""
    scope_label = f"{protocol}/{portid}" if portid is not None else "host"
    for script_id in sorted(set(current_scripts) - set(baseline_scripts)):
        script_sha256 = current_scripts[script_id][0]
        findings.append(
            _make_finding(
                host_ip=host_ip,
                rule_id=RULE_SCRIPT_ADDED,
                severity="info",
                confidence="high",
                evidence_class="verified",
                change_type="script_added",
                message=(
                    f"NSE script '{script_id}' added on {host_ip} ({scope_label})."
                ),
                evidence_payload={
                    "change_type": "script_added",
                    "host": host_ip,
                    "portid": portid,
                    "protocol": protocol,
                    "rule_id": RULE_SCRIPT_ADDED,
                    "scope": scope,
                    "script_id": script_id,
                    "script_sha256": script_sha256,
                },
                current_nmap_version=current_nmap_version,
                baseline_nmap_version=baseline_nmap_version,
                ingested_at=ingested_at,
                portid=portid,
                protocol=protocol,
                extra_ext={
                    "ext_net_script_id": script_id,
                    "ext_net_script_scope": scope,
                    "ext_net_script_sha256": script_sha256,
                },
            )
        )

    for script_id in sorted(set(baseline_scripts) - set(current_scripts)):
        script_sha256 = baseline_scripts[script_id][0]
        findings.append(
            _make_finding(
                host_ip=host_ip,
                rule_id=RULE_SCRIPT_REMOVED,
                severity="info",
                confidence="high",
                evidence_class="verified",
                change_type="script_removed",
                message=(
                    f"NSE script '{script_id}' removed from {host_ip} ({scope_label})."
                ),
                evidence_payload={
                    "change_type": "script_removed",
                    "host": host_ip,
                    "portid": portid,
                    "protocol": protocol,
                    "rule_id": RULE_SCRIPT_REMOVED,
                    "scope": scope,
                    "script_id": script_id,
                    "script_sha256": script_sha256,
                },
                current_nmap_version=current_nmap_version,
                baseline_nmap_version=baseline_nmap_version,
                ingested_at=ingested_at,
                portid=portid,
                protocol=protocol,
                extra_ext={
                    "ext_net_script_id": script_id,
                    "ext_net_script_scope": scope,
                    "ext_net_script_sha256": script_sha256,
                },
            )
        )


def _classify_port_added(port: dict[str, Any]) -> tuple[str, str, str, str]:
    """Return (severity, confidence, evidence_class, note) for a newly added port.

    Factors port state (flapping-prone ``filtered`` and ``closed``) and low-confidence
    service detection (``conf < 3``) rather than emitting a hard ``high`` finding.
    """
    state = port["state"]
    if "filtered" in state:
        return ("low", "medium", "likely", f" [likely: flapping-prone state={state}]")
    if state == "closed":
        return ("info", "high", "verified", " [info: port state=closed]")
    if state != "open":
        return ("low", "medium", "likely", f" [likely: non-open state={state}]")

    service = port.get("service")
    conf = service.get("conf") if isinstance(service, dict) else None
    if conf is not None and conf == 0:
        return (
            "low",
            "low",
            "unverified",
            f" [unverified: low confidence conf={conf}]",
        )
    if conf is not None and conf < 3:
        return (
            "low",
            "low",
            "likely",
            f" [likely: low confidence conf={conf}, table-lookup/unprobed]",
        )
    return ("high", "high", "verified", "")


def _classify_service_change(
    baseline_svc: dict[str, Any] | None,
    current_svc: dict[str, Any] | None,
) -> tuple[str, str, str, str]:
    """Return (severity, confidence, evidence_class, note) for a service fingerprint change.

    Low-confidence service fields (``conf < 3``, e.g., table-lookup) never trigger hard
    high findings and are annotated as ``likely`` or ``unverified``.
    """
    confs = [
        svc["conf"]
        for svc in (baseline_svc, current_svc)
        if svc is not None and svc.get("conf") is not None
    ]
    if not confs:
        return ("low", "low", "unverified", " [unverified: missing service conf]")

    min_conf = min(confs)
    if min_conf == 0:
        return (
            "info",
            "low",
            "unverified",
            f" [unverified: low confidence conf={min_conf}]",
        )
    if min_conf < 3:
        return (
            "low",
            "low",
            "likely",
            f" [likely: low confidence conf={min_conf}, table-lookup/unprobed]",
        )
    return ("medium", "high", "verified", "")


def _normalize_ingested_at(ingested_at: str | None) -> str:
    if ingested_at is None:
        return EPOCH_SENTINEL
    try:
        return normalize_rfc3339_utc(ingested_at)
    except ValueError as exc:
        raise UsageError(f"Invalid --ingested-at timestamp: {exc}") from exc


def diff_inventories(
    baseline: dict[str, Any],
    current: dict[str, Any],
    *,
    allow_version_mismatch: bool = False,
    ingested_at: str | None = None,
) -> DiffResult:
    """Compare validated baseline and current inventory-v1 dicts completely offline."""
    validate_inventory(baseline)
    validate_inventory(current)

    canonical_ingested_at = _normalize_ingested_at(ingested_at)

    baseline_nmap_version = baseline["scan_metadata"]["nmap_version"]
    current_nmap_version = current["scan_metadata"]["nmap_version"]
    if baseline_nmap_version != current_nmap_version and not allow_version_mismatch:
        raise UsageError(
            f"nmap_version mismatch: baseline={baseline_nmap_version!r} vs "
            f"current={current_nmap_version!r}. Pass --allow-version-mismatch to "
            "compare across different nmap releases."
        )

    baseline_hosts = _index_hosts(baseline, label="baseline")
    current_hosts = _index_hosts(current, label="current")
    all_host_ids = sorted(set(baseline_hosts) | set(current_hosts), key=_host_sort_key)

    findings: list[dict[str, Any]] = []

    for host_ip in all_host_ids:
        b_host = baseline_hosts.get(host_ip)
        c_host = current_hosts.get(host_ip)

        if b_host is None and c_host is not None:
            findings.append(
                _make_finding(
                    host_ip=host_ip,
                    rule_id=RULE_HOST_ADDED,
                    severity="medium",
                    confidence="high",
                    evidence_class="verified",
                    change_type="host_added",
                    message=f"Host {host_ip} added relative to baseline.",
                    evidence_payload={
                        "change_type": "host_added",
                        "host": host_ip,
                        "rule_id": RULE_HOST_ADDED,
                    },
                    current_nmap_version=current_nmap_version,
                    baseline_nmap_version=baseline_nmap_version,
                    ingested_at=canonical_ingested_at,
                )
            )
            c_ports = _index_ports(c_host, host_id=host_ip, label="current")
            for protocol, portid in sorted(c_ports):
                c_port = c_ports[(protocol, portid)]
                c_svc = c_port.get("service")
                svc_desc = _format_service(c_svc)
                severity, confidence, evidence_class, note = _classify_port_added(
                    c_port
                )
                extra_ext: dict[str, Any] | None = (
                    {"ext_net_service_conf": c_svc["conf"]}
                    if isinstance(c_svc, dict) and c_svc.get("conf") is not None
                    else None
                )
                findings.append(
                    _make_finding(
                        host_ip=host_ip,
                        rule_id=RULE_PORT_ADDED,
                        severity=severity,
                        confidence=confidence,
                        evidence_class=evidence_class,
                        change_type="port_added",
                        message=(
                            f"Port {protocol}/{portid} ({c_port['state']}, {svc_desc}) "
                            f"added on new host {host_ip}.{note}"
                        ),
                        evidence_payload={
                            "change_type": "port_added",
                            "host": host_ip,
                            "portid": portid,
                            "protocol": protocol,
                            "rule_id": RULE_PORT_ADDED,
                            "service": _service_fingerprint(c_svc),
                            "state": c_port["state"],
                        },
                        current_nmap_version=current_nmap_version,
                        baseline_nmap_version=baseline_nmap_version,
                        ingested_at=canonical_ingested_at,
                        portid=portid,
                        protocol=protocol,
                        extra_ext=extra_ext,
                    )
                )
                _emit_script_findings(
                    findings=findings,
                    host_ip=host_ip,
                    baseline_scripts={},
                    current_scripts=_index_scripts(c_port.get("scripts", [])),
                    scope="port",
                    current_nmap_version=current_nmap_version,
                    baseline_nmap_version=baseline_nmap_version,
                    ingested_at=canonical_ingested_at,
                    portid=portid,
                    protocol=protocol,
                )
            _emit_script_findings(
                findings=findings,
                host_ip=host_ip,
                baseline_scripts={},
                current_scripts=_index_scripts(c_host.get("host_scripts", [])),
                scope="host",
                current_nmap_version=current_nmap_version,
                baseline_nmap_version=baseline_nmap_version,
                ingested_at=canonical_ingested_at,
            )
            continue

        if c_host is None and b_host is not None:
            findings.append(
                _make_finding(
                    host_ip=host_ip,
                    rule_id=RULE_HOST_REMOVED,
                    severity="info",
                    confidence="high",
                    evidence_class="verified",
                    change_type="host_removed",
                    message=f"Host {host_ip} removed relative to baseline.",
                    evidence_payload={
                        "change_type": "host_removed",
                        "host": host_ip,
                        "rule_id": RULE_HOST_REMOVED,
                    },
                    current_nmap_version=current_nmap_version,
                    baseline_nmap_version=baseline_nmap_version,
                    ingested_at=canonical_ingested_at,
                )
            )
            b_ports = _index_ports(b_host, host_id=host_ip, label="baseline")
            for protocol, portid in sorted(b_ports):
                b_port = b_ports[(protocol, portid)]
                svc_desc = _format_service(b_port.get("service"))
                findings.append(
                    _make_finding(
                        host_ip=host_ip,
                        rule_id=RULE_PORT_REMOVED,
                        severity="info",
                        confidence="high",
                        evidence_class="verified",
                        change_type="port_removed",
                        message=(
                            f"Port {protocol}/{portid} ({b_port['state']}, {svc_desc}) "
                            f"removed with host {host_ip}."
                        ),
                        evidence_payload={
                            "change_type": "port_removed",
                            "host": host_ip,
                            "portid": portid,
                            "protocol": protocol,
                            "rule_id": RULE_PORT_REMOVED,
                            "service": _service_fingerprint(b_port.get("service")),
                            "state": b_port["state"],
                        },
                        current_nmap_version=current_nmap_version,
                        baseline_nmap_version=baseline_nmap_version,
                        ingested_at=canonical_ingested_at,
                        portid=portid,
                        protocol=protocol,
                    )
                )
                _emit_script_findings(
                    findings=findings,
                    host_ip=host_ip,
                    baseline_scripts=_index_scripts(b_port.get("scripts", [])),
                    current_scripts={},
                    scope="port",
                    current_nmap_version=current_nmap_version,
                    baseline_nmap_version=baseline_nmap_version,
                    ingested_at=canonical_ingested_at,
                    portid=portid,
                    protocol=protocol,
                )
            _emit_script_findings(
                findings=findings,
                host_ip=host_ip,
                baseline_scripts=_index_scripts(b_host.get("host_scripts", [])),
                current_scripts={},
                scope="host",
                current_nmap_version=current_nmap_version,
                baseline_nmap_version=baseline_nmap_version,
                ingested_at=canonical_ingested_at,
            )
            continue

        assert b_host is not None and c_host is not None
        b_ports = _index_ports(b_host, host_id=host_ip, label="baseline")
        c_ports = _index_ports(c_host, host_id=host_ip, label="current")
        for protocol, portid in sorted(set(b_ports) | set(c_ports)):
            b_port = b_ports.get((protocol, portid))
            c_port = c_ports.get((protocol, portid))

            if b_port is None and c_port is not None:
                c_svc = c_port.get("service")
                svc_desc = _format_service(c_svc)
                severity, confidence, evidence_class, note = _classify_port_added(
                    c_port
                )
                extra_ext = (
                    {"ext_net_service_conf": c_svc["conf"]}
                    if isinstance(c_svc, dict) and c_svc.get("conf") is not None
                    else None
                )
                findings.append(
                    _make_finding(
                        host_ip=host_ip,
                        rule_id=RULE_PORT_ADDED,
                        severity=severity,
                        confidence=confidence,
                        evidence_class=evidence_class,
                        change_type="port_added",
                        message=(
                            f"Port {protocol}/{portid} ({c_port['state']}, {svc_desc}) "
                            f"added on {host_ip}.{note}"
                        ),
                        evidence_payload={
                            "change_type": "port_added",
                            "host": host_ip,
                            "portid": portid,
                            "protocol": protocol,
                            "rule_id": RULE_PORT_ADDED,
                            "service": _service_fingerprint(c_svc),
                            "state": c_port["state"],
                        },
                        current_nmap_version=current_nmap_version,
                        baseline_nmap_version=baseline_nmap_version,
                        ingested_at=canonical_ingested_at,
                        portid=portid,
                        protocol=protocol,
                        extra_ext=extra_ext,
                    )
                )
                _emit_script_findings(
                    findings=findings,
                    host_ip=host_ip,
                    baseline_scripts={},
                    current_scripts=_index_scripts(c_port.get("scripts", [])),
                    scope="port",
                    current_nmap_version=current_nmap_version,
                    baseline_nmap_version=baseline_nmap_version,
                    ingested_at=canonical_ingested_at,
                    portid=portid,
                    protocol=protocol,
                )
                continue

            if c_port is None and b_port is not None:
                svc_desc = _format_service(b_port.get("service"))
                findings.append(
                    _make_finding(
                        host_ip=host_ip,
                        rule_id=RULE_PORT_REMOVED,
                        severity="info",
                        confidence="high",
                        evidence_class="verified",
                        change_type="port_removed",
                        message=(
                            f"Port {protocol}/{portid} ({b_port['state']}, {svc_desc}) "
                            f"removed from {host_ip}."
                        ),
                        evidence_payload={
                            "change_type": "port_removed",
                            "host": host_ip,
                            "portid": portid,
                            "protocol": protocol,
                            "rule_id": RULE_PORT_REMOVED,
                            "service": _service_fingerprint(b_port.get("service")),
                            "state": b_port["state"],
                        },
                        current_nmap_version=current_nmap_version,
                        baseline_nmap_version=baseline_nmap_version,
                        ingested_at=canonical_ingested_at,
                        portid=portid,
                        protocol=protocol,
                    )
                )
                _emit_script_findings(
                    findings=findings,
                    host_ip=host_ip,
                    baseline_scripts=_index_scripts(b_port.get("scripts", [])),
                    current_scripts={},
                    scope="port",
                    current_nmap_version=current_nmap_version,
                    baseline_nmap_version=baseline_nmap_version,
                    ingested_at=canonical_ingested_at,
                    portid=portid,
                    protocol=protocol,
                )
                continue

            assert b_port is not None and c_port is not None
            old_state = b_port["state"]
            new_state = c_port["state"]
            if old_state != new_state:
                flapping = "filtered" in old_state or "filtered" in new_state
                severity = "low" if flapping else "medium"
                confidence = "medium" if flapping else "high"
                evidence_class = "likely" if flapping else "verified"
                findings.append(
                    _make_finding(
                        host_ip=host_ip,
                        rule_id=RULE_PORT_STATE_CHANGED,
                        severity=severity,
                        confidence=confidence,
                        evidence_class=evidence_class,
                        change_type="port_state_changed",
                        message=(
                            f"Port {protocol}/{portid} state changed on {host_ip}: "
                            f"{old_state} -> {new_state}."
                        ),
                        evidence_payload={
                            "change_type": "port_state_changed",
                            "from_state": old_state,
                            "host": host_ip,
                            "portid": portid,
                            "protocol": protocol,
                            "rule_id": RULE_PORT_STATE_CHANGED,
                            "to_state": new_state,
                        },
                        current_nmap_version=current_nmap_version,
                        baseline_nmap_version=baseline_nmap_version,
                        ingested_at=canonical_ingested_at,
                        portid=portid,
                        protocol=protocol,
                    )
                )

            b_svc = b_port.get("service")
            c_svc = c_port.get("service")
            b_fp = _service_fingerprint(b_svc)
            c_fp = _service_fingerprint(c_svc)
            if b_fp != c_fp:
                severity, confidence, evidence_class, note = _classify_service_change(
                    b_svc, c_svc
                )
                extra_ext: dict[str, Any] = {
                    "ext_net_baseline_service_conf": (
                        b_svc.get("conf") if b_svc is not None else None
                    ),
                    "ext_net_service_conf": (
                        c_svc.get("conf") if c_svc is not None else None
                    ),
                }
                findings.append(
                    _make_finding(
                        host_ip=host_ip,
                        rule_id=RULE_SERVICE_CHANGED,
                        severity=severity,
                        confidence=confidence,
                        evidence_class=evidence_class,
                        change_type="service_changed",
                        message=(
                            f"Service changed on {host_ip} {protocol}/{portid}: "
                            f"{_format_service(b_svc)} -> {_format_service(c_svc)}.{note}"
                        ),
                        evidence_payload={
                            "change_type": "service_changed",
                            "from_service": b_fp,
                            "host": host_ip,
                            "portid": portid,
                            "protocol": protocol,
                            "rule_id": RULE_SERVICE_CHANGED,
                            "to_service": c_fp,
                        },
                        current_nmap_version=current_nmap_version,
                        baseline_nmap_version=baseline_nmap_version,
                        ingested_at=canonical_ingested_at,
                        portid=portid,
                        protocol=protocol,
                        extra_ext=extra_ext,
                    )
                )

            _emit_script_findings(
                findings=findings,
                host_ip=host_ip,
                baseline_scripts=_index_scripts(b_port.get("scripts", [])),
                current_scripts=_index_scripts(c_port.get("scripts", [])),
                scope="port",
                current_nmap_version=current_nmap_version,
                baseline_nmap_version=baseline_nmap_version,
                ingested_at=canonical_ingested_at,
                portid=portid,
                protocol=protocol,
            )

        _emit_script_findings(
            findings=findings,
            host_ip=host_ip,
            baseline_scripts=_index_scripts(b_host.get("host_scripts", [])),
            current_scripts=_index_scripts(c_host.get("host_scripts", [])),
            scope="host",
            current_nmap_version=current_nmap_version,
            baseline_nmap_version=baseline_nmap_version,
            ingested_at=canonical_ingested_at,
        )

    sorted_findings = sorted(
        findings,
        key=lambda f: (
            f["finding_id"],
            f["scanner"]["name"],
            f["scanner"]["version"],
            f["rule_id"],
            f["location"]["path"],
            f["evidence_hash"],
            f["severity"],
            f["confidence"],
            f.get("message") or "",
            _canonical_json(f),
        ),
    )

    envelope: dict[str, Any] = {
        "engine": {
            "name": ENGINE_NAME,
            "version": __version__,
        },
        "envelope_version": ENVELOPE_VERSION,
        "ext_net_baseline_nmap_version": baseline_nmap_version,
        "ext_net_nmap_version": current_nmap_version,
        "ext_net_schema_provenance": SCHEMA_PROVENANCE,
        "findings": sorted_findings,
        "pack": {
            "name": PACK_NAME,
            "version": PACK_VERSION,
        },
    }
    validate_findings_envelope(envelope)
    payload = serialize_json_bytes(envelope)
    drift_count = len(sorted_findings)
    return DiffResult(
        envelope=envelope,
        payload=payload,
        drift_count=drift_count,
        exit_code=1 if drift_count > 0 else 0,
    )


def diff_inventory_files(
    baseline_path: Path,
    current_path: Path,
    *,
    allow_version_mismatch: bool = False,
    ingested_at: str | None = None,
) -> DiffResult:
    """Load baseline and current inventory JSON files and compute offline drift."""
    baseline = load_inventory_file(baseline_path, label="baseline")
    current = load_inventory_file(current_path, label="current")
    return diff_inventories(
        baseline,
        current,
        allow_version_mismatch=allow_version_mismatch,
        ingested_at=ingested_at,
    )
