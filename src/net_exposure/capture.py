"""Deterministic capture mode, pinned scan profiles, and fail-closed allowlist."""

from __future__ import annotations

import ipaddress
import re
import shutil
import subprocess
import tempfile
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from net_exposure.errors import ScanExecutionError, UsageError
from net_exposure.parser import parse_nmap_xml, serialize_inventory
from net_exposure.profiles import (
    ALLOWED_BOOL_FLAGS,
    ALLOWED_VALUE_FLAGS,
    BUILT_IN_PROFILES,
    DEFAULT_CAPTURE_TIMEOUT_SECONDS,
    DEFAULT_PROFILE_NAME,
    MAX_INT_DIGITS,
    MAX_JSON_DEPTH,
    PINNED_NMAP_VERSION,
    PacingSettings,
    ScanProfile,
    _check_json_depth,
    _check_pacing_flag_consistency,
    _check_single_reparse_or_symlink,
    _has_surrogate,
    _parse_finite_float,
    _reject_duplicate_keys,
    _reject_json_constant,
    _reject_reparse_or_symlink,
    _reject_surrogates_in_json,
    _sha256_canonical,
    load_profile,
    load_strict_json_object,
    resolve_profile,
    serialize_json_bytes,
    validate_pacing,
    validate_profile,
    validate_profile_flags,
    validate_profile_scripts,
)

CAPTURE_SCHEMA_VERSION = "1"
CAPTURE_XML_FILENAME = "capture.xml"
INVENTORY_JSON_FILENAME = "inventory.json"
DRY_RUN_JSON_FILENAME = "dry-run.json"
_EPHEMERAL_XML_PLACEHOLDER = "<ephemeral>/capture.xml"

_SHELL_META_RE = re.compile(r"[;&|`$<>()\r\n\0]")
_IPV4_MAPPED_V6 = ipaddress.IPv6Network("::ffff:0:0/96")
_IPNet = ipaddress.IPv4Network | ipaddress.IPv6Network

__all__ = [
    "ALLOWED_BOOL_FLAGS",
    "ALLOWED_VALUE_FLAGS",
    "BUILT_IN_PROFILES",
    "CAPTURE_SCHEMA_VERSION",
    "CAPTURE_XML_FILENAME",
    "DEFAULT_CAPTURE_TIMEOUT_SECONDS",
    "DEFAULT_PROFILE_NAME",
    "DRY_RUN_JSON_FILENAME",
    "INVENTORY_JSON_FILENAME",
    "MAX_INT_DIGITS",
    "MAX_JSON_DEPTH",
    "PINNED_NMAP_VERSION",
    "Allowlist",
    "CaptureResult",
    "ScanProfile",
    "_check_json_depth",
    "_check_single_reparse_or_symlink",
    "_has_surrogate",
    "_parse_finite_float",
    "_reject_duplicate_keys",
    "_reject_json_constant",
    "_reject_reparse_or_symlink",
    "_reject_surrogates_in_json",
    "_sha256_canonical",
    "build_dry_run_plan",
    "build_nmap_argv",
    "enforce_allowlist",
    "load_allowlist",
    "load_profile",
    "normalize_targets",
    "parse_ip_target",
    "run_capture",
    "serialize_json_bytes",
    "validate_profile",
    "validate_profile_flags",
]


@dataclass(frozen=True)
class Allowlist:
    """Validated authorization allowlist record."""

    targets: tuple[_IPNet, ...]
    purpose: str
    authorization_ref: str
    sha256: str


@dataclass(frozen=True)
class CaptureResult:
    """Structured result returned by `run_capture`."""

    mode: str
    payload: bytes
    inventory: dict[str, Any] | None = None
    xml_bytes: bytes | None = None
    xml_path: Path | None = None
    json_path: Path | None = None


def _validate_allowlist_text_field(value: Any, field_name: str) -> str:
    if not isinstance(value, str):
        raise UsageError(
            f"Allowlist missing required non-empty string field '{field_name}'."
        )
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in value):
        raise UsageError(
            f"Allowlist field '{field_name}' must not contain control characters."
        )
    if _has_surrogate(value):
        raise UsageError(
            f"Allowlist field '{field_name}' contains disallowed UTF-16 surrogate."
        )
    stripped = value.strip()
    if not stripped:
        raise UsageError(
            f"Allowlist missing required non-empty string field '{field_name}'."
        )
    return stripped


def _format_network(net: _IPNet) -> str:
    if net.prefixlen == net.max_prefixlen:
        return str(net.network_address)
    return str(net)


def _network_sort_key(net: _IPNet) -> tuple[int, int, int]:
    return (net.version, int(net.network_address), net.prefixlen)


def parse_ip_target(raw: str, *, label: str = "target") -> _IPNet:
    """Parse a single IPv4/IPv6 host address or strict CIDR block.

    Hostnames, option-like values (leading '-'), zone IDs ('%'), whitespace,
    and host-bit-dirty CIDRs are rejected with ``UsageError`` (exit code 2).
    """
    if not isinstance(raw, str) or not raw:
        raise UsageError(f"Invalid {label}: expected a non-empty IP or CIDR string.")
    if raw != raw.strip() or any(ch.isspace() for ch in raw):
        raise UsageError(f"Invalid {label} {raw!r}: whitespace is not allowed.")
    if raw.startswith("-"):
        raise UsageError(f"Invalid {label} {raw!r}: must not start with '-'.")
    if "%" in raw:
        raise UsageError(f"Invalid {label} {raw!r}: IPv6 zone IDs are not allowed.")
    if _SHELL_META_RE.search(raw) is not None:
        raise UsageError(f"Invalid {label} {raw!r}: disallowed characters present.")

    try:
        if "/" in raw:
            net: _IPNet = ipaddress.ip_network(raw, strict=True)
        else:
            addr = ipaddress.ip_address(raw)
            net = ipaddress.ip_network(addr, strict=True)
    except ValueError as exc:
        raise UsageError(
            f"Invalid {label} {raw!r}: expected an IPv4/IPv6 address or strict CIDR ({exc})."
        ) from exc

    if net.version == 6 and (
        net.network_address.ipv4_mapped is not None or net.overlaps(_IPV4_MAPPED_V6)
    ):
        raise UsageError(
            f"Invalid {label} {raw!r}: IPv4-mapped IPv6 addresses/ranges are not allowed."
        )
    return net


def _ensure_single_ip_family(targets: Sequence[_IPNet]) -> None:
    versions = {t.version for t in targets}
    if len(versions) > 1:
        raise UsageError(
            "Cannot mix IPv4 and IPv6 targets in a single nmap invocation; "
            "run separate captures per IP family."
        )


def normalize_targets(targets: Sequence[str]) -> tuple[_IPNet, ...]:
    """Validate, deduplicate, and canonically sort one or more target specs."""
    if not targets:
        raise UsageError("At least one --target is required.")
    parsed = {parse_ip_target(t, label="target") for t in targets}
    ordered = tuple(sorted(parsed, key=_network_sort_key))
    _ensure_single_ip_family(ordered)
    return ordered


def load_allowlist(path: Path) -> Allowlist:
    """Load and strictly validate a JSON authorization allowlist file."""
    data = load_strict_json_object(path, label="allowlist")

    purpose = _validate_allowlist_text_field(data.get("purpose"), "purpose")
    authorization_ref = _validate_allowlist_text_field(
        data.get("authorization_ref"), "authorization_ref"
    )

    raw_targets = data.get("targets")
    if not isinstance(raw_targets, list) or not raw_targets:
        raise UsageError("Allowlist missing required non-empty list field 'targets'.")
    allowed_nets = tuple(
        sorted(
            {parse_ip_target(item, label="allowlist target") for item in raw_targets},
            key=_network_sort_key,
        )
    )

    canonical_doc = {
        "authorization_ref": authorization_ref,
        "purpose": purpose,
        "targets": [_format_network(net) for net in allowed_nets],
    }
    return Allowlist(
        targets=allowed_nets,
        purpose=purpose,
        authorization_ref=authorization_ref,
        sha256=_sha256_canonical(canonical_doc),
    )


def enforce_allowlist(targets: Sequence[_IPNet], allowlist: Allowlist) -> None:
    """Fail-closed check ensuring every target is strictly inside the allowlist."""
    if not targets:
        raise UsageError("No targets provided for allowlist verification.")
    for target in targets:
        in_scope = any(
            target.version == allowed.version and target.subnet_of(allowed)
            for allowed in allowlist.targets
        )
        if not in_scope:
            raise UsageError(
                f"Target {_format_network(target)!r} is outside allowlist "
                f"(authorization_ref={allowlist.authorization_ref!r}); aborting before scan."
            )


def build_nmap_argv(
    nmap_executable: str,
    profile: ScanProfile,
    targets: Sequence[_IPNet],
    xml_output_path: str,
) -> list[str]:
    """Construct the exact argument list for `subprocess.run(..., shell=False)`."""
    if not targets:
        raise UsageError("Cannot build nmap command without targets.")
    _ensure_single_ip_family(targets)
    flags = list(validate_profile_flags(profile.flags))
    if not isinstance(profile.pacing, PacingSettings):
        raise UsageError("Scan profile 'pacing' must be a PacingSettings instance.")
    pacing_raw: dict[str, Any] = {
        "max_rate": profile.pacing.max_rate,
        "max_parallelism": profile.pacing.max_parallelism,
    }
    if profile.pacing.min_parallelism is not None:
        pacing_raw["min_parallelism"] = profile.pacing.min_parallelism
    pacing = validate_pacing(pacing_raw)
    _check_pacing_flag_consistency(tuple(flags), pacing)
    scripts = validate_profile_scripts(profile.scripts)
    if "--max-rate" not in flags:
        flags.extend(["--max-rate", str(pacing.max_rate)])
    if pacing.min_parallelism is not None and "--min-parallelism" not in flags:
        flags.extend(["--min-parallelism", str(pacing.min_parallelism)])
    if "--max-parallelism" not in flags:
        flags.extend(["--max-parallelism", str(pacing.max_parallelism)])
    if scripts:
        flags.extend(["--script", ",".join(scripts)])
    if all(t.version == 6 for t in targets) and "-6" not in flags:
        flags.insert(0, "-6")
    formatted_targets = [_format_network(t) for t in targets]
    return [nmap_executable, *flags, "-oX", xml_output_path, "--", *formatted_targets]


def build_dry_run_plan(
    *,
    profile: ScanProfile,
    targets: Sequence[_IPNet],
    allowlist: Allowlist | None,
    out_dir: Path | None,
) -> dict[str, Any]:
    """Build deterministic dry-run JSON plan without executing nmap or sending packets."""
    xml_output_path = (
        str(out_dir / CAPTURE_XML_FILENAME)
        if out_dir is not None
        else _EPHEMERAL_XML_PLACEHOLDER
    )
    argv = build_nmap_argv("nmap", profile, targets, xml_output_path)
    allowlist_block: dict[str, Any] = {
        "enforced": allowlist is not None,
        "authorization_ref": allowlist.authorization_ref if allowlist else None,
        "purpose": allowlist.purpose if allowlist else None,
        "allowlist_sha256": allowlist.sha256 if allowlist else None,
    }
    return {
        "mode": "dry-run",
        "schema_version": CAPTURE_SCHEMA_VERSION,
        "profile": {
            "name": profile.name,
            "schema_version": profile.schema_version,
            "pinned_nmap_version": profile.pinned_nmap_version,
            "profile_hash": profile.profile_hash,
            "flags": list(profile.flags),
            "scripts": list(profile.scripts),
            "timeout_seconds": profile.timeout_seconds,
            "pacing": profile.pacing.to_dict(),
        },
        "targets": [_format_network(t) for t in targets],
        "allowlist": allowlist_block,
        "execution": {
            "shell": False,
            "xml_output_path": xml_output_path,
            "argv": argv,
        },
    }


def _write_bytes_file(path: Path, data: bytes) -> None:
    _reject_reparse_or_symlink(path, label="output file")
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
    except OSError as exc:
        raise UsageError(f"Failed to write file {path}: {exc}") from exc


def _read_xml_file(path: Path) -> bytes:
    _reject_reparse_or_symlink(path, label="fixture XML")
    if not path.exists():
        raise UsageError(f"Fixture XML file not found: {path}")
    if path.is_dir():
        raise UsageError(f"Fixture XML path is a directory, expected a file: {path}")
    try:
        return path.read_bytes()
    except OSError as exc:
        raise UsageError(f"Failed to read fixture XML file {path}: {exc}") from exc


def _execute_nmap(
    argv: list[str],
    xml_output_path: Path,
    *,
    timeout_seconds: int,
) -> bytes:
    try:
        proc = subprocess.run(
            argv,
            shell=False,
            capture_output=True,
            check=False,
            timeout=timeout_seconds,
        )
    except subprocess.TimeoutExpired as exc:
        raise ScanExecutionError(
            f"nmap execution timed out after {timeout_seconds}s."
        ) from exc
    except OSError as exc:
        raise ScanExecutionError(f"Failed to execute nmap: {exc}") from exc

    if proc.returncode != 0:
        stderr_text = proc.stderr.decode("utf-8", errors="replace").strip()
        if len(stderr_text) > 500:
            stderr_text = stderr_text[:500] + "..."
        detail = f": {stderr_text}" if stderr_text else ""
        raise ScanExecutionError(f"nmap exited with status {proc.returncode}{detail}")

    if not xml_output_path.is_file():
        raise ScanExecutionError(
            f"nmap completed without producing XML evidence file: {xml_output_path}"
        )
    try:
        return xml_output_path.read_bytes()
    except OSError as exc:
        raise ScanExecutionError(
            f"Failed to read nmap XML output {xml_output_path}: {exc}"
        ) from exc


def run_capture(
    *,
    targets: Sequence[str],
    profile_name: str = DEFAULT_PROFILE_NAME,
    allowlist_path: Path | None = None,
    dry_run: bool = False,
    fixture_xml_path: Path | None = None,
    out_dir: Path | None = None,
    out_file: Path | None = None,
    timeout_seconds: int | None = None,
) -> CaptureResult:
    """Execute capture in dry-run, offline fixture replay, or live nmap mode."""
    if dry_run and fixture_xml_path is not None:
        raise UsageError("--dry-run and --fixture-xml are mutually exclusive.")
    if out_dir is not None and out_file is not None:
        raise UsageError("--out-dir and --out are mutually exclusive.")
    if timeout_seconds is not None and (
        isinstance(timeout_seconds, bool)
        or not isinstance(timeout_seconds, int)
        or timeout_seconds <= 0
    ):
        raise UsageError(
            f"Capture timeout must be a positive integer, got {timeout_seconds!r}."
        )
    if out_dir is not None:
        _reject_reparse_or_symlink(out_dir, label="output directory")
    if out_file is not None:
        _reject_reparse_or_symlink(out_file, label="output file")
    if fixture_xml_path is not None:
        _reject_reparse_or_symlink(fixture_xml_path, label="fixture XML")

    profile = resolve_profile(profile_name)
    effective_timeout = (
        profile.timeout_seconds if timeout_seconds is None else timeout_seconds
    )
    normalized_targets = normalize_targets(targets)

    # Validate allowlist whenever supplied, and require it unconditionally in live mode.
    allowlist: Allowlist | None = None
    if allowlist_path is not None:
        allowlist = load_allowlist(allowlist_path)
        enforce_allowlist(normalized_targets, allowlist)
    elif not dry_run and fixture_xml_path is None:
        raise UsageError(
            "Live capture requires --allowlist <file> (fail-closed refusal; no scan executed)."
        )

    if dry_run:
        plan = build_dry_run_plan(
            profile=profile,
            targets=normalized_targets,
            allowlist=allowlist,
            out_dir=out_dir,
        )
        payload = serialize_json_bytes(plan)
        json_path: Path | None = None
        if out_dir is not None:
            json_path = out_dir / DRY_RUN_JSON_FILENAME
            _write_bytes_file(json_path, payload)
        elif out_file is not None:
            json_path = out_file
            _write_bytes_file(json_path, payload)
        return CaptureResult(mode="dry-run", payload=payload, json_path=json_path)

    if fixture_xml_path is not None:
        xml_bytes = _read_xml_file(fixture_xml_path)
        inventory = parse_nmap_xml(xml_bytes, profile_hash=profile.profile_hash)
        payload = serialize_inventory(inventory)
        xml_dest: Path | None = None
        json_dest: Path | None = None
        if out_dir is not None:
            xml_dest = out_dir / CAPTURE_XML_FILENAME
            json_dest = out_dir / INVENTORY_JSON_FILENAME
            _write_bytes_file(xml_dest, xml_bytes)
            _write_bytes_file(json_dest, payload)
        elif out_file is not None:
            json_dest = out_file
            _write_bytes_file(json_dest, payload)
        return CaptureResult(
            mode="fixture",
            payload=payload,
            inventory=inventory,
            xml_bytes=xml_bytes,
            xml_path=xml_dest,
            json_path=json_dest,
        )

    # Live mode: allowlist has already passed fail-closed verification above.
    nmap_bin = shutil.which("nmap")
    if nmap_bin is None:
        raise ScanExecutionError(
            "nmap binary not found on PATH; use --dry-run or --fixture-xml for offline operation."
        )

    if out_dir is not None:
        _reject_reparse_or_symlink(out_dir, label="output directory")
        try:
            out_dir.mkdir(parents=True, exist_ok=True)
        except OSError as exc:
            raise UsageError(
                f"Failed to create output directory {out_dir}: {exc}"
            ) from exc
        xml_dest = out_dir / CAPTURE_XML_FILENAME
        json_dest = out_dir / INVENTORY_JSON_FILENAME
        _reject_reparse_or_symlink(xml_dest, label="XML output")
        _reject_reparse_or_symlink(json_dest, label="inventory output")
        argv = build_nmap_argv(nmap_bin, profile, normalized_targets, str(xml_dest))
        xml_bytes = _execute_nmap(argv, xml_dest, timeout_seconds=effective_timeout)
        inventory = parse_nmap_xml(xml_bytes, profile_hash=profile.profile_hash)
        payload = serialize_inventory(inventory)
        _write_bytes_file(json_dest, payload)
        return CaptureResult(
            mode="live",
            payload=payload,
            inventory=inventory,
            xml_bytes=xml_bytes,
            xml_path=xml_dest,
            json_path=json_dest,
        )

    with tempfile.TemporaryDirectory(prefix="nexscan-capture-") as tmp_dir:
        tmp_xml = Path(tmp_dir) / CAPTURE_XML_FILENAME
        argv = build_nmap_argv(nmap_bin, profile, normalized_targets, str(tmp_xml))
        xml_bytes = _execute_nmap(argv, tmp_xml, timeout_seconds=effective_timeout)

    inventory = parse_nmap_xml(xml_bytes, profile_hash=profile.profile_hash)
    payload = serialize_inventory(inventory)
    json_dest = None
    if out_file is not None:
        json_dest = out_file
        _write_bytes_file(json_dest, payload)
    return CaptureResult(
        mode="live",
        payload=payload,
        inventory=inventory,
        xml_bytes=xml_bytes,
        xml_path=None,
        json_path=json_dest,
    )
