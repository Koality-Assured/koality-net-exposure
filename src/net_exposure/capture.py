"""Deterministic capture mode, pinned scan profiles, and fail-closed allowlist."""

from __future__ import annotations

import hashlib
import ipaddress
import json
import math
import os
import re
import shutil
import stat
import subprocess
import tempfile
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any, NoReturn

from net_exposure.errors import ScanExecutionError, UsageError
from net_exposure.parser import parse_nmap_xml, serialize_inventory

CAPTURE_SCHEMA_VERSION = "1"
DEFAULT_PROFILE_NAME = "tcp-discovery"
DEFAULT_CAPTURE_TIMEOUT_SECONDS = 300
MAX_JSON_DEPTH = 64
MAX_INT_DIGITS = 64
PINNED_NMAP_VERSION = "7.993"
CAPTURE_XML_FILENAME = "capture.xml"
INVENTORY_JSON_FILENAME = "inventory.json"
DRY_RUN_JSON_FILENAME = "dry-run.json"
_EPHEMERAL_XML_PLACEHOLDER = "<ephemeral>/capture.xml"

_ASCII_INT_RE = re.compile(r"\A[0-9]+\Z")
_SHELL_META_RE = re.compile(r"[;&|`$<>()\r\n\0]")
_FILE_ATTRIBUTE_REPARSE_POINT = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x0400)
_IPV4_MAPPED_V6 = ipaddress.IPv6Network("::ffff:0:0/96")
_IPNet = ipaddress.IPv4Network | ipaddress.IPv6Network


def _validate_int_range(flag: str, low: int, high: int) -> Callable[[str], None]:
    def _check(value: str) -> None:
        if len(value) > MAX_INT_DIGITS or _ASCII_INT_RE.fullmatch(value) is None:
            raise UsageError(
                f"Invalid value for profile flag {flag}: expected integer in [{low}, {high}], got {value!r}."
            )
        try:
            parsed = int(value, 10)
        except ValueError as exc:
            raise UsageError(
                f"Invalid value for profile flag {flag}: expected integer in [{low}, {high}], got {value!r}."
            ) from exc
        if not (low <= parsed <= high):
            raise UsageError(
                f"Value for profile flag {flag} out of range [{low}, {high}]: {parsed}."
            )

    return _check


# Strict flag allowlist for built-in declarative scan profiles.
# Output flags (-o*) and target flags (-iL, --) are intentionally excluded so
# the engine controls evidence output and target scoping exclusively.
ALLOWED_BOOL_FLAGS: frozenset[str] = frozenset(
    {
        "-Pn",
        "-sT",
        "-sV",
        "-n",
        "-T1",
        "-T2",
        "-T3",
        "--open",
        "--reason",
    }
)

ALLOWED_VALUE_FLAGS: dict[str, Callable[[str], None]] = {
    "--top-ports": _validate_int_range("--top-ports", 1, 65535),
    "--max-rate": _validate_int_range("--max-rate", 1, 10000),
    "--max-parallelism": _validate_int_range("--max-parallelism", 1, 256),
    "--version-intensity": _validate_int_range("--version-intensity", 0, 9),
}

# Pinned built-in declarative scan profiles (kept as data, separate from engine).
BUILT_IN_PROFILES: dict[str, dict[str, Any]] = {
    "tcp-discovery": {
        "schema_version": "1",
        "name": "tcp-discovery",
        "description": "Conservative TCP connect discovery across common ports.",
        "pinned_nmap_version": PINNED_NMAP_VERSION,
        "flags": [
            "-Pn",
            "-sT",
            "-T3",
            "--top-ports",
            "1000",
            "--max-rate",
            "100",
            "--max-parallelism",
            "10",
            "--open",
            "--reason",
        ],
    },
    "tcp-sv-basic": {
        "schema_version": "1",
        "name": "tcp-sv-basic",
        "description": "TCP connect scan with bounded service/version detection.",
        "pinned_nmap_version": PINNED_NMAP_VERSION,
        "flags": [
            "-Pn",
            "-sT",
            "-sV",
            "--version-intensity",
            "5",
            "-T3",
            "--top-ports",
            "1000",
            "--max-rate",
            "50",
            "--max-parallelism",
            "5",
            "--open",
            "--reason",
        ],
    },
}


@dataclass(frozen=True)
class Allowlist:
    """Validated authorization allowlist record."""

    targets: tuple[_IPNet, ...]
    purpose: str
    authorization_ref: str
    sha256: str


@dataclass(frozen=True)
class ScanProfile:
    """Validated immutable scan profile with deterministic SHA-256 digest."""

    schema_version: str
    name: str
    description: str
    pinned_nmap_version: str
    flags: tuple[str, ...]
    profile_hash: str


@dataclass(frozen=True)
class CaptureResult:
    """Structured result returned by `run_capture`."""

    mode: str
    payload: bytes
    inventory: dict[str, Any] | None = None
    xml_bytes: bytes | None = None
    xml_path: Path | None = None
    json_path: Path | None = None


def serialize_json_bytes(data: Mapping[str, Any]) -> bytes:
    """Serialize a mapping deterministically as UTF-8 LF JSON bytes."""
    text = json.dumps(
        data,
        indent=2,
        sort_keys=True,
        ensure_ascii=False,
        allow_nan=False,
    )
    return (text + "\n").encode("utf-8")


def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    obj: dict[str, Any] = {}
    for key, value in pairs:
        if key in obj:
            raise UsageError(f"Duplicate key in allowlist JSON: {key!r}")
        obj[key] = value
    return obj


def _reject_json_constant(token: str) -> NoReturn:
    raise UsageError(f"Invalid JSON constant in allowlist: {token}")


def _parse_finite_float(token: str) -> float:
    try:
        value = float(token)
    except ValueError as exc:
        raise UsageError(f"Invalid float in allowlist JSON: {token}") from exc
    if not math.isfinite(value):
        raise UsageError(f"Non-finite float in allowlist JSON: {token}")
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
                raise UsageError(
                    f"Allowlist JSON exceeds maximum nesting depth of {max_depth}."
                )
        elif ch in "}]":
            depth -= 1


def _has_surrogate(text: str) -> bool:
    return any(0xD800 <= ord(ch) <= 0xDFFF for ch in text)


def _reject_surrogates_in_json(obj: Any) -> None:
    stack: list[Any] = [obj]
    while stack:
        current = stack.pop()
        if isinstance(current, str):
            if _has_surrogate(current):
                raise UsageError(
                    "Allowlist JSON contains disallowed lone UTF-16 surrogate character."
                )
        elif isinstance(current, dict):
            for key, value in current.items():
                stack.append(key)
                stack.append(value)
        elif isinstance(current, list):
            stack.extend(current)


def _check_single_reparse_or_symlink(path: Path, *, label: str) -> None:
    """Reject a single path component if it is a symlink, junction, or reparse point."""
    try:
        st = os.lstat(path)
    except FileNotFoundError:
        return
    except OSError as exc:
        raise UsageError(f"Failed to inspect {label} path {path}: {exc}") from exc

    if stat.S_ISLNK(st.st_mode):
        raise UsageError(f"Refusing symlink for {label} path: {path}")
    file_attrs = getattr(st, "st_file_attributes", 0)
    if isinstance(file_attrs, int) and (file_attrs & _FILE_ATTRIBUTE_REPARSE_POINT):
        raise UsageError(f"Refusing reparse point/junction for {label} path: {path}")
    is_junction = getattr(path, "is_junction", None)
    if callable(is_junction):
        try:
            if is_junction():
                raise UsageError(f"Refusing junction for {label} path: {path}")
        except OSError as exc:
            raise UsageError(f"Failed to inspect {label} path {path}: {exc}") from exc


def _reject_reparse_or_symlink(path: Path, *, label: str) -> None:
    """Reject symlinks, NTFS junctions, and reparse points on any path component."""
    base = path if path.is_absolute() else Path.cwd() / path
    parts = base.parts
    if not parts:
        return
    current = Path(parts[0])
    for part in parts[1:]:
        current = current / part
        _check_single_reparse_or_symlink(current, label=label)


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


def _sha256_canonical(obj: Any) -> str:
    try:
        canonical = json.dumps(
            obj,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
            allow_nan=False,
        ).encode("utf-8")
    except (UnicodeEncodeError, ValueError, TypeError) as exc:
        raise UsageError(f"Failed to canonicalize JSON for hashing: {exc}") from exc
    return hashlib.sha256(canonical).hexdigest()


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


def validate_profile_flags(flags: Sequence[str]) -> tuple[str, ...]:
    """Validate declarative profile flags strictly against the engine allowlist."""
    if not flags:
        raise UsageError("Scan profile must specify at least one flag.")

    validated: list[str] = []
    idx = 0
    while idx < len(flags):
        token = flags[idx]
        if not isinstance(token, str) or not token:
            raise UsageError(f"Invalid profile flag token: {token!r}")
        if _SHELL_META_RE.search(token) is not None:
            raise UsageError(f"Disallowed shell metacharacter in flag: {token!r}")
        if token.startswith("-o"):
            raise UsageError(
                f"Output flag {token!r} is forbidden in profiles; output is managed by the engine."
            )
        if token in ALLOWED_BOOL_FLAGS:
            validated.append(token)
            idx += 1
            continue
        if token in ALLOWED_VALUE_FLAGS:
            if idx + 1 >= len(flags):
                raise UsageError(f"Profile flag {token!r} requires a value.")
            value = flags[idx + 1]
            if not isinstance(value, str) or not value:
                raise UsageError(f"Invalid value for profile flag {token!r}: {value!r}")
            if _SHELL_META_RE.search(value) is not None:
                raise UsageError(
                    f"Disallowed shell metacharacter in value for {token!r}: {value!r}"
                )
            ALLOWED_VALUE_FLAGS[token](value)
            validated.extend([token, value])
            idx += 2
            continue
        raise UsageError(f"Unsupported or disallowed profile flag: {token!r}")

    return tuple(validated)


def validate_profile(raw_profile: Mapping[str, Any]) -> ScanProfile:
    """Validate a declarative scan profile mapping and compute its canonical hash."""
    if not isinstance(raw_profile, Mapping):
        raise UsageError("Scan profile must be a mapping.")

    schema_version = raw_profile.get("schema_version")
    if schema_version != "1":
        raise UsageError(
            f"Unsupported profile schema_version: {schema_version!r} (expected '1')."
        )

    name = raw_profile.get("name")
    if not isinstance(name, str) or not name.strip():
        raise UsageError("Scan profile missing non-empty 'name'.")

    description = raw_profile.get("description", "")
    if not isinstance(description, str):
        raise UsageError("Scan profile 'description' must be a string.")

    pinned_nmap_version = raw_profile.get("pinned_nmap_version")
    if not isinstance(pinned_nmap_version, str) or not pinned_nmap_version.strip():
        raise UsageError("Scan profile missing non-empty 'pinned_nmap_version'.")

    raw_flags = raw_profile.get("flags")
    if not isinstance(raw_flags, (list, tuple)):
        raise UsageError("Scan profile 'flags' must be a list of strings.")
    flags = validate_profile_flags(raw_flags)

    canonical_doc = {
        "schema_version": schema_version,
        "name": name,
        "description": description,
        "pinned_nmap_version": pinned_nmap_version,
        "flags": list(flags),
    }
    return ScanProfile(
        schema_version=schema_version,
        name=name,
        description=description,
        pinned_nmap_version=pinned_nmap_version,
        flags=flags,
        profile_hash=_sha256_canonical(canonical_doc),
    )


def load_profile(name: str = DEFAULT_PROFILE_NAME) -> ScanProfile:
    """Load and validate a pinned built-in scan profile by name."""
    raw = BUILT_IN_PROFILES.get(name)
    if raw is None:
        available = ", ".join(sorted(BUILT_IN_PROFILES))
        raise UsageError(
            f"Unknown scan profile {name!r}. Available profiles: {available}."
        )
    return validate_profile(raw)


def load_allowlist(path: Path) -> Allowlist:
    """Load and strictly validate a JSON authorization allowlist file."""
    _reject_reparse_or_symlink(path, label="allowlist")
    if not path.exists():
        raise UsageError(f"Allowlist file not found: {path}")
    if path.is_dir():
        raise UsageError(f"Allowlist path is a directory, expected a file: {path}")
    try:
        raw_text = path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        raise UsageError(f"Failed to read allowlist file {path}: {exc}") from exc

    _check_json_depth(raw_text, max_depth=MAX_JSON_DEPTH)

    try:
        data = json.loads(
            raw_text,
            object_pairs_hook=_reject_duplicate_keys,
            parse_constant=_reject_json_constant,
            parse_float=_parse_finite_float,
        )
    except (json.JSONDecodeError, RecursionError, ValueError) as exc:
        raise UsageError(f"Invalid JSON in allowlist file {path}: {exc}") from exc

    _reject_surrogates_in_json(data)

    if not isinstance(data, dict):
        raise UsageError("Allowlist JSON root must be an object.")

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
    timeout_seconds: int = DEFAULT_CAPTURE_TIMEOUT_SECONDS,
) -> CaptureResult:
    """Execute capture in dry-run, offline fixture replay, or live nmap mode."""
    if dry_run and fixture_xml_path is not None:
        raise UsageError("--dry-run and --fixture-xml are mutually exclusive.")
    if out_dir is not None and out_file is not None:
        raise UsageError("--out-dir and --out are mutually exclusive.")
    if (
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

    profile = load_profile(profile_name)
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
        xml_bytes = _execute_nmap(argv, xml_dest, timeout_seconds=timeout_seconds)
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
        xml_bytes = _execute_nmap(argv, tmp_xml, timeout_seconds=timeout_seconds)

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
