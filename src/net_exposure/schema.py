"""JSON Schema loading and validation helpers."""

from __future__ import annotations

import json
import re
import unicodedata
from datetime import datetime, timezone
from functools import lru_cache
from importlib import resources
from pathlib import Path
from typing import Any

from jsonschema import Draft202012Validator, FormatChecker

from net_exposure.errors import BaselineIntegrityError, NmapParseError

_REPO_SCHEMAS_DIR = Path(__file__).resolve().parents[2] / "schemas"
_STRICT_SHA256_RE = re.compile(r"\A[0-9a-f]{64}\Z")
_STRICT_RFC3339_UTC_RE = re.compile(
    r"\A\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z\Z"
)
_STRICT_EXT_KEY_RE = re.compile(r"\Aext_[a-z0-9]+_[a-z0-9_]+\Z")


def _load_schema_file(filename: str) -> dict[str, Any]:
    """Load a bundled schema file from package resources or repo schemas/."""
    try:
        pkg_file = resources.files("net_exposure").joinpath("schemas", filename)
        if pkg_file.is_file():
            return json.loads(pkg_file.read_text(encoding="utf-8"))
    except (FileNotFoundError, ModuleNotFoundError, OSError):
        pass

    repo_file = _REPO_SCHEMAS_DIR / filename
    if repo_file.is_file():
        return json.loads(repo_file.read_text(encoding="utf-8"))

    raise FileNotFoundError(f"Schema file not found: {filename}")


@lru_cache(maxsize=1)
def load_inventory_schema() -> dict[str, Any]:
    """Load the canonical inventory v1 JSON Schema."""
    return _load_schema_file("inventory-v1.schema.json")


@lru_cache(maxsize=1)
def load_findings_envelope_schema() -> dict[str, Any]:
    """Load the vendored frozen findings envelope v0 JSON Schema."""
    return _load_schema_file("findings-envelope-v0.schema.json")


@lru_cache(maxsize=1)
def load_profile_schema() -> dict[str, Any]:
    """Load the canonical declarative scan profile v1 JSON Schema."""
    return _load_schema_file("profile-v1.schema.json")


@lru_cache(maxsize=1)
def load_baseline_record_schema() -> dict[str, Any]:
    """Load the canonical append-only baseline record v1 JSON Schema."""
    return _load_schema_file("baseline-record-v1.schema.json")


@lru_cache(maxsize=1)
def _inventory_validator() -> Draft202012Validator:
    return Draft202012Validator(load_inventory_schema())


@lru_cache(maxsize=1)
def _profile_validator() -> Draft202012Validator:
    return Draft202012Validator(load_profile_schema())


@lru_cache(maxsize=1)
def _baseline_record_validator() -> Draft202012Validator:
    return Draft202012Validator(load_baseline_record_schema())


def normalize_rfc3339_utc(value: str) -> str:
    """Parse an RFC 3339 timestamp with timezone and return canonical UTC ending in 'Z'."""
    if not isinstance(value, str):
        raise ValueError("Timestamp must be a string")
    if value != value.strip() or any(ord(ch) < 32 or ord(ch) == 127 for ch in value):
        raise ValueError(
            f"Timestamp must not contain surrounding whitespace or control characters: {value!r}"
        )
    if not value or ("T" not in value and "t" not in value):
        raise ValueError(f"Invalid RFC 3339 timestamp: {value!r}")

    iso_candidate = value[:-1] + "+00:00" if value.endswith(("Z", "z")) else value
    parsed = datetime.fromisoformat(iso_candidate)
    if parsed.tzinfo is None:
        raise ValueError(f"Timestamp must include a timezone designator: {value!r}")

    try:
        utc_dt = parsed.astimezone(timezone.utc)
    except OverflowError as exc:
        raise ValueError(f"Timestamp overflows UTC datetime range: {value!r}") from exc
    if utc_dt.microsecond:
        frac = f"{utc_dt.microsecond:06d}".rstrip("0")
        return utc_dt.strftime("%Y-%m-%dT%H:%M:%S") + f".{frac}Z"
    return utc_dt.strftime("%Y-%m-%dT%H:%M:%SZ")


def _build_format_checker() -> FormatChecker:
    checker = FormatChecker()

    @checker.checks("date-time", ValueError)
    def _check_datetime(value: object) -> bool:
        if not isinstance(value, str):
            return True
        normalize_rfc3339_utc(value)
        return True

    return checker


@lru_cache(maxsize=1)
def _findings_envelope_validator() -> Draft202012Validator:
    return Draft202012Validator(
        load_findings_envelope_schema(),
        format_checker=_build_format_checker(),
    )


def _validate_strict_sha256_fields(inventory: dict[str, Any]) -> None:
    """Enforce strict \\A[0-9a-f]{64}\\Z (no trailing newline) beyond ECMA-262 `$`."""
    profile_hash = inventory.get("scan_metadata", {}).get("profile_hash")
    if (
        isinstance(profile_hash, str)
        and _STRICT_SHA256_RE.fullmatch(profile_hash) is None
    ):
        raise NmapParseError(
            "Inventory failed schema v1 validation at scan_metadata.profile_hash: "
            "must be a 64-character lowercase hex SHA-256 digest without trailing whitespace."
        )

    for h_idx, host in enumerate(inventory.get("hosts", [])):
        for s_idx, script in enumerate(host.get("host_scripts", [])):
            digest = script.get("sha256")
            if isinstance(digest, str) and _STRICT_SHA256_RE.fullmatch(digest) is None:
                raise NmapParseError(
                    f"Inventory failed schema v1 validation at hosts.{h_idx}.host_scripts.{s_idx}.sha256: "
                    "must be a 64-character lowercase hex SHA-256 digest without trailing whitespace."
                )
        for p_idx, port in enumerate(host.get("ports", [])):
            for s_idx, script in enumerate(port.get("scripts", [])):
                digest = script.get("sha256")
                if (
                    isinstance(digest, str)
                    and _STRICT_SHA256_RE.fullmatch(digest) is None
                ):
                    raise NmapParseError(
                        f"Inventory failed schema v1 validation at hosts.{h_idx}.ports.{p_idx}.scripts.{s_idx}.sha256: "
                        "must be a 64-character lowercase hex SHA-256 digest without trailing whitespace."
                    )


def validate_inventory(inventory: dict[str, Any]) -> None:
    """Validate an inventory mapping against inventory-v1.schema.json.

    Raises:
        NmapParseError: If validation fails.
    """
    errors = sorted(
        _inventory_validator().iter_errors(inventory),
        key=lambda e: (list(e.absolute_path), e.message),
    )
    if errors:
        first = errors[0]
        location = ".".join(str(p) for p in first.absolute_path) or "<root>"
        raise NmapParseError(
            f"Inventory failed schema v1 validation at {location}: {first.message}"
        )
    _validate_strict_sha256_fields(inventory)


def validate_findings_envelope(envelope: dict[str, Any]) -> None:
    """Validate a findings envelope mapping against findings-envelope-v0.schema.json.

    Enforces strict ``\\A...\\Z`` regex checks on hex digests, RFC 3339 UTC timestamps,
    and ``ext_<tool>_*`` extension keys beyond ECMA-262 ``$`` semantics.

    Raises:
        NmapParseError: If validation fails.
    """
    errors = sorted(
        _findings_envelope_validator().iter_errors(envelope),
        key=lambda e: (list(e.absolute_path), e.message),
    )
    if errors:
        first = errors[0]
        location = ".".join(str(p) for p in first.absolute_path) or "<root>"
        raise NmapParseError(
            f"Findings envelope failed schema v0 validation at {location}: {first.message}"
        )

    if isinstance(envelope, dict):
        for key in envelope:
            if (
                isinstance(key, str)
                and key.startswith("ext_")
                and _STRICT_EXT_KEY_RE.fullmatch(key) is None
            ):
                raise NmapParseError(
                    f"Findings envelope failed schema v0 validation at {key!r}: "
                    f"extension key must match {_STRICT_EXT_KEY_RE.pattern}."
                )

    for idx, finding in enumerate(envelope.get("findings", [])):
        if not isinstance(finding, dict):
            continue
        for key in finding:
            if (
                isinstance(key, str)
                and key.startswith("ext_")
                and _STRICT_EXT_KEY_RE.fullmatch(key) is None
            ):
                raise NmapParseError(
                    f"Findings envelope failed schema v0 validation at findings.{idx}.{key!r}: "
                    f"extension key must match {_STRICT_EXT_KEY_RE.pattern}."
                )
        for hex_field in ("finding_id", "evidence_hash"):
            hex_val = finding.get(hex_field)
            if (
                isinstance(hex_val, str)
                and _STRICT_SHA256_RE.fullmatch(hex_val) is None
            ):
                raise NmapParseError(
                    f"Findings envelope failed schema v0 validation at findings.{idx}.{hex_field}: "
                    "must be a 64-character lowercase hex SHA-256 digest without trailing whitespace."
                )
        timestamps = finding.get("timestamps")
        if isinstance(timestamps, dict):
            for ts_field in ("scan_time", "ingested_at"):
                ts_val = timestamps.get(ts_field)
                if (
                    isinstance(ts_val, str)
                    and _STRICT_RFC3339_UTC_RE.fullmatch(ts_val) is None
                ):
                    raise NmapParseError(
                        f"Findings envelope failed schema v0 validation at findings.{idx}.timestamps.{ts_field}: "
                        "must be RFC 3339 UTC without trailing whitespace."
                    )
        loc = finding.get("location")
        if isinstance(loc, dict):
            start_line = loc.get("start_line")
            end_line = loc.get("end_line")
            if (
                isinstance(start_line, int)
                and not isinstance(start_line, bool)
                and isinstance(end_line, int)
                and not isinstance(end_line, bool)
                and end_line < start_line
            ):
                raise NmapParseError(
                    f"Findings envelope failed schema v0 validation at findings.{idx}.location.end_line: "
                    f"end_line ({end_line}) must be >= start_line ({start_line})."
                )


def validate_baseline_record(record: dict[str, Any]) -> None:
    """Validate a baseline store record against baseline-record-v1.schema.json.

    Enforces strict ``\\A[0-9a-f]{64}\\Z`` hash formats, sequence/prev_record_hash
    genesis invariants, and rejects disallowed Unicode control/format/surrogate
    and line-separator characters in ``nmap_version``.

    Raises:
        BaselineIntegrityError: If validation fails.
    """
    errors = sorted(
        _baseline_record_validator().iter_errors(record),
        key=lambda e: (list(e.absolute_path), e.message),
    )
    if errors:
        first = errors[0]
        location = ".".join(str(p) for p in first.absolute_path) or "<root>"
        raise BaselineIntegrityError(
            f"Baseline record failed schema v1 validation at {location}: {first.message}"
        )

    seq = record["sequence"]
    if isinstance(seq, bool) or not isinstance(seq, int) or seq < 0:
        raise BaselineIntegrityError(
            f"Baseline record sequence must be a non-negative integer, got {seq!r}."
        )

    prev_hash = record["prev_record_hash"]
    if seq == 0 and prev_hash is not None:
        raise BaselineIntegrityError(
            "Genesis baseline record (sequence=0) must have prev_record_hash=null."
        )
    if seq > 0 and prev_hash is None:
        raise BaselineIntegrityError(
            f"Non-genesis baseline record (sequence={seq}) must specify prev_record_hash."
        )

    for hash_field in (
        "prev_record_hash",
        "inventory_sha256",
        "profile_hash",
        "authorization_record_hash",
        "record_hash",
    ):
        val = record[hash_field]
        if val is None:
            continue
        if not isinstance(val, str) or _STRICT_SHA256_RE.fullmatch(val) is None:
            raise BaselineIntegrityError(
                f"Baseline record field '{hash_field}' must match \\A[0-9a-f]{{64}}\\Z."
            )

    nmap_version = record["nmap_version"]
    if not isinstance(nmap_version, str):
        raise BaselineIntegrityError("Baseline record 'nmap_version' must be a string.")
    if any(
        unicodedata.category(ch) in ("Cc", "Cf", "Cs") or ch in ("\u2028", "\u2029")
        for ch in nmap_version
    ):
        raise BaselineIntegrityError(
            "Baseline record 'nmap_version' contains disallowed control/format/surrogate characters."
        )
    if not nmap_version.strip() or nmap_version != nmap_version.strip():
        raise BaselineIntegrityError(
            "Baseline record 'nmap_version' must be non-empty without surrounding whitespace."
        )
