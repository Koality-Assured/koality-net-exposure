"""Declarative scan profile configs, supported-flag matrix, and strict validator."""

from __future__ import annotations

import hashlib
import json
import math
import os
import re
import stat
import unicodedata
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from importlib import resources
from pathlib import Path
from typing import Any, NoReturn

from net_exposure.errors import UsageError
from net_exposure.schema import _profile_validator

PROFILE_SCHEMA_VERSION = "1"
DEFAULT_PROFILE_NAME = "tcp-discovery"
DEFAULT_CAPTURE_TIMEOUT_SECONDS = 300
MIN_TIMEOUT_SECONDS = 1
MAX_TIMEOUT_SECONDS = 3600
MAX_RATE_LIMIT = 10000
MAX_PARALLELISM_LIMIT = 256
MAX_JSON_DEPTH = 64
MAX_INT_DIGITS = 64
MAX_JSON_FILE_BYTES = 1024 * 1024
MAX_PROFILE_FILE_BYTES = 256 * 1024
PINNED_NMAP_VERSION = "7.993"
SUPPORTED_NMAP_VERSIONS: frozenset[str] = frozenset({PINNED_NMAP_VERSION})

BUILT_IN_PROFILE_NAMES: tuple[str, ...] = (
    "tcp-discovery",
    "tcp-sv-basic",
    "tcp-sv-full",
)

_REPO_PROFILES_DIR = Path(__file__).resolve().parents[2] / "profiles"

_ASCII_INT_RE = re.compile(r"\A[0-9]+\Z")
_ASCII_CANONICAL_INT_RE = re.compile(r"\A(?:0|[1-9][0-9]*)\Z")
_PROFILE_NAME_RE = re.compile(r"\A[a-z0-9][a-z0-9._-]{0,63}\Z")
_NMAP_VERSION_RE = re.compile(r"\A[0-9]+(?:\.[0-9]+){1,2}\Z")
_SCRIPT_NAME_RE = re.compile(r"\A[a-z0-9][a-z0-9_-]{0,63}\Z")
_SHELL_META_RE = re.compile(r"[;&|`$<>()\r\n\0]")
_FILE_ATTRIBUTE_REPARSE_POINT = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x0400)


def _has_control_chars(text: str) -> bool:
    return any(
        unicodedata.category(ch) in ("Cc", "Cf", "Cs") or ch in ("\u2028", "\u2029")
        for ch in text
    )


def _has_surrogate(text: str) -> bool:
    return any(0xD800 <= ord(ch) <= 0xDFFF for ch in text)


def serialize_json_bytes(data: Any) -> bytes:
    """Serialize JSON data deterministically as UTF-8 LF bytes."""
    text = json.dumps(
        data,
        indent=2,
        sort_keys=True,
        ensure_ascii=False,
        allow_nan=False,
    )
    return (text + "\n").encode("utf-8")


def _reject_duplicate_keys(
    pairs: list[tuple[str, Any]], *, label: str = "JSON"
) -> dict[str, Any]:
    obj: dict[str, Any] = {}
    for key, value in pairs:
        if key in obj:
            raise UsageError(f"Duplicate key in {label} JSON: {key!r}")
        obj[key] = value
    return obj


def _reject_json_constant(token: str, *, label: str = "JSON") -> NoReturn:
    raise UsageError(f"Invalid JSON constant in {label}: {token}")


def _parse_finite_float(token: str, *, label: str = "JSON") -> float:
    try:
        value = float(token)
    except ValueError as exc:
        raise UsageError(f"Invalid float in {label} JSON: {token}") from exc
    if not math.isfinite(value):
        raise UsageError(f"Non-finite float in {label} JSON: {token}")
    return value


def _parse_bounded_int(token: str, *, label: str = "JSON") -> int:
    stripped = token.lstrip("-")
    if len(stripped) > MAX_INT_DIGITS or _ASCII_INT_RE.fullmatch(stripped) is None:
        raise UsageError(
            f"Integer in {label} JSON exceeds maximum allowed digits ({MAX_INT_DIGITS}) or is invalid."
        )
    try:
        return int(token, 10)
    except ValueError as exc:
        raise UsageError(f"Invalid integer in {label} JSON.") from exc


def _check_json_depth(
    raw_text: str, *, max_depth: int = MAX_JSON_DEPTH, label: str = "JSON"
) -> None:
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
                    f"{label.capitalize()} JSON exceeds maximum nesting depth of {max_depth}."
                )
        elif ch in "}]":
            depth -= 1
            if depth < 0:
                raise UsageError(f"Unmatched closing bracket in {label} JSON.")


def _reject_surrogates_in_json(obj: Any, *, label: str = "JSON") -> None:
    stack: list[Any] = [obj]
    while stack:
        current = stack.pop()
        if isinstance(current, str):
            if _has_surrogate(current):
                raise UsageError(
                    f"{label.capitalize()} JSON contains disallowed lone UTF-16 surrogate character."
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


def _walk_reparse_prefixes(base: Path, *, label: str) -> None:
    parts = base.parts
    if not parts:
        return
    current = Path(parts[0])
    for part in parts[1:]:
        current = current / part
        _check_single_reparse_or_symlink(current, label=label)


def _reject_reparse_or_symlink(path: Path, *, label: str) -> None:
    """Reject symlinks, NTFS junctions, and reparse points on any path component.

    Walks both the raw (non-collapsed) path and its ``os.path.normpath``-collapsed
    form so both ``junc_dir\\..\\outside`` and ``no_such_dir\\..\\junc_dir\\file``
    are blocked on Windows and POSIX.
    """
    if path.is_absolute():
        base = path
    elif path.drive and not path.root:
        # Resolve Windows drive-relative paths (e.g. D:sub\profile.json) against
        # that drive's current directory without collapsing `..` components.
        drive_cwd = Path(os.path.abspath(f"{path.drive}."))
        rel_parts = path.parts[1:] if path.parts else ()
        base = drive_cwd.joinpath(*rel_parts)
    else:
        base = Path.cwd().joinpath(*path.parts)
    _walk_reparse_prefixes(base, label=label)
    collapsed = Path(os.path.normpath(str(base)))
    if collapsed != base:
        _walk_reparse_prefixes(collapsed, label=label)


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


def _parse_strict_json_object_text(
    raw_text: str, *, label: str, source: str
) -> dict[str, Any]:
    _check_json_depth(raw_text, max_depth=MAX_JSON_DEPTH, label=label)

    try:
        data = json.loads(
            raw_text,
            object_pairs_hook=lambda pairs: _reject_duplicate_keys(pairs, label=label),
            parse_constant=lambda tok: _reject_json_constant(tok, label=label),
            parse_float=lambda tok: _parse_finite_float(tok, label=label),
            parse_int=lambda tok: _parse_bounded_int(tok, label=label),
        )
    except (json.JSONDecodeError, RecursionError, ValueError) as exc:
        raise UsageError(f"Invalid JSON in {label} file {source}: {exc}") from exc

    _reject_surrogates_in_json(data, label=label)

    if not isinstance(data, dict):
        raise UsageError(f"{label.capitalize()} JSON root must be an object.")
    return data


def _read_regular_file_bounded(
    path: Path,
    *,
    label: str,
    max_bytes: int,
    require_single_link: bool = False,
    error_cls: type[Exception] = UsageError,
) -> bytes:
    """Open a regular file without following symlinks, verifying inode and size cap."""
    try:
        lstat_res = os.lstat(path)
    except FileNotFoundError as exc:
        raise error_cls(f"{label.capitalize()} file not found: {path}") from exc
    except OSError as exc:
        raise error_cls(f"Failed to inspect {label} file {path}: {exc}") from exc

    if stat.S_ISLNK(lstat_res.st_mode):
        raise error_cls(f"Refusing symlink for {label} path: {path}")
    file_attrs = getattr(lstat_res, "st_file_attributes", 0)
    if isinstance(file_attrs, int) and (file_attrs & _FILE_ATTRIBUTE_REPARSE_POINT):
        raise error_cls(f"Refusing reparse point/junction for {label} path: {path}")
    if stat.S_ISDIR(lstat_res.st_mode):
        raise error_cls(
            f"{label.capitalize()} path is a directory, expected a file: {path}"
        )
    if not stat.S_ISREG(lstat_res.st_mode):
        raise error_cls(f"{label.capitalize()} path is not a regular file: {path}")
    if require_single_link and lstat_res.st_nlink != 1:
        raise error_cls(
            f"Refusing hardlinked file (st_nlink={lstat_res.st_nlink}) for {label} path: {path}"
        )
    if lstat_res.st_size > max_bytes:
        raise error_cls(
            f"{label.capitalize()} file exceeds maximum allowed size ({max_bytes} bytes): {path}"
        )

    open_flags = (
        os.O_RDONLY
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_NONBLOCK", 0)
        | getattr(os, "O_BINARY", 0)
    )
    try:
        fd = os.open(path, open_flags)
    except OSError as exc:
        raise error_cls(f"Failed to open {label} file {path}: {exc}") from exc

    try:
        fstat_res = os.fstat(fd)
        if not stat.S_ISREG(fstat_res.st_mode):
            raise error_cls(f"{label.capitalize()} path is not a regular file: {path}")
        if (fstat_res.st_dev, fstat_res.st_ino) != (
            lstat_res.st_dev,
            lstat_res.st_ino,
        ):
            raise error_cls(
                f"{label.capitalize()} file changed while opening (possible TOCTOU swap): {path}"
            )
        if require_single_link and fstat_res.st_nlink != 1:
            raise error_cls(
                f"Refusing hardlinked file (st_nlink={fstat_res.st_nlink}) for {label} path: {path}"
            )
        if fstat_res.st_size > max_bytes:
            raise error_cls(
                f"{label.capitalize()} file exceeds maximum allowed size ({max_bytes} bytes): {path}"
            )

        chunks: list[bytes] = []
        total = 0
        limit = max_bytes + 1
        while total < limit:
            chunk = os.read(fd, min(65536, limit - total))
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
            if total > max_bytes:
                raise error_cls(
                    f"{label.capitalize()} file exceeds maximum allowed size ({max_bytes} bytes): {path}"
                )
        return b"".join(chunks)
    except OSError as exc:
        raise error_cls(f"Failed to read {label} file {path}: {exc}") from exc
    finally:
        os.close(fd)


def load_strict_json_object(
    path: Path, *, label: str, max_bytes: int = MAX_JSON_FILE_BYTES
) -> dict[str, Any]:
    """Read and strictly parse a JSON object file with symlink/TOCTOU/size/depth/surrogate/int guards."""
    _reject_reparse_or_symlink(path, label=label)
    raw_bytes = _read_regular_file_bounded(path, label=label, max_bytes=max_bytes)
    try:
        raw_text = raw_bytes.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise UsageError(f"Failed to read {label} file {path}: {exc}") from exc
    return _parse_strict_json_object_text(raw_text, label=label, source=str(path))


def _validate_int_range(flag: str, low: int, high: int) -> Callable[[str], int]:
    def _check(value: str) -> int:
        if (
            len(value) > MAX_INT_DIGITS
            or _ASCII_CANONICAL_INT_RE.fullmatch(value) is None
        ):
            raise UsageError(
                f"Invalid value for profile flag {flag}: expected canonical ASCII integer in [{low}, {high}], got {value!r}."
            )
        try:
            parsed = int(value, 10)
        except ValueError as exc:
            raise UsageError(
                f"Invalid value for profile flag {flag}: expected canonical ASCII integer in [{low}, {high}], got {value!r}."
            ) from exc
        if not (low <= parsed <= high):
            raise UsageError(
                f"Value for profile flag {flag} out of range [{low}, {high}]: {parsed}."
            )
        return parsed

    return _check


def _validate_strict_int(value: Any, *, field_name: str, low: int, high: int) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise UsageError(
            f"Scan profile field '{field_name}' must be an integer in [{low}, {high}], got {value!r}."
        )
    if len(str(abs(value))) > MAX_INT_DIGITS or not (low <= value <= high):
        raise UsageError(
            f"Scan profile field '{field_name}' out of range [{low}, {high}]: {value!r}."
        )
    return value


# Engine-side supported-flag matrix for declarative scan profiles.
# Safe, read-only, deterministic TCP flags only. Output redirection (-o*),
# script execution/args (--script*), target selection (-iL, -iR, --exclude*),
# IPv6 selection (-6, managed by engine), and UDP (-sU, deferred post-v1) are
# intentionally excluded.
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

ALLOWED_VALUE_FLAGS: dict[str, Callable[[str], int]] = {
    "--top-ports": _validate_int_range("--top-ports", 1, 65535),
    "--max-rate": _validate_int_range("--max-rate", 1, MAX_RATE_LIMIT),
    "--min-parallelism": _validate_int_range(
        "--min-parallelism", 1, MAX_PARALLELISM_LIMIT
    ),
    "--max-parallelism": _validate_int_range(
        "--max-parallelism", 1, MAX_PARALLELISM_LIMIT
    ),
    "--version-intensity": _validate_int_range("--version-intensity", 0, 9),
}

# Safe, read-only, deterministic NSE scripts permitted in profile `scripts`.
ALLOWED_SCRIPTS: frozenset[str] = frozenset(
    {
        "banner",
        "clock-skew",
        "http-headers",
        "http-server-header",
        "http-title",
        "ssh-hostkey",
        "ssh2-enum-algos",
        "ssl-cert",
        "ssl-enum-ciphers",
    }
)

_TIMING_FLAGS: frozenset[str] = frozenset({"-T1", "-T2", "-T3"})
_FORBIDDEN_OUTPUT_FLAGS: frozenset[str] = frozenset(
    {"--stylesheet", "--webxml", "--no-stylesheet", "--append-output"}
)
_FORBIDDEN_TARGET_FLAGS: frozenset[str] = frozenset(
    {"-iL", "-iR", "--exclude", "--excludefile", "--"}
)
_PACING_FLAG_TO_FIELD: dict[str, str] = {
    "--max-rate": "max_rate",
    "--min-parallelism": "min_parallelism",
    "--max-parallelism": "max_parallelism",
}


@dataclass(frozen=True)
class PacingSettings:
    """Validated rate and parallelism bounds for a scan profile."""

    max_rate: int
    max_parallelism: int
    min_parallelism: int | None = None

    def to_dict(self) -> dict[str, int]:
        data: dict[str, int] = {
            "max_rate": self.max_rate,
            "max_parallelism": self.max_parallelism,
        }
        if self.min_parallelism is not None:
            data["min_parallelism"] = self.min_parallelism
        return data


@dataclass(frozen=True)
class ScanProfile:
    """Validated immutable scan profile with deterministic SHA-256 digest."""

    schema_version: str
    name: str
    description: str
    nmap_version: str
    flags: tuple[str, ...]
    scripts: tuple[str, ...]
    timeout_seconds: int
    pacing: PacingSettings
    profile_hash: str

    @property
    def pinned_nmap_version(self) -> str:
        """Backward-compatible alias matching Slice 2 dry-run/capture contracts."""
        return self.nmap_version


def _check_forbidden_flag_token(token: str) -> None:
    if token.startswith("-o") or token in _FORBIDDEN_OUTPUT_FLAGS:
        raise UsageError(
            f"Output flag {token!r} is forbidden in profiles; output is managed by the engine."
        )
    if (
        token == "--script"
        or token.startswith("--script=")
        or token.startswith("--script-")
    ):
        raise UsageError(
            f"Unsupported or disallowed profile flag {token!r}: script selection is permitted "
            "only via the validated 'scripts' list, and --script-args is forbidden."
        )
    if (
        token in _FORBIDDEN_TARGET_FLAGS
        or token.startswith("-iL")
        or token.startswith("-iR")
        or token.startswith("--exclude=")
        or token.startswith("--excludefile=")
    ):
        raise UsageError(
            f"Target specification flag {token!r} is forbidden in profiles; "
            "targets are controlled exclusively by --target and --allowlist."
        )
    if token == "-sU" or token.startswith("-sU"):
        raise UsageError(
            f"Unsupported profile flag {token!r}: UDP scanning (udp-top) is deferred post-v1."
        )


def validate_profile_flags(flags: Sequence[str]) -> tuple[str, ...]:
    """Validate declarative profile flags strictly against the engine allowlist."""
    if not isinstance(flags, (list, tuple)) or not flags:
        raise UsageError("Scan profile must specify at least one flag.")

    validated: list[str] = []
    seen_flags: set[str] = set()
    parsed_values: dict[str, int] = {}
    timing_seen: str | None = None

    idx = 0
    while idx < len(flags):
        token = flags[idx]
        if not isinstance(token, str) or not token:
            raise UsageError(f"Invalid profile flag token: {token!r}")
        if _has_surrogate(token):
            raise UsageError(f"Disallowed UTF-16 surrogate in profile flag: {token!r}")
        if _has_control_chars(token) or _SHELL_META_RE.search(token) is not None:
            raise UsageError(f"Disallowed shell metacharacter in flag: {token!r}")
        _check_forbidden_flag_token(token)

        if token in ALLOWED_BOOL_FLAGS:
            if token in seen_flags:
                raise UsageError(f"Duplicate profile flag: {token!r}")
            if token in _TIMING_FLAGS:
                if timing_seen is not None:
                    raise UsageError(
                        f"Conflicting timing template flags: {timing_seen!r} and {token!r}."
                    )
                timing_seen = token
            seen_flags.add(token)
            validated.append(token)
            idx += 1
            continue

        if token in ALLOWED_VALUE_FLAGS:
            if token in seen_flags:
                raise UsageError(f"Duplicate profile flag: {token!r}")
            if idx + 1 >= len(flags):
                raise UsageError(f"Profile flag {token!r} requires a value.")
            value = flags[idx + 1]
            if not isinstance(value, str) or not value:
                raise UsageError(f"Invalid value for profile flag {token!r}: {value!r}")
            if _has_surrogate(value):
                raise UsageError(
                    f"Disallowed UTF-16 surrogate in value for {token!r}: {value!r}"
                )
            if _has_control_chars(value) or _SHELL_META_RE.search(value) is not None:
                raise UsageError(
                    f"Disallowed shell metacharacter in value for {token!r}: {value!r}"
                )
            parsed_values[token] = ALLOWED_VALUE_FLAGS[token](value)
            seen_flags.add(token)
            validated.extend([token, value])
            idx += 2
            continue

        raise UsageError(f"Unsupported or disallowed profile flag: {token!r}")

    if "--version-intensity" in seen_flags and "-sV" not in seen_flags:
        raise UsageError(
            "Profile flag '--version-intensity' requires '-sV' to be enabled."
        )
    if (
        "--min-parallelism" in parsed_values
        and "--max-parallelism" in parsed_values
        and parsed_values["--min-parallelism"] > parsed_values["--max-parallelism"]
    ):
        raise UsageError(
            f"Profile '--min-parallelism' ({parsed_values['--min-parallelism']}) "
            f"must not exceed '--max-parallelism' ({parsed_values['--max-parallelism']})."
        )

    return tuple(validated)


def validate_profile_scripts(scripts: Sequence[str]) -> tuple[str, ...]:
    """Validate declarative NSE script allowlist entries and return sorted tuple."""
    if not isinstance(scripts, (list, tuple)):
        raise UsageError("Scan profile 'scripts' must be a list of strings.")

    seen: set[str] = set()
    for item in scripts:
        if not isinstance(item, str) or not item:
            raise UsageError(f"Invalid script entry in profile: {item!r}")
        if _has_surrogate(item) or _has_control_chars(item):
            raise UsageError(f"Script entry contains disallowed character: {item!r}")
        if _SCRIPT_NAME_RE.fullmatch(item) is None:
            raise UsageError(
                f"Invalid NSE script name {item!r}: expected lowercase ASCII identifier."
            )
        if item in seen:
            raise UsageError(f"Duplicate NSE script in profile: {item!r}")
        if item not in ALLOWED_SCRIPTS:
            allowed = ", ".join(sorted(ALLOWED_SCRIPTS))
            raise UsageError(
                f"Unsupported or disallowed NSE script {item!r}. Allowed scripts: {allowed}."
            )
        seen.add(item)

    return tuple(sorted(seen))


def validate_pacing(raw_pacing: Any) -> PacingSettings:
    """Validate scan profile pacing bounds strictly."""
    if not isinstance(raw_pacing, dict):
        raise UsageError("Scan profile 'pacing' must be an object.")

    allowed_keys = {"max_rate", "min_parallelism", "max_parallelism"}
    unknown = set(raw_pacing) - allowed_keys
    if unknown:
        unknown_list = ", ".join(sorted(repr(k) for k in unknown))
        raise UsageError(f"Unknown field(s) in profile 'pacing': {unknown_list}.")

    if "max_rate" not in raw_pacing:
        raise UsageError("Scan profile 'pacing' missing required field 'max_rate'.")
    if "max_parallelism" not in raw_pacing:
        raise UsageError(
            "Scan profile 'pacing' missing required field 'max_parallelism'."
        )

    max_rate = _validate_strict_int(
        raw_pacing["max_rate"],
        field_name="pacing.max_rate",
        low=1,
        high=MAX_RATE_LIMIT,
    )
    max_parallelism = _validate_strict_int(
        raw_pacing["max_parallelism"],
        field_name="pacing.max_parallelism",
        low=1,
        high=MAX_PARALLELISM_LIMIT,
    )
    min_parallelism: int | None = None
    if "min_parallelism" in raw_pacing:
        min_parallelism = _validate_strict_int(
            raw_pacing["min_parallelism"],
            field_name="pacing.min_parallelism",
            low=1,
            high=MAX_PARALLELISM_LIMIT,
        )
        if min_parallelism > max_parallelism:
            raise UsageError(
                f"Scan profile 'pacing.min_parallelism' ({min_parallelism}) must not exceed "
                f"'pacing.max_parallelism' ({max_parallelism})."
            )

    return PacingSettings(
        max_rate=max_rate,
        max_parallelism=max_parallelism,
        min_parallelism=min_parallelism,
    )


def _check_pacing_flag_consistency(
    flags: tuple[str, ...], pacing: PacingSettings
) -> None:
    pacing_dict = pacing.to_dict()
    idx = 0
    while idx < len(flags):
        token = flags[idx]
        if token in _PACING_FLAG_TO_FIELD:
            field_name = _PACING_FLAG_TO_FIELD[token]
            flag_val = int(flags[idx + 1], 10)
            expected = pacing_dict.get(field_name)
            if expected is None:
                raise UsageError(
                    f"Profile flag {token!r} ({flag_val}) is set but 'pacing.{field_name}' is missing."
                )
            if flag_val != expected:
                raise UsageError(
                    f"Profile flag {token!r} ({flag_val}) does not match 'pacing.{field_name}' ({expected})."
                )
            idx += 2
            continue
        if token in ALLOWED_VALUE_FLAGS:
            idx += 2
            continue
        idx += 1


def _validate_text_field(
    value: Any, *, field_name: str, allow_empty: bool = False
) -> str:
    if not isinstance(value, str):
        raise UsageError(f"Scan profile field '{field_name}' must be a string.")
    if _has_surrogate(value):
        raise UsageError(
            f"Scan profile field '{field_name}' contains disallowed UTF-16 surrogate."
        )
    if _has_control_chars(value):
        raise UsageError(
            f"Scan profile field '{field_name}' must not contain control characters."
        )
    if not allow_empty and not value.strip():
        raise UsageError(f"Scan profile missing non-empty '{field_name}'.")
    return value


def _check_no_surrogates_or_nonfinite(obj: Any) -> None:
    stack: list[Any] = [obj]
    while stack:
        current = stack.pop()
        if isinstance(current, str):
            if _has_surrogate(current):
                raise UsageError(
                    "Scan profile contains disallowed lone UTF-16 surrogate character."
                )
        elif isinstance(current, float):
            if not math.isfinite(current):
                raise UsageError(
                    f"Scan profile contains non-finite float value: {current!r}."
                )
        elif isinstance(current, Mapping):
            for key, value in current.items():
                stack.append(key)
                stack.append(value)
        elif isinstance(current, (list, tuple)):
            stack.extend(current)


def validate_profile(raw_profile: Mapping[str, Any]) -> ScanProfile:
    """Validate a declarative scan profile mapping and compute its canonical hash."""
    if not isinstance(raw_profile, Mapping):
        raise UsageError("Scan profile must be a mapping.")

    _check_no_surrogates_or_nonfinite(raw_profile)

    if "schema_version" not in raw_profile:
        raise UsageError("Scan profile missing required 'schema_version'.")
    schema_version = raw_profile.get("schema_version")
    if schema_version != PROFILE_SCHEMA_VERSION:
        raise UsageError(
            f"Unsupported profile schema_version: {schema_version!r} "
            f"(expected {PROFILE_SCHEMA_VERSION!r})."
        )

    if "nmap_version" not in raw_profile:
        raise UsageError("Scan profile missing required 'nmap_version'.")
    nmap_version = _validate_text_field(
        raw_profile.get("nmap_version"), field_name="nmap_version"
    )
    if _NMAP_VERSION_RE.fullmatch(nmap_version) is None:
        raise UsageError(
            f"Invalid profile 'nmap_version': {nmap_version!r} (expected ASCII version like '7.993')."
        )
    if nmap_version not in SUPPORTED_NMAP_VERSIONS:
        supported = ", ".join(sorted(SUPPORTED_NMAP_VERSIONS))
        raise UsageError(
            f"Unsupported nmap_version {nmap_version!r}. Supported versions: {supported}."
        )

    name = _validate_text_field(raw_profile.get("name"), field_name="name")
    if _PROFILE_NAME_RE.fullmatch(name) is None:
        raise UsageError(
            f"Invalid profile 'name': {name!r} (expected lowercase ASCII identifier)."
        )

    description = _validate_text_field(
        raw_profile.get("description", ""),
        field_name="description",
        allow_empty=True,
    )

    if "timeout_seconds" not in raw_profile:
        raise UsageError("Scan profile missing required 'timeout_seconds'.")
    timeout_seconds = _validate_strict_int(
        raw_profile.get("timeout_seconds"),
        field_name="timeout_seconds",
        low=MIN_TIMEOUT_SECONDS,
        high=MAX_TIMEOUT_SECONDS,
    )

    if "pacing" not in raw_profile:
        raise UsageError("Scan profile missing required 'pacing'.")
    pacing = validate_pacing(raw_profile.get("pacing"))

    if "scripts" not in raw_profile:
        raise UsageError("Scan profile missing required 'scripts'.")
    scripts = validate_profile_scripts(raw_profile.get("scripts"))

    if "flags" not in raw_profile:
        raise UsageError("Scan profile missing required 'flags'.")
    flags = validate_profile_flags(raw_profile.get("flags"))

    _check_pacing_flag_consistency(flags, pacing)

    # Validate full document against JSON Schema Draft 2020-12 as well.
    errors = sorted(
        _profile_validator().iter_errors(dict(raw_profile)),
        key=lambda e: (list(e.absolute_path), e.message),
    )
    if errors:
        first = errors[0]
        location = ".".join(str(p) for p in first.absolute_path) or "<root>"
        raise UsageError(
            f"Scan profile failed schema v1 validation at {location}: {first.message}"
        )

    canonical_doc: dict[str, Any] = {
        "schema_version": schema_version,
        "name": name,
        "description": description,
        "nmap_version": nmap_version,
        "flags": list(flags),
        "scripts": list(scripts),
        "timeout_seconds": timeout_seconds,
        "pacing": pacing.to_dict(),
    }
    return ScanProfile(
        schema_version=schema_version,
        name=name,
        description=description,
        nmap_version=nmap_version,
        flags=flags,
        scripts=scripts,
        timeout_seconds=timeout_seconds,
        pacing=pacing,
        profile_hash=_sha256_canonical(canonical_doc),
    )


def profile_to_dict(profile: ScanProfile) -> dict[str, Any]:
    """Convert a validated ScanProfile into its canonical JSON-serializable dict."""
    return {
        "schema_version": profile.schema_version,
        "name": profile.name,
        "description": profile.description,
        "nmap_version": profile.nmap_version,
        "flags": list(profile.flags),
        "scripts": list(profile.scripts),
        "timeout_seconds": profile.timeout_seconds,
        "pacing": profile.pacing.to_dict(),
        "profile_hash": profile.profile_hash,
    }


def serialize_profile(profile: ScanProfile) -> bytes:
    """Serialize a validated ScanProfile as deterministic UTF-8 LF JSON bytes."""
    return serialize_json_bytes(profile_to_dict(profile))


def _load_builtin_profile_raw(name: str) -> dict[str, Any]:
    filename = f"{name}.json"
    try:
        pkg_file = resources.files("net_exposure").joinpath("profiles", filename)
        if pkg_file.is_file():
            raw_bytes = pkg_file.read_bytes()
            if len(raw_bytes) > MAX_PROFILE_FILE_BYTES:
                raise UsageError(
                    f"Built-in profile {name!r} exceeds maximum allowed size "
                    f"({MAX_PROFILE_FILE_BYTES} bytes)."
                )
            raw_text = raw_bytes.decode("utf-8")
            return _parse_strict_json_object_text(
                raw_text, label="profile", source=filename
            )
    except (FileNotFoundError, ModuleNotFoundError, OSError, UnicodeDecodeError):
        pass

    repo_file = _REPO_PROFILES_DIR / filename
    if repo_file.is_file():
        return load_strict_json_object(
            repo_file, label="profile", max_bytes=MAX_PROFILE_FILE_BYTES
        )

    raise UsageError(f"Built-in scan profile file not found: {filename}")


# Loaded from declarative JSON files under profiles/ (never hardcoded in engine).
BUILT_IN_PROFILES: dict[str, dict[str, Any]] = {
    name: _load_builtin_profile_raw(name) for name in BUILT_IN_PROFILE_NAMES
}


def load_profile(name: str = DEFAULT_PROFILE_NAME) -> ScanProfile:
    """Load and validate a built-in declarative scan profile by name."""
    raw = BUILT_IN_PROFILES.get(name)
    if raw is None:
        available = ", ".join(sorted(BUILT_IN_PROFILES))
        raise UsageError(
            f"Unknown scan profile {name!r}. Available profiles: {available}."
        )
    return validate_profile(raw)


def load_profile_file(path: Path) -> ScanProfile:
    """Load and strictly validate a declarative scan profile JSON file."""
    raw = load_strict_json_object(
        path, label="profile", max_bytes=MAX_PROFILE_FILE_BYTES
    )
    return validate_profile(raw)


def _looks_like_profile_path(value: str) -> bool:
    return (
        value.endswith(".json")
        or "/" in value
        or "\\" in value
        or os.path.exists(value)
    )


def resolve_profile(name_or_path: str = DEFAULT_PROFILE_NAME) -> ScanProfile:
    """Resolve either a built-in profile name or a path to a profile JSON file.

    Precedence: built-in profile names always take precedence over bare filenames
    in the current working directory. Pass an explicit path separator (for example
    ``./tcp-discovery`` or ``dir/profile.json``) or a ``.json`` suffix to load a
    profile file from disk.
    """
    if not isinstance(name_or_path, str) or not name_or_path.strip():
        raise UsageError("Scan profile name or path must be a non-empty string.")
    if name_or_path in BUILT_IN_PROFILES:
        return load_profile(name_or_path)
    if _looks_like_profile_path(name_or_path):
        return load_profile_file(Path(name_or_path))
    available = ", ".join(sorted(BUILT_IN_PROFILES))
    raise UsageError(
        f"Unknown scan profile {name_or_path!r}. Available profiles: {available}."
    )


def list_profiles() -> list[ScanProfile]:
    """Return all validated built-in scan profiles sorted canonically by name."""
    return [load_profile(name) for name in sorted(BUILT_IN_PROFILES)]
