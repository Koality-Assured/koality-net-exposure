"""Local-only, append-only, content-addressed, hash-chained baseline store.

Store layout (under ``<store_dir>``)::

    HEAD                          # exact 64-hex lowercase record_hash + "\\n"
    objects/
      inventories/
        <inventory_sha256>.json   # canonical UTF-8 LF inventory-v1 JSON
      records/
        <record_hash>.json        # canonical UTF-8 LF baseline-record-v1 JSON

Every record binds its canonical inventory blob to ``profile_hash``,
``nmap_version``, ``authorization_record_hash``, strictly monotonic
``sequence`` (starting at ``0``), ``prev_record_hash`` (``null`` for genesis),
and ``record_hash`` (SHA-256 of the canonical compact record payload without
``record_hash``).

All reads use single-descriptor ``O_NOFOLLOW``/``O_NONBLOCK``/``O_BINARY`` opens
with ``lstat``/``fstat`` regular-file, inode, single-link, and size guards.
All object writes use exclusive ``O_CREAT | O_EXCL`` (never overwrite); pointer
and CLI output writes are atomic via same-directory temp file + ``fsync`` +
``os.replace`` with POSIX mode preservation.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import secrets
import stat
import unicodedata
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from net_exposure.capture import load_allowlist
from net_exposure.errors import BaselineIntegrityError, NmapParseError, UsageError
from net_exposure.parser import serialize_inventory
from net_exposure.profiles import (
    MAX_INT_DIGITS,
    MAX_JSON_DEPTH,
    _check_json_depth,
    _parse_bounded_int,
    _parse_finite_float,
    _read_regular_file_bounded,
    _reject_duplicate_keys,
    _reject_json_constant,
    _reject_reparse_or_symlink,
    _reject_surrogates_in_json,
    serialize_json_bytes,
)
from net_exposure.schema import validate_baseline_record, validate_inventory

STORE_VERSION = "1"
BASELINE_RECORD_SCHEMA_VERSION = "1"
BASELINE_RECORD_TYPE = "baseline_record"
HEAD_FILENAME = "HEAD"
OBJECTS_DIRNAME = "objects"
INVENTORIES_DIRNAME = "inventories"
RECORDS_DIRNAME = "records"

MAX_INVENTORY_FILE_BYTES = 16 * 1024 * 1024
MAX_RECORD_FILE_BYTES = 64 * 1024
MAX_HEAD_BYTES = 256
MAX_CHAIN_RECORDS = 10000

_STRICT_SHA256_RE = re.compile(r"\A[0-9a-f]{64}\Z")
_ASCII_CANONICAL_INT_RE = re.compile(r"\A(?:0|[1-9][0-9]*)\Z")
_WIN_DRIVE_RELATIVE_RE = re.compile(r"\A[A-Za-z]:(?![\\/])")
_WIN_ROOTED_NO_DRIVE_RE = re.compile(r"\A[\\/]")
_WIN_DRIVE_PREFIX_RE = re.compile(r"\A[A-Za-z]:")
_WIN_RESERVED_NAMES: frozenset[str] = frozenset(
    {
        "CON",
        "CONIN$",
        "CONOUT$",
        "CLOCK$",
        "PRN",
        "AUX",
        "NUL",
        *(f"COM{i}" for i in range(10)),
        *(f"LPT{i}" for i in range(10)),
    }
)
_FILE_ATTRIBUTE_REPARSE_POINT = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x0400)


@dataclass(frozen=True)
class BaselineRecord:
    """Validated immutable baseline store record."""

    schema_version: str
    record_type: str
    sequence: int
    prev_record_hash: str | None
    inventory_sha256: str
    profile_hash: str
    nmap_version: str
    authorization_record_hash: str
    record_hash: str

    def payload_dict(self) -> dict[str, Any]:
        """Return canonical record payload fields excluding ``record_hash``."""
        return {
            "authorization_record_hash": self.authorization_record_hash,
            "inventory_sha256": self.inventory_sha256,
            "nmap_version": self.nmap_version,
            "prev_record_hash": self.prev_record_hash,
            "profile_hash": self.profile_hash,
            "record_type": self.record_type,
            "schema_version": self.schema_version,
            "sequence": self.sequence,
        }

    def to_dict(self) -> dict[str, Any]:
        """Return full baseline record dictionary including ``record_hash``."""
        return {
            **self.payload_dict(),
            "record_hash": self.record_hash,
        }

    def serialize(self) -> bytes:
        """Return deterministic UTF-8 LF JSON bytes for disk storage and CLI output."""
        return serialize_json_bytes(self.to_dict())


@dataclass(frozen=True)
class VerifiedStore:
    """Result of full baseline store integrity verification."""

    store_dir: Path
    head_record_hash: str
    records: tuple[BaselineRecord, ...]
    inventory_hashes: frozenset[str]

    @property
    def head(self) -> BaselineRecord:
        return self.records[-1]

    @property
    def genesis(self) -> BaselineRecord:
        return self.records[0]

    def summary(self) -> dict[str, Any]:
        return {
            "genesis_record_hash": self.genesis.record_hash,
            "head_record_hash": self.head.record_hash,
            "head_sequence": self.head.sequence,
            "record_count": len(self.records),
            "store_version": STORE_VERSION,
            "valid": True,
        }


def _has_disallowed_unicode(text: str) -> bool:
    return any(
        unicodedata.category(ch) in ("Cc", "Cf", "Cs") or ch in ("\u2028", "\u2029")
        for ch in text
    )


def _is_bare_root(raw: str) -> bool:
    if raw == "/":
        return True
    if os.name == "nt" and len(raw) == 3 and raw[0].isascii() and raw[0].isalpha():
        return raw[1] == ":" and raw[2] in ("\\", "/")
    return False


def validate_path_input(raw_path: str | os.PathLike[str], *, label: str) -> Path:
    """Validate a caller-supplied path string before filesystem access.

    Rejects control/format/surrogate/line-separator characters before
    ``strip()``, trailing slashes (except bare root), Windows drive-relative
    (``D:foo``), Windows rooted-without-drive (``\\foo``), NTFS Alternate Data
    Streams (``:stream``), reserved DOS device names, and any symlink or NTFS
    junction on either raw or ``normpath``-collapsed prefixes.
    """
    raw = os.fspath(raw_path)
    if not isinstance(raw, str):
        raise UsageError(f"Invalid {label} path: expected a string.")
    if _has_disallowed_unicode(raw):
        raise UsageError(
            f"Invalid {label} path: contains disallowed control, format, or surrogate characters."
        )
    if not raw or not raw.strip():
        raise UsageError(f"Invalid {label} path: must not be empty or whitespace.")
    if raw != raw.strip():
        raise UsageError(
            f"Invalid {label} path {raw!r}: leading or trailing whitespace is not allowed."
        )
    if not _is_bare_root(raw) and raw.endswith(("/", "\\")):
        raise UsageError(
            f"Invalid {label} path {raw!r}: trailing path separator is not allowed."
        )

    if os.name == "nt":
        if _WIN_DRIVE_RELATIVE_RE.match(raw) is not None:
            raise UsageError(
                f"Invalid {label} path {raw!r}: Windows drive-relative paths are not allowed."
            )
        if _WIN_ROOTED_NO_DRIVE_RE.match(raw) is not None:
            raise UsageError(
                f"Invalid {label} path {raw!r}: rooted path without drive letter is not allowed."
            )
        remainder = _WIN_DRIVE_PREFIX_RE.sub("", raw, count=1)
        if ":" in remainder:
            raise UsageError(
                f"Invalid {label} path {raw!r}: NTFS Alternate Data Streams (':') are not allowed."
            )
        for segment in re.split(r"[\\/]+", remainder):
            if not segment or segment in (".", ".."):
                continue
            cleaned = segment.rstrip(" .")
            if not cleaned:
                raise UsageError(
                    f"Invalid {label} path {raw!r}: invalid path component {segment!r}."
                )
            if segment != cleaned:
                raise UsageError(
                    f"Invalid {label} path {raw!r}: trailing dot or space in path component {segment!r} is not allowed."
                )
            stem = cleaned.split(".", 1)[0].upper()
            if stem in _WIN_RESERVED_NAMES:
                raise UsageError(
                    f"Invalid {label} path {raw!r}: reserved DOS device name {stem!r} is not allowed."
                )

    path = Path(raw)
    _reject_reparse_or_symlink(path, label=label)
    return path


def _canonical_realpath(path: Path) -> str:
    return os.path.normcase(os.path.realpath(str(path)))


def _is_within_dir(candidate: Path, directory: Path) -> bool:
    cand_real = _canonical_realpath(candidate)
    dir_real = _canonical_realpath(directory)
    try:
        return os.path.commonpath([cand_real, dir_real]) == dir_real
    except ValueError:
        return False


def check_output_collision(
    out_path: Path,
    protected_paths: tuple[Path, ...],
    *,
    protected_dirs: tuple[Path, ...] = (),
    label: str = "output file",
) -> None:
    """Refuse writing ``out_path`` when it aliases any input file or store dir."""
    out_real = _canonical_realpath(out_path)
    out_stat: os.stat_result | None = None
    try:
        out_stat = os.lstat(out_path)
    except FileNotFoundError:
        out_stat = None
    except OSError as exc:
        raise UsageError(f"Failed to inspect {label} path {out_path}: {exc}") from exc

    for protected_dir in protected_dirs:
        if _is_within_dir(out_path, protected_dir):
            raise UsageError(
                f"Refusing to write {label} {out_path} inside baseline store directory {protected_dir}."
            )

    for protected in protected_paths:
        prot_real = _canonical_realpath(protected)
        if out_real == prot_real:
            raise UsageError(
                f"Refusing to overwrite input/store path {protected} with {label} {out_path}."
            )
        try:
            prot_stat = os.lstat(protected)
        except FileNotFoundError:
            continue
        except OSError as exc:
            raise UsageError(f"Failed to inspect path {protected}: {exc}") from exc

        if stat.S_ISDIR(prot_stat.st_mode) and _is_within_dir(out_path, protected):
            raise UsageError(
                f"Refusing to write {label} {out_path} inside baseline store directory {protected}."
            )
        if out_stat is not None and os.path.samestat(out_stat, prot_stat):
            raise UsageError(
                f"Refusing to overwrite input/store inode {protected} with {label} {out_path}."
            )


def validate_sha256_hex(value: str, *, label: str) -> str:
    """Validate a strict 64-character lowercase hex SHA-256 digest."""
    if not isinstance(value, str):
        raise UsageError(f"Invalid {label}: expected a SHA-256 hex string.")
    if _has_disallowed_unicode(value):
        raise UsageError(
            f"Invalid {label}: contains disallowed control, format, or surrogate characters."
        )
    if _STRICT_SHA256_RE.fullmatch(value) is None:
        raise UsageError(
            f"Invalid {label}: expected strict 64-character lowercase hex SHA-256 digest."
        )
    return value


def parse_sequence_arg(raw: str) -> int:
    """Parse a strict canonical non-negative ASCII integer sequence number."""
    if not isinstance(raw, str):
        raise UsageError("Invalid --seq: expected a non-negative ASCII integer.")
    if _has_disallowed_unicode(raw):
        raise UsageError(
            "Invalid --seq: contains disallowed control, format, or surrogate characters."
        )
    if len(raw) > MAX_INT_DIGITS or _ASCII_CANONICAL_INT_RE.fullmatch(raw) is None:
        raise UsageError(
            f"Invalid --seq {raw!r}: expected canonical ASCII non-negative integer."
        )
    try:
        return int(raw, 10)
    except ValueError as exc:
        raise UsageError(f"Invalid --seq {raw!r}: {exc}") from exc


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _canonical_compact_bytes(obj: Any) -> bytes:
    try:
        return json.dumps(
            obj,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
            allow_nan=False,
        ).encode("utf-8")
    except (UnicodeEncodeError, ValueError, TypeError, OverflowError) as exc:
        raise BaselineIntegrityError(
            f"Failed to canonicalize JSON object for hashing: {exc}"
        ) from exc


def compute_record_hash(payload: dict[str, Any]) -> str:
    """Compute SHA-256 digest over the canonical baseline record payload."""
    if "record_hash" in payload:
        payload = {k: v for k, v in payload.items() if k != "record_hash"}
    return _sha256_bytes(_canonical_compact_bytes(payload))


def _record_from_dict(data: dict[str, Any]) -> BaselineRecord:
    validate_baseline_record(data)
    record = BaselineRecord(
        schema_version=data["schema_version"],
        record_type=data["record_type"],
        sequence=data["sequence"],
        prev_record_hash=data["prev_record_hash"],
        inventory_sha256=data["inventory_sha256"],
        profile_hash=data["profile_hash"],
        nmap_version=data["nmap_version"],
        authorization_record_hash=data["authorization_record_hash"],
        record_hash=data["record_hash"],
    )
    expected_hash = compute_record_hash(record.payload_dict())
    if record.record_hash != expected_hash:
        raise BaselineIntegrityError(
            f"Baseline record hash mismatch: stored={record.record_hash}, "
            f"computed={expected_hash}."
        )
    return record


def _strict_parse_json_object(
    raw_bytes: bytes,
    *,
    label: str,
    error_cls: type[Exception],
) -> dict[str, Any]:
    try:
        raw_text = raw_bytes.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise error_cls(f"{label.capitalize()} is not valid UTF-8: {exc}") from exc

    if raw_text.startswith("\ufeff"):
        raise error_cls(f"{label.capitalize()} must not start with a UTF-8 BOM.")

    try:
        _check_json_depth(raw_text, max_depth=MAX_JSON_DEPTH, label=label)
        data = json.loads(
            raw_text,
            object_pairs_hook=lambda pairs: _reject_duplicate_keys(pairs, label=label),
            parse_constant=lambda tok: _reject_json_constant(tok, label=label),
            parse_float=lambda tok: _parse_finite_float(tok, label=label),
            parse_int=lambda tok: _parse_bounded_int(tok, label=label),
        )
        _reject_surrogates_in_json(data, label=label)
    except UsageError as exc:
        if error_cls is UsageError:
            raise
        raise error_cls(str(exc)) from exc
    except (
        json.JSONDecodeError,
        RecursionError,
        ValueError,
        OverflowError,
        TypeError,
    ) as exc:
        raise error_cls(f"Malformed JSON in {label}: {exc}") from exc

    if not isinstance(data, dict):
        raise error_cls(f"{label.capitalize()} JSON root must be an object.")
    return data


def _check_store_entry_no_reparse(path: Path, *, label: str) -> os.stat_result:
    try:
        st = os.lstat(path)
    except FileNotFoundError as exc:
        raise BaselineIntegrityError(f"Missing {label}: {path}") from exc
    except OSError as exc:
        raise BaselineIntegrityError(
            f"Failed to inspect {label} {path}: {exc}"
        ) from exc

    if stat.S_ISLNK(st.st_mode):
        raise BaselineIntegrityError(f"Refusing symlink inside baseline store: {path}")
    file_attrs = getattr(st, "st_file_attributes", 0)
    if isinstance(file_attrs, int) and (file_attrs & _FILE_ATTRIBUTE_REPARSE_POINT):
        raise BaselineIntegrityError(
            f"Refusing reparse point/junction inside baseline store: {path}"
        )
    is_junction = getattr(path, "is_junction", None)
    if callable(is_junction):
        try:
            if is_junction():
                raise BaselineIntegrityError(
                    f"Refusing junction inside baseline store: {path}"
                )
        except OSError as exc:
            raise BaselineIntegrityError(
                f"Failed to inspect {label} {path}: {exc}"
            ) from exc
    return st


def _inspect_store_dir(path: Path, *, label: str) -> list[os.DirEntry[str]]:
    st = _check_store_entry_no_reparse(path, label=label)
    if not stat.S_ISDIR(st.st_mode):
        raise BaselineIntegrityError(f"Expected directory for {label}: {path}")
    try:
        with os.scandir(path) as it:
            return sorted(it, key=lambda e: e.name)
    except OSError as exc:
        raise BaselineIntegrityError(f"Failed to list {label} {path}: {exc}") from exc


def _read_store_file(path: Path, *, label: str, max_bytes: int) -> bytes:
    _check_store_entry_no_reparse(path, label=label)
    return _read_regular_file_bounded(
        path,
        label=label,
        max_bytes=max_bytes,
        require_single_link=True,
        error_cls=BaselineIntegrityError,
    )


def _ensure_dir_safe(path: Path, *, label: str) -> bool:
    """Ensure directory exists without following symlinks/junctions.

    Returns ``True`` if this call created the directory, ``False`` if it existed.
    """
    _reject_reparse_or_symlink(path, label=label)
    if path.exists():
        try:
            st = os.lstat(path)
        except OSError as exc:
            raise UsageError(f"Failed to inspect {label} {path}: {exc}") from exc
        if stat.S_ISLNK(st.st_mode):
            raise UsageError(f"Refusing symlink for {label}: {path}")
        file_attrs = getattr(st, "st_file_attributes", 0)
        if isinstance(file_attrs, int) and (file_attrs & _FILE_ATTRIBUTE_REPARSE_POINT):
            raise UsageError(f"Refusing reparse point/junction for {label}: {path}")
        if not stat.S_ISDIR(st.st_mode):
            raise UsageError(f"{label.capitalize()} is not a directory: {path}")
        return False
    try:
        path.mkdir(parents=True, exist_ok=True)
    except OSError as exc:
        raise UsageError(f"Failed to create {label} {path}: {exc}") from exc
    return True


def _write_all(fd: int, data: bytes) -> None:
    view = memoryview(data)
    written = 0
    while written < len(view):
        n = os.write(fd, view[written:])
        if n <= 0:
            raise OSError("Short write returned 0 bytes")
        written += n


def atomic_write_bytes(
    target: Path,
    data: bytes,
    *,
    label: str = "output file",
    require_single_link: bool = False,
) -> None:
    """Atomically write ``data`` to ``target`` via same-dir temp file + ``os.replace``.

    Refuses symlinks/junctions/reparse points on any path component, probes the
    existing target via ``os.lstat``, preserves POSIX file mode via
    ``os.fchmod``, and verifies the target inode was not swapped before replace.
    """
    _reject_reparse_or_symlink(target, label=label)
    existing_stat: os.stat_result | None = None
    existing_mode: int | None = None
    try:
        existing_stat = os.lstat(target)
    except FileNotFoundError:
        existing_stat = None
    except OSError as exc:
        raise UsageError(f"Failed to inspect {label} {target}: {exc}") from exc

    if existing_stat is not None:
        if stat.S_ISLNK(existing_stat.st_mode):
            raise UsageError(f"Refusing symlink for {label}: {target}")
        file_attrs = getattr(existing_stat, "st_file_attributes", 0)
        if isinstance(file_attrs, int) and (file_attrs & _FILE_ATTRIBUTE_REPARSE_POINT):
            raise UsageError(f"Refusing reparse point/junction for {label}: {target}")
        if stat.S_ISDIR(existing_stat.st_mode):
            raise UsageError(
                f"{label.capitalize()} path is a directory, expected a file: {target}"
            )
        if not stat.S_ISREG(existing_stat.st_mode):
            raise UsageError(
                f"{label.capitalize()} path is not a regular file: {target}"
            )
        if require_single_link and existing_stat.st_nlink != 1:
            raise BaselineIntegrityError(
                f"Refusing hardlinked {label} (st_nlink={existing_stat.st_nlink}): {target}"
            )
        existing_mode = stat.S_IMODE(existing_stat.st_mode)

    try:
        target.parent.mkdir(parents=True, exist_ok=True)
    except OSError as exc:
        raise UsageError(
            f"Failed to create parent directory for {label} {target}: {exc}"
        ) from exc

    tmp_name = f".{target.name}.{secrets.token_hex(8)}.tmp"
    tmp_path = target.parent / tmp_name
    open_flags = (
        os.O_WRONLY
        | os.O_CREAT
        | os.O_EXCL
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_BINARY", 0)
    )
    fd = -1
    try:
        fd = os.open(tmp_path, open_flags, 0o600)
        _write_all(fd, data)
        if existing_mode is not None and hasattr(os, "fchmod"):
            os.fchmod(fd, existing_mode)
        os.fsync(fd)
        os.close(fd)
        fd = -1

        _reject_reparse_or_symlink(target, label=label)
        try:
            current_stat = os.lstat(target)
        except FileNotFoundError:
            current_stat = None
        if current_stat is not None:
            if stat.S_ISLNK(current_stat.st_mode):
                raise UsageError(f"Refusing symlink for {label}: {target}")
            file_attrs = getattr(current_stat, "st_file_attributes", 0)
            if isinstance(file_attrs, int) and (
                file_attrs & _FILE_ATTRIBUTE_REPARSE_POINT
            ):
                raise UsageError(
                    f"Refusing reparse point/junction for {label}: {target}"
                )
            if not stat.S_ISREG(current_stat.st_mode):
                raise UsageError(
                    f"{label.capitalize()} path is not a regular file: {target}"
                )
            if require_single_link and current_stat.st_nlink != 1:
                raise BaselineIntegrityError(
                    f"Refusing hardlinked {label} (st_nlink={current_stat.st_nlink}): {target}"
                )
            if existing_stat is not None and (
                current_stat.st_dev,
                current_stat.st_ino,
            ) != (existing_stat.st_dev, existing_stat.st_ino):
                raise UsageError(
                    f"{label.capitalize()} changed during write (possible TOCTOU swap): {target}"
                )
        os.replace(tmp_path, target)
    except OSError as exc:
        raise UsageError(f"Failed to write {label} {target}: {exc}") from exc
    finally:
        if fd >= 0:
            os.close(fd)
        try:
            if tmp_path.exists():
                tmp_path.unlink()
        except OSError:
            pass


def _write_immutable_bytes(
    target: Path,
    data: bytes,
    *,
    label: str,
    allow_identical_existing: bool,
) -> bool:
    """Create an immutable content-addressed file with ``O_CREAT | O_EXCL``.

    Returns ``True`` if this call created the file, ``False`` if an identical
    existing blob was verified and reused. Raises ``BaselineIntegrityError`` if
    an existing file differs or if ``allow_identical_existing`` is ``False``.
    """
    _reject_reparse_or_symlink(target, label=label)
    open_flags = (
        os.O_WRONLY
        | os.O_CREAT
        | os.O_EXCL
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_BINARY", 0)
    )
    fd = -1
    try:
        fd = os.open(target, open_flags, 0o600)
    except FileExistsError as exc:
        if not allow_identical_existing:
            raise BaselineIntegrityError(
                f"Refusing to overwrite immutable {label}: {target}"
            ) from exc
        existing_bytes = _read_store_file(
            target, label=label, max_bytes=MAX_INVENTORY_FILE_BYTES
        )
        if existing_bytes != data:
            raise BaselineIntegrityError(
                f"Existing content-addressed {label} does not match expected bytes: {target}"
            ) from exc
        return False
    except OSError as exc:
        raise UsageError(f"Failed to create {label} {target}: {exc}") from exc

    try:
        _write_all(fd, data)
        os.fsync(fd)
    except OSError as exc:
        os.close(fd)
        fd = -1
        try:
            target.unlink()
        except OSError:
            pass
        raise UsageError(f"Failed to write {label} {target}: {exc}") from exc
    finally:
        if fd >= 0:
            os.close(fd)
    return True


def _validate_object_filename(name: str, *, label: str) -> str:
    if not name.endswith(".json"):
        raise BaselineIntegrityError(
            f"Unexpected non-JSON file inside baseline store {label}: {name!r}"
        )
    digest = name[: -len(".json")]
    if _STRICT_SHA256_RE.fullmatch(digest) is None:
        raise BaselineIntegrityError(
            f"Unexpected filename inside baseline store {label}: {name!r}"
        )
    return digest


def _load_and_verify_inventory_blob(
    blob_path: Path,
    *,
    expected_sha256: str,
) -> dict[str, Any]:
    raw_bytes = _read_store_file(
        blob_path, label="inventory blob", max_bytes=MAX_INVENTORY_FILE_BYTES
    )
    actual_sha = _sha256_bytes(raw_bytes)
    if actual_sha != expected_sha256:
        raise BaselineIntegrityError(
            f"Inventory blob hash mismatch for {blob_path.name}: "
            f"expected={expected_sha256}, actual={actual_sha}."
        )
    data = _strict_parse_json_object(
        raw_bytes, label="inventory blob", error_cls=BaselineIntegrityError
    )
    try:
        validate_inventory(data)
    except NmapParseError as exc:
        raise BaselineIntegrityError(
            f"Inventory blob {blob_path.name} failed schema v1 validation: {exc}"
        ) from exc
    canonical_bytes = serialize_inventory(data)
    if raw_bytes != canonical_bytes:
        raise BaselineIntegrityError(
            f"Inventory blob {blob_path.name} is not in canonical UTF-8 LF form."
        )
    return data


def _load_and_verify_record_file(
    record_path: Path,
    *,
    expected_hash: str,
) -> BaselineRecord:
    raw_bytes = _read_store_file(
        record_path, label="baseline record", max_bytes=MAX_RECORD_FILE_BYTES
    )
    data = _strict_parse_json_object(
        raw_bytes, label="baseline record", error_cls=BaselineIntegrityError
    )
    record = _record_from_dict(data)
    if record.record_hash != expected_hash:
        raise BaselineIntegrityError(
            f"Baseline record filename/hash mismatch: filename={expected_hash}, "
            f"record_hash={record.record_hash}."
        )
    canonical_bytes = record.serialize()
    if raw_bytes != canonical_bytes:
        raise BaselineIntegrityError(
            f"Baseline record {record_path.name} is not in canonical UTF-8 LF form."
        )
    return record


def _check_record_inventory_binding(
    record: BaselineRecord,
    inventory: dict[str, Any],
) -> None:
    inv_nmap = inventory["scan_metadata"]["nmap_version"]
    if record.nmap_version != inv_nmap:
        raise BaselineIntegrityError(
            f"Baseline record {record.record_hash} nmap_version mismatch: "
            f"record={record.nmap_version!r} vs inventory={inv_nmap!r}."
        )
    inv_profile = inventory["scan_metadata"]["profile_hash"]
    if inv_profile is not None and record.profile_hash != inv_profile:
        raise BaselineIntegrityError(
            f"Baseline record {record.record_hash} profile_hash mismatch: "
            f"record={record.profile_hash!r} vs inventory={inv_profile!r}."
        )


def _read_head_hash(head_path: Path) -> str:
    raw_bytes = _read_store_file(
        head_path, label="HEAD pointer", max_bytes=MAX_HEAD_BYTES
    )
    try:
        raw_text = raw_bytes.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise BaselineIntegrityError(f"HEAD pointer is not valid UTF-8: {exc}") from exc
    if not raw_text.endswith("\n") or raw_text.endswith("\r\n"):
        raise BaselineIntegrityError(
            "HEAD pointer must contain exactly one 64-hex SHA-256 digest terminated by LF."
        )
    digest = raw_text[:-1]
    if _STRICT_SHA256_RE.fullmatch(digest) is None:
        raise BaselineIntegrityError(
            "HEAD pointer does not contain a valid 64-character lowercase hex SHA-256 digest."
        )
    return digest


def _is_empty_dir(path: Path) -> bool:
    try:
        with os.scandir(path) as it:
            return next(it, None) is None
    except OSError as exc:
        raise UsageError(f"Failed to inspect directory {path}: {exc}") from exc


def verify_baseline_store(store_dir: str | os.PathLike[str]) -> VerifiedStore:
    """Verify the entire append-only, content-addressed, hash-chained baseline store.

    Checks directory layout, rejects symlinks/junctions/reparse points/hardlinks,
    rejects extraneous/unreferenced/forked/orphan files, validates every record
    and inventory blob's exact canonical bytes and SHA-256 digests, enforces strict
    monotonic sequence ``0..N`` with no gaps/swaps/cycles, and verifies record-to-
    inventory bindings.
    """
    store_path = validate_path_input(store_dir, label="baseline store")
    if not store_path.exists():
        raise UsageError(f"Baseline store directory not found: {store_path}")
    if not store_path.is_dir():
        raise UsageError(f"Baseline store path is not a directory: {store_path}")

    # 1. Verify root layout strictly (only HEAD and objects/).
    root_entries = _inspect_store_dir(store_path, label="baseline store root")
    root_names = {e.name for e in root_entries}
    if root_names != {HEAD_FILENAME, OBJECTS_DIRNAME}:
        unexpected = sorted(root_names - {HEAD_FILENAME, OBJECTS_DIRNAME})
        missing = sorted({HEAD_FILENAME, OBJECTS_DIRNAME} - root_names)
        parts: list[str] = []
        if missing:
            parts.append(f"missing={missing}")
        if unexpected:
            parts.append(f"unexpected={unexpected}")
        raise BaselineIntegrityError(
            f"Baseline store layout violation in {store_path}: {', '.join(parts)}."
        )

    # 2. Verify objects/ layout strictly (only inventories/ and records/).
    objects_dir = store_path / OBJECTS_DIRNAME
    objects_entries = _inspect_store_dir(objects_dir, label="baseline objects dir")
    objects_names = {e.name for e in objects_entries}
    expected_objects = {INVENTORIES_DIRNAME, RECORDS_DIRNAME}
    if objects_names != expected_objects:
        unexpected = sorted(objects_names - expected_objects)
        missing = sorted(expected_objects - objects_names)
        parts = []
        if missing:
            parts.append(f"missing={missing}")
        if unexpected:
            parts.append(f"unexpected={unexpected}")
        raise BaselineIntegrityError(
            f"Baseline objects layout violation in {objects_dir}: {', '.join(parts)}."
        )

    # 3. Inventory all files in records/ and inventories/ (no subdirs/symlinks/strays).
    records_dir = objects_dir / RECORDS_DIRNAME
    inventories_dir = objects_dir / INVENTORIES_DIRNAME

    record_hashes_on_disk: set[str] = set()
    for entry in _inspect_store_dir(records_dir, label="baseline records dir"):
        entry_path = records_dir / entry.name
        st = _check_store_entry_no_reparse(entry_path, label="baseline record entry")
        if not stat.S_ISREG(st.st_mode):
            raise BaselineIntegrityError(
                f"Non-regular entry inside baseline records dir: {entry_path}"
            )
        if st.st_nlink != 1:
            raise BaselineIntegrityError(
                f"Refusing hardlinked file (st_nlink={st.st_nlink}) inside baseline records dir: {entry_path}"
            )
        record_hashes_on_disk.add(
            _validate_object_filename(entry.name, label="records dir")
        )

    inv_hashes_on_disk: set[str] = set()
    for entry in _inspect_store_dir(inventories_dir, label="baseline inventories dir"):
        entry_path = inventories_dir / entry.name
        st = _check_store_entry_no_reparse(entry_path, label="baseline inventory entry")
        if not stat.S_ISREG(st.st_mode):
            raise BaselineIntegrityError(
                f"Non-regular entry inside baseline inventories dir: {entry_path}"
            )
        if st.st_nlink != 1:
            raise BaselineIntegrityError(
                f"Refusing hardlinked file (st_nlink={st.st_nlink}) inside baseline inventories dir: {entry_path}"
            )
        inv_hashes_on_disk.add(
            _validate_object_filename(entry.name, label="inventories dir")
        )

    # 4. Read HEAD and walk strictly backwards to genesis.
    head_hash = _read_head_hash(store_path / HEAD_FILENAME)
    if head_hash not in record_hashes_on_disk:
        raise BaselineIntegrityError(
            f"HEAD points to missing baseline record: {head_hash}"
        )

    chain_rev: list[BaselineRecord] = []
    visited_records: set[str] = set()
    verified_inventories: dict[str, dict[str, Any]] = {}
    current_hash: str | None = head_hash

    while current_hash is not None:
        if len(chain_rev) >= MAX_CHAIN_RECORDS:
            raise BaselineIntegrityError(
                f"Baseline chain exceeds maximum supported length ({MAX_CHAIN_RECORDS})."
            )
        if current_hash in visited_records:
            raise BaselineIntegrityError(
                f"Cycle detected in baseline hash chain at record {current_hash}."
            )
        if current_hash not in record_hashes_on_disk:
            raise BaselineIntegrityError(
                f"Broken hash chain: missing predecessor record {current_hash}."
            )
        visited_records.add(current_hash)

        record_path = records_dir / f"{current_hash}.json"
        record = _load_and_verify_record_file(record_path, expected_hash=current_hash)

        if record.inventory_sha256 not in inv_hashes_on_disk:
            raise BaselineIntegrityError(
                f"Baseline record {record.record_hash} references missing inventory blob: "
                f"{record.inventory_sha256}."
            )
        if record.inventory_sha256 not in verified_inventories:
            inv_path = inventories_dir / f"{record.inventory_sha256}.json"
            verified_inventories[record.inventory_sha256] = (
                _load_and_verify_inventory_blob(
                    inv_path, expected_sha256=record.inventory_sha256
                )
            )
        _check_record_inventory_binding(
            record, verified_inventories[record.inventory_sha256]
        )

        chain_rev.append(record)
        current_hash = record.prev_record_hash

    # 5. Reverse to genesis -> HEAD and verify strict sequence monotonicity.
    chain = tuple(reversed(chain_rev))
    for expected_seq, record in enumerate(chain):
        if record.sequence != expected_seq:
            raise BaselineIntegrityError(
                f"Baseline sequence violation at record {record.record_hash}: "
                f"expected sequence={expected_seq}, got {record.sequence}."
            )
        if expected_seq == 0:
            if record.prev_record_hash is not None:
                raise BaselineIntegrityError(
                    f"Genesis record {record.record_hash} must have prev_record_hash=null."
                )
        else:
            expected_prev = chain[expected_seq - 1].record_hash
            if record.prev_record_hash != expected_prev:
                raise BaselineIntegrityError(
                    f"Baseline chain link mismatch at sequence={expected_seq}: "
                    f"expected prev_record_hash={expected_prev}, got {record.prev_record_hash}."
                )

    # 6. Reject any orphan, forked, trailing, or unreferenced record/inventory files.
    extra_records = sorted(record_hashes_on_disk - visited_records)
    if extra_records:
        raise BaselineIntegrityError(
            f"Unreferenced, forked, or trailing record file(s) detected: {extra_records}."
        )
    referenced_inventories = {r.inventory_sha256 for r in chain}
    extra_inventories = sorted(inv_hashes_on_disk - referenced_inventories)
    if extra_inventories:
        raise BaselineIntegrityError(
            f"Unreferenced or rogue inventory blob(s) detected: {extra_inventories}."
        )

    return VerifiedStore(
        store_dir=store_path,
        head_record_hash=head_hash,
        records=chain,
        inventory_hashes=frozenset(referenced_inventories),
    )


def _load_source_inventory(path: Path) -> tuple[dict[str, Any], bytes]:
    raw_bytes = _read_regular_file_bounded(
        path,
        label="inventory",
        max_bytes=MAX_INVENTORY_FILE_BYTES,
        error_cls=UsageError,
    )
    data = _strict_parse_json_object(
        raw_bytes, label="inventory", error_cls=NmapParseError
    )
    validate_inventory(data)
    canonical_bytes = serialize_inventory(data)
    return data, canonical_bytes


def append_baseline_record(
    inventory_path: str | os.PathLike[str],
    store_dir: str | os.PathLike[str],
    *,
    auth_hash: str | None = None,
    allowlist_path: str | os.PathLike[str] | None = None,
    profile_hash: str | None = None,
) -> BaselineRecord:
    """Append a new immutable hash-chained record to ``store_dir``.

    Initializes ``store_dir`` if it does not exist or is empty. If it already
    contains data, runs full ``verify_baseline_store`` before appending and
    fails closed if the existing chain is corrupted or tampered.
    """
    inv_path = validate_path_input(inventory_path, label="inventory")
    store_path = validate_path_input(store_dir, label="baseline store")

    if (auth_hash is None) == (allowlist_path is None):
        raise UsageError(
            "Exactly one of --auth-hash or --allowlist is required for baseline set."
        )

    if _is_within_dir(inv_path, store_path):
        raise UsageError(
            f"Refusing to read inventory from inside target baseline store {store_path}: {inv_path}"
        )

    if allowlist_path is not None:
        al_path = validate_path_input(allowlist_path, label="allowlist")
        if _is_within_dir(al_path, store_path):
            raise UsageError(
                f"Refusing to read allowlist from inside target baseline store {store_path}: {al_path}"
            )
        allowlist = load_allowlist(al_path)
        resolved_auth_hash = validate_sha256_hex(
            allowlist.sha256, label="authorization_record_hash"
        )
    else:
        assert auth_hash is not None
        resolved_auth_hash = validate_sha256_hex(auth_hash, label="--auth-hash")

    inventory, canonical_inv_bytes = _load_source_inventory(inv_path)
    inv_sha256 = _sha256_bytes(canonical_inv_bytes)
    inv_nmap_version = inventory["scan_metadata"]["nmap_version"]
    inv_profile_hash = inventory["scan_metadata"]["profile_hash"]

    if profile_hash is not None:
        supplied_profile_hash = validate_sha256_hex(
            profile_hash, label="--profile-hash"
        )
        if inv_profile_hash is not None and inv_profile_hash != supplied_profile_hash:
            raise UsageError(
                f"--profile-hash ({supplied_profile_hash}) does not match "
                f"inventory scan_metadata.profile_hash ({inv_profile_hash})."
            )
        resolved_profile_hash = supplied_profile_hash
    elif inv_profile_hash is not None:
        resolved_profile_hash = validate_sha256_hex(
            inv_profile_hash, label="inventory profile_hash"
        )
    else:
        raise UsageError(
            "Inventory scan_metadata.profile_hash is null; pass --profile-hash <sha256> "
            "or capture using a pinned scan profile."
        )

    # Check store state: initialize only if missing or empty; else verify whole chain first.
    initializing = False
    if not store_path.exists():
        initializing = True
    else:
        if not store_path.is_dir():
            raise UsageError(f"Baseline store path is not a directory: {store_path}")
        if _is_empty_dir(store_path):
            initializing = True

    if initializing:
        sequence = 0
        prev_record_hash: str | None = None
    else:
        verified = verify_baseline_store(store_path)
        sequence = verified.head.sequence + 1
        prev_record_hash = verified.head.record_hash

    payload = {
        "authorization_record_hash": resolved_auth_hash,
        "inventory_sha256": inv_sha256,
        "nmap_version": inv_nmap_version,
        "prev_record_hash": prev_record_hash,
        "profile_hash": resolved_profile_hash,
        "record_type": BASELINE_RECORD_TYPE,
        "schema_version": BASELINE_RECORD_SCHEMA_VERSION,
        "sequence": sequence,
    }
    record_hash = compute_record_hash(payload)
    record = _record_from_dict({**payload, "record_hash": record_hash})
    record_bytes = record.serialize()

    objects_dir = store_path / OBJECTS_DIRNAME
    inventories_dir = objects_dir / INVENTORIES_DIRNAME
    records_dir = objects_dir / RECORDS_DIRNAME

    created_dirs: list[Path] = []
    created_inv = False
    created_rec = False
    try:
        if _ensure_dir_safe(store_path, label="baseline store"):
            created_dirs.append(store_path)
        if _ensure_dir_safe(objects_dir, label="baseline objects dir"):
            created_dirs.append(objects_dir)
        if _ensure_dir_safe(inventories_dir, label="baseline inventories dir"):
            created_dirs.append(inventories_dir)
        if _ensure_dir_safe(records_dir, label="baseline records dir"):
            created_dirs.append(records_dir)

        inv_blob_path = inventories_dir / f"{inv_sha256}.json"
        rec_blob_path = records_dir / f"{record_hash}.json"
        head_path = store_path / HEAD_FILENAME

        created_inv = _write_immutable_bytes(
            inv_blob_path,
            canonical_inv_bytes,
            label="inventory blob",
            allow_identical_existing=True,
        )
        created_rec = _write_immutable_bytes(
            rec_blob_path,
            record_bytes,
            label="baseline record",
            allow_identical_existing=False,
        )
        atomic_write_bytes(
            head_path,
            f"{record_hash}\n".encode("utf-8"),
            label="HEAD pointer",
            require_single_link=True,
        )
    except Exception:
        if created_rec:
            try:
                rec_blob_path.unlink()
            except OSError:
                pass
        if created_inv:
            try:
                inv_blob_path.unlink()
            except OSError:
                pass
        for created_dir in reversed(created_dirs):
            try:
                created_dir.rmdir()
            except OSError:
                pass
        raise

    return record


def _select_record(
    verified: VerifiedStore,
    *,
    seq: int | None = None,
    record_hash: str | None = None,
) -> BaselineRecord:
    if seq is not None and record_hash is not None:
        raise UsageError("--seq and --hash/--id are mutually exclusive.")
    if seq is not None:
        if isinstance(seq, bool) or not isinstance(seq, int) or seq < 0:
            raise UsageError(
                f"Invalid sequence selector: expected non-negative integer, got {seq!r}."
            )
        if seq >= len(verified.records):
            raise UsageError(
                f"Baseline sequence {seq} not found (store has sequence 0..{verified.head.sequence})."
            )
        return verified.records[seq]
    if record_hash is not None:
        target_hash = validate_sha256_hex(record_hash, label="--hash/--id")
        for record in verified.records:
            if record.record_hash == target_hash:
                return record
        raise UsageError(f"Baseline record hash not found in store: {target_hash}")
    return verified.head


def show_baseline_record(
    store_dir: str | os.PathLike[str],
    *,
    seq: int | None = None,
    record_hash: str | None = None,
    inventory_only: bool = False,
) -> bytes:
    """Verify ``store_dir`` and return canonical UTF-8 LF bytes for a record or its inventory."""
    verified = verify_baseline_store(store_dir)
    record = _select_record(verified, seq=seq, record_hash=record_hash)
    if not inventory_only:
        return record.serialize()
    inv_path = (
        verified.store_dir
        / OBJECTS_DIRNAME
        / INVENTORIES_DIRNAME
        / f"{record.inventory_sha256}.json"
    )
    inv_data = _load_and_verify_inventory_blob(
        inv_path, expected_sha256=record.inventory_sha256
    )
    return serialize_inventory(inv_data)


def get_baseline_history(store_dir: str | os.PathLike[str]) -> dict[str, Any]:
    """Verify ``store_dir`` and return full ordered history (genesis -> HEAD)."""
    verified = verify_baseline_store(store_dir)
    return {
        "head_record_hash": verified.head_record_hash,
        "records": [record.to_dict() for record in verified.records],
        "store_version": STORE_VERSION,
    }


def _enclosing_store_dir(path: Path) -> Path | None:
    """If ``path`` sits at ``<store>/objects/records/<name>``, return ``<store>``."""
    parent_name = path.parent.name
    grandparent_name = path.parent.parent.name
    if os.name == "nt":
        parent_name = parent_name.lower()
        grandparent_name = grandparent_name.lower()
    if parent_name == RECORDS_DIRNAME and grandparent_name == OBJECTS_DIRNAME:
        candidate = path.parent.parent.parent
        if candidate != path.parent.parent:
            return candidate
    return None


def _load_inventory_from_record_file(
    record_path: Path,
    *,
    raw_bytes: bytes | None = None,
    data: dict[str, Any] | None = None,
) -> dict[str, Any]:
    enclosing = _enclosing_store_dir(record_path)
    if enclosing is not None and (enclosing / HEAD_FILENAME).exists():
        verify_baseline_store(enclosing)

    if raw_bytes is None:
        raw_bytes = _read_regular_file_bounded(
            record_path,
            label="baseline record",
            max_bytes=MAX_RECORD_FILE_BYTES,
            require_single_link=True,
            error_cls=BaselineIntegrityError,
        )
    else:
        st = _check_store_entry_no_reparse(record_path, label="baseline record")
        if st.st_nlink != 1:
            raise BaselineIntegrityError(
                f"Refusing hardlinked file (st_nlink={st.st_nlink}) for baseline record path: {record_path}"
            )
        if len(raw_bytes) > MAX_RECORD_FILE_BYTES:
            raise BaselineIntegrityError(
                f"Baseline record file exceeds maximum allowed size ({MAX_RECORD_FILE_BYTES} bytes): {record_path}"
            )

    if data is None:
        data = _strict_parse_json_object(
            raw_bytes, label="baseline record", error_cls=BaselineIntegrityError
        )
    record = _record_from_dict(data)
    if enclosing is not None:
        expected_name = f"{record.record_hash}.json"
        if record_path.name != expected_name:
            raise BaselineIntegrityError(
                f"Baseline record filename mismatch: {record_path.name!r} vs {expected_name!r}."
            )
    if raw_bytes != record.serialize():
        raise BaselineIntegrityError(
            f"Baseline record {record_path.name} is not in canonical UTF-8 LF form."
        )
    inv_path = (
        record_path.parent.parent
        / INVENTORIES_DIRNAME
        / f"{record.inventory_sha256}.json"
    )
    _check_store_entry_no_reparse(inv_path, label="inventory blob")
    inventory = _load_and_verify_inventory_blob(
        inv_path, expected_sha256=record.inventory_sha256
    )
    _check_record_inventory_binding(record, inventory)
    return inventory


def load_baseline_inventory(
    path: str | os.PathLike[str],
    *,
    seq: int | None = None,
    record_hash: str | None = None,
) -> dict[str, Any]:
    """Load a verified inventory-v1 dict from a store dir, record file, or raw inventory file.

    - Directory: runs full ``verify_baseline_store`` and loads ``HEAD`` (or selected
      ``seq`` / ``record_hash``).
    - Baseline record JSON file (``record_type == "baseline_record"``): validates
      full enclosing store when inside ``<store>/objects/records/`` with ``HEAD``,
      validates record integrity, canonical bytes, sibling inventory blob hash,
      and bindings.
    - Raw ``inventory-v1`` JSON file: validates strictly (backward compatible with
      Slice 4 ``nexscan diff``).
    """
    baseline_path = validate_path_input(path, label="baseline")
    if not baseline_path.exists():
        raise UsageError(f"Baseline path not found: {baseline_path}")

    if baseline_path.is_dir():
        verified = verify_baseline_store(baseline_path)
        record = _select_record(verified, seq=seq, record_hash=record_hash)
        inv_path = (
            verified.store_dir
            / OBJECTS_DIRNAME
            / INVENTORIES_DIRNAME
            / f"{record.inventory_sha256}.json"
        )
        return _load_and_verify_inventory_blob(
            inv_path, expected_sha256=record.inventory_sha256
        )

    if seq is not None or record_hash is not None:
        raise UsageError(
            "--baseline-seq and --baseline-hash require --baseline to be a baseline store directory."
        )

    if _enclosing_store_dir(baseline_path) is not None:
        return _load_inventory_from_record_file(baseline_path)

    raw_bytes = _read_regular_file_bounded(
        baseline_path,
        label="baseline",
        max_bytes=MAX_INVENTORY_FILE_BYTES,
        error_cls=UsageError,
    )
    data = _strict_parse_json_object(
        raw_bytes, label="baseline", error_cls=NmapParseError
    )
    if data.get("record_type") == BASELINE_RECORD_TYPE:
        return _load_inventory_from_record_file(
            baseline_path, raw_bytes=raw_bytes, data=data
        )
    validate_inventory(data)
    return data
