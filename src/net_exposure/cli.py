"""Command-line interface for koality-net-exposure (`nexscan`)."""

from __future__ import annotations

import argparse
import sys
from collections.abc import Sequence
from pathlib import Path

from net_exposure import __version__
from net_exposure.capture import (
    BUILT_IN_PROFILES,
    DEFAULT_PROFILE_NAME,
    _reject_reparse_or_symlink,
    run_capture,
)
from net_exposure.diff import (
    diff_inventory_files,
    show_baseline_file,
    write_baseline_file,
)
from net_exposure.errors import NmapParseError, ScanExecutionError, UsageError
from net_exposure.parser import (
    parse_nmap_xml,
    parse_nmap_xml_file,
    serialize_inventory,
)
from net_exposure.profiles import (
    list_profiles,
    load_profile_file,
    profile_to_dict,
    resolve_profile,
    serialize_json_bytes,
    serialize_profile,
)


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="nexscan",
        description="Deterministic nmap exposure inventory with baseline drift detection.",
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"%(prog)s {__version__}",
    )

    subparsers = parser.add_subparsers(dest="command", required=True)

    parse_cmd = subparsers.add_parser(
        "parse",
        help="Parse an nmap -oX XML file into canonical JSON inventory v1.",
    )
    parse_cmd.add_argument(
        "xml_file",
        help="Path to nmap -oX XML file, or '-' to read from stdin.",
    )
    parse_cmd.add_argument(
        "--out",
        default="-",
        help="Output file path, or '-' to write UTF-8 LF JSON to stdout (default: '-').",
    )
    parse_cmd.add_argument(
        "--profile-hash",
        default=None,
        help="Optional 64-character hex SHA-256 hash of the scan profile.",
    )

    capture_cmd = subparsers.add_parser(
        "capture",
        help="Run a pinned-profile nmap capture, --dry-run plan, or offline --fixture-xml replay.",
    )
    capture_cmd.add_argument(
        "--target",
        dest="targets",
        action="append",
        required=True,
        help="Authorized IPv4/IPv6 host address or strict CIDR block (repeatable).",
    )
    capture_cmd.add_argument(
        "--profile",
        default=DEFAULT_PROFILE_NAME,
        help=(
            f"Built-in scan profile name or path to profile JSON (default: '{DEFAULT_PROFILE_NAME}'; "
            f"available: {', '.join(sorted(BUILT_IN_PROFILES))})."
        ),
    )
    capture_cmd.add_argument(
        "--allowlist",
        default=None,
        help="Path to JSON authorization allowlist (required for live capture).",
    )

    mode_group = capture_cmd.add_mutually_exclusive_group()
    mode_group.add_argument(
        "--dry-run",
        action="store_true",
        help="Print deterministic scope/argv/profile JSON plan without running nmap or sending packets.",
    )
    mode_group.add_argument(
        "--fixture-xml",
        default=None,
        help="Replay a local nmap -oX XML file offline instead of executing nmap.",
    )

    out_group = capture_cmd.add_mutually_exclusive_group()
    out_group.add_argument(
        "--out-dir",
        default=None,
        help="Directory to retain raw XML evidence and write inventory/dry-run JSON.",
    )
    out_group.add_argument(
        "--out",
        default=None,
        help="Output file path, or '-' to write UTF-8 LF JSON to stdout.",
    )

    profile_cmd = subparsers.add_parser(
        "profile",
        help="List, inspect, and strictly validate declarative scan profiles.",
    )
    profile_subparsers = profile_cmd.add_subparsers(
        dest="profile_command", required=True
    )

    profile_list_cmd = profile_subparsers.add_parser(
        "list",
        help="List validated built-in scan profiles deterministically.",
    )
    profile_list_cmd.add_argument(
        "--out",
        default="-",
        help="Output file path, or '-' to write UTF-8 LF JSON to stdout (default: '-').",
    )

    profile_show_cmd = profile_subparsers.add_parser(
        "show",
        help="Show a validated built-in scan profile by name or a profile JSON file by path.",
    )
    profile_show_cmd.add_argument(
        "profile",
        help="Built-in profile name or path to a declarative profile JSON file.",
    )
    profile_show_cmd.add_argument(
        "--out",
        default="-",
        help="Output file path, or '-' to write UTF-8 LF JSON to stdout (default: '-').",
    )

    profile_validate_cmd = profile_subparsers.add_parser(
        "validate",
        help="Strictly validate a declarative scan profile JSON file (exit 0 valid, 2 invalid).",
    )
    profile_validate_cmd.add_argument(
        "path",
        help="Path to declarative scan profile JSON file.",
    )
    profile_validate_cmd.add_argument(
        "--out",
        default="-",
        help="Output file path, or '-' to write UTF-8 LF JSON to stdout (default: '-').",
    )

    baseline_cmd = subparsers.add_parser(
        "baseline",
        help="Minimal local deterministic baseline helper (set/show).",
    )
    baseline_subparsers = baseline_cmd.add_subparsers(
        dest="baseline_command", required=True
    )

    baseline_set_cmd = baseline_subparsers.add_parser(
        "set",
        help="Validate an inventory JSON v1 file and write a deterministic local baseline.",
    )
    baseline_set_cmd.add_argument(
        "--inventory",
        required=True,
        help="Path to validated inventory JSON v1 file.",
    )
    baseline_set_cmd.add_argument(
        "--out",
        required=True,
        help="Destination baseline JSON file path.",
    )

    baseline_show_cmd = baseline_subparsers.add_parser(
        "show",
        help="Validate and emit a local baseline JSON file deterministically.",
    )
    baseline_show_cmd.add_argument(
        "--baseline",
        required=True,
        help="Path to baseline JSON v1 file.",
    )
    baseline_show_cmd.add_argument(
        "--out",
        default="-",
        help="Output file path, or '-' to write UTF-8 LF JSON to stdout (default: '-').",
    )

    diff_cmd = subparsers.add_parser(
        "diff",
        help="Offline drift diff comparing current inventory JSON v1 against a baseline.",
    )
    diff_cmd.add_argument(
        "--baseline",
        required=True,
        help="Path to baseline inventory JSON v1 file.",
    )
    diff_cmd.add_argument(
        "--current",
        required=True,
        help="Path to current inventory JSON v1 file.",
    )
    diff_cmd.add_argument(
        "--out",
        default="-",
        help="Output file path, or '-' to write UTF-8 LF envelope JSON to stdout (default: '-').",
    )
    diff_cmd.add_argument(
        "--ingested-at",
        default=None,
        help="Optional RFC 3339 timestamp for envelope timestamps.ingested_at (default: 1970-01-01T00:00:00Z).",
    )
    diff_cmd.add_argument(
        "--allow-version-mismatch",
        action="store_true",
        help="Allow diffing inventories captured by different nmap_version values.",
    )

    return parser


def _write_output(payload: bytes, out_target: str) -> None:
    if out_target == "-":
        sys.stdout.buffer.write(payload)
        sys.stdout.buffer.flush()
        return

    out_path = Path(out_target)
    _reject_reparse_or_symlink(out_path, label="output file")
    if out_path.exists() and out_path.is_dir():
        raise UsageError(f"Output path is a directory, expected a file: {out_path}")
    try:
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_bytes(payload)
    except OSError as exc:
        raise UsageError(f"Failed to write output file {out_path}: {exc}") from exc


def main(argv: Sequence[str] | None = None) -> int:
    """Entry point for the `nexscan` CLI."""
    parser = _build_parser()
    args = parser.parse_args(argv)

    try:
        if args.command == "parse":
            if args.xml_file == "-":
                xml_bytes = sys.stdin.buffer.read()
                inventory = parse_nmap_xml(
                    xml_bytes,
                    profile_hash=args.profile_hash,
                )
            else:
                inventory = parse_nmap_xml_file(
                    Path(args.xml_file),
                    profile_hash=args.profile_hash,
                )
            payload = serialize_inventory(inventory)
            _write_output(payload, args.out)
            return 0

        if args.command == "capture":
            write_stdout = args.out_dir is None and (
                args.out is None or args.out == "-"
            )
            out_file = None if (args.out is None or args.out == "-") else Path(args.out)
            result = run_capture(
                targets=args.targets,
                profile_name=args.profile,
                allowlist_path=(
                    Path(args.allowlist) if args.allowlist is not None else None
                ),
                dry_run=args.dry_run,
                fixture_xml_path=(
                    Path(args.fixture_xml) if args.fixture_xml is not None else None
                ),
                out_dir=Path(args.out_dir) if args.out_dir is not None else None,
                out_file=out_file,
            )
            if write_stdout:
                _write_output(result.payload, "-")
            return 0

        if args.command == "profile":
            if args.profile_command == "list":
                profiles = [profile_to_dict(p) for p in list_profiles()]
                _write_output(serialize_json_bytes({"profiles": profiles}), args.out)
                return 0
            if args.profile_command == "show":
                profile = resolve_profile(args.profile)
                _write_output(serialize_profile(profile), args.out)
                return 0
            if args.profile_command == "validate":
                profile = load_profile_file(Path(args.path))
                payload_dict = {"valid": True, **profile_to_dict(profile)}
                _write_output(serialize_json_bytes(payload_dict), args.out)
                return 0
            raise UsageError(f"Unknown profile command: {args.profile_command}")

        if args.command == "baseline":
            if args.baseline_command == "set":
                write_baseline_file(Path(args.inventory), Path(args.out))
                return 0
            if args.baseline_command == "show":
                payload = show_baseline_file(Path(args.baseline))
                _write_output(payload, args.out)
                return 0
            raise UsageError(f"Unknown baseline command: {args.baseline_command}")

        if args.command == "diff":
            result = diff_inventory_files(
                Path(args.baseline),
                Path(args.current),
                allow_version_mismatch=args.allow_version_mismatch,
                ingested_at=args.ingested_at,
            )
            _write_output(result.payload, args.out)
            return result.exit_code

        raise UsageError(f"Unknown command: {args.command}")
    except (UsageError, NmapParseError, ScanExecutionError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return exc.exit_code


if __name__ == "__main__":
    raise SystemExit(main())
