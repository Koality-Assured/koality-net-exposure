"""Command-line interface for koality-net-exposure (`nexscan`)."""

from __future__ import annotations

import argparse
import sys
from collections.abc import Sequence
from pathlib import Path

from net_exposure import __version__
from net_exposure.errors import NmapParseError, UsageError
from net_exposure.parser import (
    parse_nmap_xml,
    parse_nmap_xml_file,
    serialize_inventory,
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

    return parser


def _write_output(payload: bytes, out_target: str) -> None:
    if out_target == "-":
        sys.stdout.buffer.write(payload)
        sys.stdout.buffer.flush()
        return

    out_path = Path(out_target)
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

        raise UsageError(f"Unknown command: {args.command}")
    except UsageError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return exc.exit_code
    except NmapParseError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return exc.exit_code


if __name__ == "__main__":
    raise SystemExit(main())
