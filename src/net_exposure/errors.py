"""Typed exception hierarchy mapping directly to documented CLI exit codes."""

from __future__ import annotations


class UsageError(Exception):
    """Configuration, argument, or input-path error (exit code 2)."""

    exit_code = 2


class NmapParseError(Exception):
    """Malformed, unsafe, or non-conforming nmap XML error (exit code 3)."""

    exit_code = 3


class ScanExecutionError(Exception):
    """Live scan execution failure or missing nmap binary (exit code 3)."""

    exit_code = 3


class BaselineIntegrityError(Exception):
    """Baseline store corruption, tampering, or hash-chain verification failure (exit code 3)."""

    exit_code = 3
