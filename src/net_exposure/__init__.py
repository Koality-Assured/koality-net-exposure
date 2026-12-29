"""Deterministic nmap exposure inventory with baseline drift detection."""

from __future__ import annotations

__version__ = "0.1.0"

from net_exposure.diff import diff_inventories, diff_inventory_files
from net_exposure.errors import NmapParseError, ScanExecutionError, UsageError
from net_exposure.parser import parse_nmap_xml, parse_nmap_xml_file, serialize_inventory
from net_exposure.profiles import load_profile, load_profile_file, validate_profile
from net_exposure.schema import (
    load_findings_envelope_schema,
    load_inventory_schema,
    load_profile_schema,
    validate_findings_envelope,
    validate_inventory,
)

__all__ = [
    "__version__",
    "NmapParseError",
    "ScanExecutionError",
    "UsageError",
    "diff_inventories",
    "diff_inventory_files",
    "load_findings_envelope_schema",
    "load_inventory_schema",
    "load_profile",
    "load_profile_file",
    "load_profile_schema",
    "parse_nmap_xml",
    "parse_nmap_xml_file",
    "serialize_inventory",
    "validate_findings_envelope",
    "validate_inventory",
    "validate_profile",
]
