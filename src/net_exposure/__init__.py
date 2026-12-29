"""Deterministic nmap exposure inventory with baseline drift detection."""

from __future__ import annotations

__version__ = "0.1.0"

from net_exposure.errors import NmapParseError, ScanExecutionError, UsageError
from net_exposure.parser import parse_nmap_xml, parse_nmap_xml_file, serialize_inventory
from net_exposure.schema import (
    load_findings_envelope_schema,
    load_inventory_schema,
    validate_inventory,
)

__all__ = [
    "__version__",
    "NmapParseError",
    "ScanExecutionError",
    "UsageError",
    "load_findings_envelope_schema",
    "load_inventory_schema",
    "parse_nmap_xml",
    "parse_nmap_xml_file",
    "serialize_inventory",
    "validate_inventory",
]
