"""Deterministic nmap exposure inventory with baseline drift detection."""

from __future__ import annotations

__version__ = "0.1.0"

from net_exposure.baseline import (
    append_baseline_record,
    get_baseline_history,
    load_baseline_inventory,
    show_baseline_record,
    verify_baseline_store,
)
from net_exposure.diff import diff_inventories, diff_inventory_files
from net_exposure.errors import (
    BaselineIntegrityError,
    NmapParseError,
    ScanExecutionError,
    UsageError,
)
from net_exposure.parser import parse_nmap_xml, parse_nmap_xml_file, serialize_inventory
from net_exposure.profiles import load_profile, load_profile_file, validate_profile
from net_exposure.schema import (
    load_baseline_record_schema,
    load_findings_envelope_schema,
    load_inventory_schema,
    load_profile_schema,
    validate_baseline_record,
    validate_findings_envelope,
    validate_inventory,
)

__all__ = [
    "__version__",
    "BaselineIntegrityError",
    "NmapParseError",
    "ScanExecutionError",
    "UsageError",
    "append_baseline_record",
    "diff_inventories",
    "diff_inventory_files",
    "get_baseline_history",
    "load_baseline_inventory",
    "load_baseline_record_schema",
    "load_findings_envelope_schema",
    "load_inventory_schema",
    "load_profile",
    "load_profile_file",
    "load_profile_schema",
    "parse_nmap_xml",
    "parse_nmap_xml_file",
    "serialize_inventory",
    "show_baseline_record",
    "validate_baseline_record",
    "validate_findings_envelope",
    "validate_inventory",
    "validate_profile",
    "verify_baseline_store",
]
