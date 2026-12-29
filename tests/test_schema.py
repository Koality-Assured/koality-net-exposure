"""Schema validity and negative validation tests."""

from __future__ import annotations

import copy

import pytest
from jsonschema import Draft202012Validator

from net_exposure.errors import NmapParseError
from net_exposure.schema import (
    load_findings_envelope_schema,
    load_inventory_schema,
    load_profile_schema,
    validate_inventory,
)


def test_schemas_are_valid_draft_2020_12() -> None:
    inv_schema = load_inventory_schema()
    env_schema = load_findings_envelope_schema()
    prof_schema = load_profile_schema()

    Draft202012Validator.check_schema(inv_schema)
    Draft202012Validator.check_schema(env_schema)
    Draft202012Validator.check_schema(prof_schema)

    assert inv_schema["properties"]["schema_version"]["const"] == "1"
    assert env_schema["properties"]["envelope_version"]["const"] == "0"
    assert prof_schema["properties"]["schema_version"]["const"] == "1"


def test_inventory_schema_rejects_invalid_documents() -> None:
    valid = {
        "schema_version": "1",
        "scan_metadata": {
            "scanner": "nmap",
            "nmap_version": "7.993",
            "xml_output_version": "1.05",
            "profile_hash": "0" * 64,
        },
        "hosts": [],
    }
    validate_inventory(valid)

    # Extra unknown top-level field
    bad_extra = copy.deepcopy(valid)
    bad_extra["unexpected"] = True
    with pytest.raises(NmapParseError):
        validate_inventory(bad_extra)

    # Invalid profile_hash format
    bad_hash = copy.deepcopy(valid)
    bad_hash["scan_metadata"]["profile_hash"] = "ABCDEF"
    with pytest.raises(NmapParseError):
        validate_inventory(bad_hash)

    # Trailing newline on profile_hash must be rejected strictly (\A...\Z)
    bad_hash_nl = copy.deepcopy(valid)
    bad_hash_nl["scan_metadata"]["profile_hash"] = "0" * 64 + "\n"
    with pytest.raises(NmapParseError):
        validate_inventory(bad_hash_nl)

    # Trailing newline on script sha256 must be rejected strictly (\A...\Z)
    bad_script_sha = copy.deepcopy(valid)
    bad_script_sha["hosts"] = [
        {
            "addresses": [{"addr": "192.0.2.1", "addrtype": "ipv4", "vendor": None}],
            "hostnames": [],
            "status": None,
            "ports": [],
            "host_scripts": [{"id": "s", "output": "x", "sha256": "a" * 64 + "\n"}],
        }
    ]
    with pytest.raises(NmapParseError):
        validate_inventory(bad_script_sha)

    # Negative elapsed_seconds must be rejected
    bad_elapsed = copy.deepcopy(valid)
    bad_elapsed["run_metadata"] = {"elapsed_seconds": -0.1}
    with pytest.raises(NmapParseError):
        validate_inventory(bad_elapsed)

    # Wrong schema_version
    bad_ver = copy.deepcopy(valid)
    bad_ver["schema_version"] = "2"
    with pytest.raises(NmapParseError):
        validate_inventory(bad_ver)
