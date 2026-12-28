"""Schema validity and negative validation tests."""

from __future__ import annotations

import copy

import pytest
from jsonschema import Draft202012Validator

from net_exposure.errors import NmapParseError
from net_exposure.schema import (
    load_findings_envelope_schema,
    load_inventory_schema,
    validate_inventory,
)


def test_schemas_are_valid_draft_2020_12() -> None:
    inv_schema = load_inventory_schema()
    env_schema = load_findings_envelope_schema()

    Draft202012Validator.check_schema(inv_schema)
    Draft202012Validator.check_schema(env_schema)

    assert inv_schema["properties"]["schema_version"]["const"] == "1"
    assert env_schema["properties"]["envelope_version"]["const"] == "0"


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

    # Wrong schema_version
    bad_ver = copy.deepcopy(valid)
    bad_ver["schema_version"] = "2"
    with pytest.raises(NmapParseError):
        validate_inventory(bad_ver)
