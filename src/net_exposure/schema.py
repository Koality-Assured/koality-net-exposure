"""JSON Schema loading and validation helpers."""

from __future__ import annotations

import json
from functools import lru_cache
from importlib import resources
from pathlib import Path
from typing import Any

from jsonschema import Draft202012Validator

from net_exposure.errors import NmapParseError

_REPO_SCHEMAS_DIR = Path(__file__).resolve().parents[2] / "schemas"


def _load_schema_file(filename: str) -> dict[str, Any]:
    """Load a bundled schema file from package resources or repo schemas/."""
    try:
        pkg_file = resources.files("net_exposure").joinpath("schemas", filename)
        if pkg_file.is_file():
            return json.loads(pkg_file.read_text(encoding="utf-8"))
    except (FileNotFoundError, ModuleNotFoundError, OSError):
        pass

    repo_file = _REPO_SCHEMAS_DIR / filename
    if repo_file.is_file():
        return json.loads(repo_file.read_text(encoding="utf-8"))

    raise FileNotFoundError(f"Schema file not found: {filename}")


@lru_cache(maxsize=1)
def load_inventory_schema() -> dict[str, Any]:
    """Load the canonical inventory v1 JSON Schema."""
    return _load_schema_file("inventory-v1.schema.json")


@lru_cache(maxsize=1)
def load_findings_envelope_schema() -> dict[str, Any]:
    """Load the vendored frozen findings envelope v0 JSON Schema."""
    return _load_schema_file("findings-envelope-v0.schema.json")


@lru_cache(maxsize=1)
def _inventory_validator() -> Draft202012Validator:
    return Draft202012Validator(load_inventory_schema())


def validate_inventory(inventory: dict[str, Any]) -> None:
    """Validate an inventory mapping against inventory-v1.schema.json.

    Raises:
        NmapParseError: If validation fails.
    """
    errors = sorted(
        _inventory_validator().iter_errors(inventory),
        key=lambda e: (list(e.absolute_path), e.message),
    )
    if errors:
        first = errors[0]
        location = ".".join(str(p) for p in first.absolute_path) or "<root>"
        raise NmapParseError(
            f"Inventory failed schema v1 validation at {location}: {first.message}"
        )
