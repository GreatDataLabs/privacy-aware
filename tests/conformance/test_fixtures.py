from __future__ import annotations

from pathlib import Path

import pytest
from pydantic import ValidationError as PydanticValidationError

from privacy_aware.errors import ValidationError
from privacy_aware.jsonutil import load_json
from privacy_aware.models import PassportDocument
from privacy_aware.schema import validate_schema

FIXTURES = Path(__file__).parents[2] / "specification" / "conformance"


@pytest.mark.parametrize("path", sorted((FIXTURES / "valid").glob("*.json")), ids=lambda p: p.name)
def test_valid_fixture(path: Path) -> None:
    value = load_json(path)
    validate_schema(value, "passport")
    PassportDocument.model_validate(value)


@pytest.mark.parametrize(
    "path", sorted((FIXTURES / "invalid").glob("*.json")), ids=lambda p: p.name
)
def test_invalid_fixture(path: Path) -> None:
    value = load_json(path)
    with pytest.raises((ValueError, PydanticValidationError, ValidationError)):
        validate_schema(value, "passport")
        PassportDocument.model_validate(value)
