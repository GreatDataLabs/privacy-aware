from __future__ import annotations

import math

import pytest

from privacy_aware.errors import ValidationError
from privacy_aware.jsonutil import canonicalize, loads_json


def test_strict_json_rejects_duplicate_keys() -> None:
    with pytest.raises(ValidationError, match="Duplicate"):
        loads_json('{"a": 1, "a": 2}')


@pytest.mark.parametrize("value", ["NaN", "Infinity", "-Infinity"])
def test_strict_json_rejects_nonfinite_numbers(value: str) -> None:
    with pytest.raises(ValidationError, match="Non-finite"):
        loads_json(f'{{"value": {value}}}')


def test_canonicalization_is_deterministic() -> None:
    assert canonicalize({"b": 1, "a": 2}) == b'{"a":2,"b":1}'


def test_canonicalization_rejects_nonfinite_python_value() -> None:
    with pytest.raises(ValidationError):
        canonicalize({"value": math.inf})
