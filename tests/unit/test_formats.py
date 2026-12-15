from __future__ import annotations

from pathlib import Path

import pytest

from privacy_aware.errors import ValidationError
from privacy_aware.formats import load_json_or_yaml
from privacy_aware.verification import load_trust_store


def test_load_yaml_and_json(tmp_path: Path) -> None:
    yaml_path = tmp_path / "value.yaml"
    yaml_path.write_text("value: 1\n", encoding="utf-8")
    assert load_json_or_yaml(yaml_path) == {"value": 1}
    json_path = tmp_path / "value.json"
    json_path.write_text('{"value": 2}', encoding="utf-8")
    assert load_json_or_yaml(json_path) == {"value": 2}


def test_duplicate_yaml_key_is_rejected(tmp_path: Path) -> None:
    path = tmp_path / "duplicate.yaml"
    path.write_text("value: 1\nvalue: 2\n", encoding="utf-8")
    with pytest.raises(ValidationError, match="Duplicate YAML"):
        load_json_or_yaml(path)


def test_invalid_trust_store_is_rejected(tmp_path: Path) -> None:
    path = tmp_path / "trust.json"
    path.write_text('{"trust_store_version":"9"}', encoding="utf-8")
    with pytest.raises(ValidationError, match="Invalid trust store"):
        load_trust_store(path)
