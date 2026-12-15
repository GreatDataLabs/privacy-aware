from __future__ import annotations

import json
from pathlib import Path

import pyarrow as pa
import pyarrow.parquet as pq
import pytest

from privacy_aware.errors import FingerprintError
from privacy_aware.fingerprints import inspect_dataset
from privacy_aware.models import FingerprintKind


def test_jsonl_schema_and_count(tmp_path: Path) -> None:
    path = tmp_path / "records.jsonl"
    path.write_text(
        "\n".join(
            [
                json.dumps({"id": 1, "active": True, "note": None}),
                json.dumps({"id": 2.5, "active": False, "tags": ["x"]}),
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    result = inspect_dataset(path)
    assert result.record_count == 2
    assert result.fingerprints[-1].kind == FingerprintKind.SCHEMA


def test_json_array_object_and_scalar(tmp_path: Path) -> None:
    array = tmp_path / "array.json"
    array.write_text('[{"id":1},{"id":2}]', encoding="utf-8")
    assert inspect_dataset(array).record_count == 2
    obj = tmp_path / "object.json"
    obj.write_text('{"id":1}', encoding="utf-8")
    assert inspect_dataset(obj).record_count == 1
    scalar = tmp_path / "scalar.json"
    scalar.write_text("42", encoding="utf-8")
    assert inspect_dataset(scalar).record_count is None


def test_invalid_jsonl_record_is_rejected(tmp_path: Path) -> None:
    path = tmp_path / "records.jsonl"
    path.write_text("[1, 2]\n", encoding="utf-8")
    with pytest.raises(FingerprintError, match="not an object"):
        inspect_dataset(path)


def test_parquet_metadata_fingerprint(tmp_path: Path) -> None:
    path = tmp_path / "dataset.parquet"
    pq.write_table(pa.table({"id": [1, 2], "name": ["a", "b"]}), path)
    result = inspect_dataset(path)
    assert result.record_count == 2
    assert any(item.kind == FingerprintKind.SCHEMA for item in result.fingerprints)


def test_binary_file_has_only_exact_fingerprint(tmp_path: Path) -> None:
    path = tmp_path / "dataset.bin"
    path.write_bytes(b"\x00\x01")
    result = inspect_dataset(path)
    assert len(result.fingerprints) == 1
    assert result.artifact_format == "bin"
