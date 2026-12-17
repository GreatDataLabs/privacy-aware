from __future__ import annotations

from pathlib import Path

import pytest

from privacy_aware.errors import FingerprintError
from privacy_aware.fingerprints import hash_file, inspect_dataset
from privacy_aware.models import FingerprintKind


def test_csv_exact_and_schema_fingerprints(dataset_path: Path) -> None:
    result = inspect_dataset(dataset_path)
    assert result.artifact_format == "csv"
    assert result.record_count == 2
    assert [item.kind for item in result.fingerprints] == [
        FingerprintKind.ARTIFACT_BYTES,
        FingerprintKind.SCHEMA,
    ]


def test_exact_fingerprint_changes_with_one_byte(dataset_path: Path) -> None:
    before = hash_file(dataset_path)[0]
    dataset_path.write_text("id,group,value\n1,A,10\n2,B,21\n", encoding="utf-8", newline="\n")
    after = hash_file(dataset_path)[0]
    assert before != after


def test_directory_manifest_is_stable_and_sorted(tmp_path: Path) -> None:
    directory = tmp_path / "dataset"
    directory.mkdir()
    (directory / "z.csv").write_text("z\n1\n", encoding="utf-8")
    (directory / "a.csv").write_text("a\n2\n", encoding="utf-8")
    first = inspect_dataset(directory)
    second = inspect_dataset(directory)
    assert first.fingerprints == second.fingerprints
    assert [item.path for item in first.artifacts] == ["a.csv", "z.csv"]


def test_directory_manifest_detects_add_delete_rename_and_replacement(tmp_path: Path) -> None:
    directory = tmp_path / "dataset"
    directory.mkdir()
    first_file = directory / "first.csv"
    first_file.write_text("id\n1\n", encoding="utf-8")

    def digest() -> str:
        return inspect_dataset(directory).fingerprints[0].digest

    initial = digest()
    added_file = directory / "added.csv"
    added_file.write_text("id\n2\n", encoding="utf-8")
    added = digest()
    added_file.unlink()
    deleted = digest()
    first_file.rename(directory / "renamed.csv")
    renamed = digest()
    (directory / "renamed.csv").write_text("id\n9\n", encoding="utf-8")
    replaced = digest()

    assert initial != added
    assert deleted == initial
    assert renamed != initial
    assert replaced != renamed


def test_directory_manifest_rejects_symlink_entries(tmp_path: Path) -> None:
    directory = tmp_path / "dataset"
    directory.mkdir()
    outside = tmp_path / "outside.csv"
    outside.write_text("id\n1\n", encoding="utf-8")
    link = directory / "linked.csv"
    try:
        link.symlink_to(outside)
    except OSError:
        pytest.skip("creating symlinks is not permitted on this Windows host")

    with pytest.raises(FingerprintError, match="symlinks are not supported"):
        inspect_dataset(directory)


def test_duplicate_csv_columns_are_rejected(tmp_path: Path) -> None:
    path = tmp_path / "duplicate.csv"
    path.write_text("id,id\n1,2\n", encoding="utf-8")
    with pytest.raises(FingerprintError, match="duplicate"):
        inspect_dataset(path)


def test_missing_dataset_is_rejected(tmp_path: Path) -> None:
    with pytest.raises(FingerprintError, match="does not exist"):
        inspect_dataset(tmp_path / "missing.csv")
