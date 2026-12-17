from __future__ import annotations

import json
from pathlib import Path

import pytest

from privacy_aware.asset import PrivacyAsset
from privacy_aware.errors import ValidationError
from privacy_aware.integrations.databricks import (
    load_databricks_snapshot,
    register_databricks_snapshot,
)
from privacy_aware.models import AssetType


def _descriptor(version: int = 42) -> dict[str, object]:
    return {
        "descriptor_version": "0.1",
        "workspace_id": "workspace-1",
        "metastore_id": "metastore-1",
        "catalog_name": "privacy_pilot",
        "schema_name": "assurance",
        "table_name": "customers",
        "table_id": "table-123",
        "delta_version": version,
        "snapshot_timestamp": "2026-12-17T15:00:00Z",
        "record_count": 100,
    }


def test_databricks_descriptor_registers_exact_delta_version(tmp_path: Path) -> None:
    descriptor_path = tmp_path / "snapshot.json"
    descriptor_path.write_text(json.dumps(_descriptor()), encoding="utf-8")

    descriptor = load_databricks_snapshot(descriptor_path)
    asset = register_databricks_snapshot(descriptor)
    output = tmp_path / "asset.json"
    asset.save(output)
    loaded = PrivacyAsset.load(output)

    assert loaded.identity.asset_type == AssetType.LAKEHOUSE_TABLE
    assert loaded.identity.immutable_snapshot_id == "databricks:delta:table-123:version:42"
    assert loaded.identity.version == "delta-v42"
    assert loaded.identity.fingerprints == []
    assert loaded.identity.platform_identifier is not None


def test_delta_version_change_changes_snapshot_identity(tmp_path: Path) -> None:
    identities = []
    for version in (42, 43):
        path = tmp_path / f"snapshot-{version}.json"
        path.write_text(json.dumps(_descriptor(version)), encoding="utf-8")
        identities.append(
            register_databricks_snapshot(
                load_databricks_snapshot(path)
            ).identity.immutable_snapshot_id
        )
    assert identities[0] != identities[1]


def test_missing_platform_identity_is_rejected(tmp_path: Path) -> None:
    value = _descriptor()
    del value["table_id"]
    path = tmp_path / "invalid.json"
    path.write_text(json.dumps(value), encoding="utf-8")
    with pytest.raises(ValidationError, match="Invalid Databricks snapshot descriptor"):
        load_databricks_snapshot(path)
