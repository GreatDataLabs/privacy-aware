"""Offline import contract for Databricks Unity Catalog Delta snapshots."""

from __future__ import annotations

from datetime import datetime
from pathlib import Path

from pydantic import Field, field_validator
from pydantic import ValidationError as PydanticValidationError

from ..asset import PrivacyAsset
from ..errors import ValidationError
from ..jsonutil import load_json
from ..models import AssetType, StrictModel, normalize_utc


class DatabricksDeltaSnapshot(StrictModel):
    """Privacy-safe metadata exported from an authorized Databricks workspace."""

    descriptor_version: str = Field(pattern=r"^0\.1$")
    workspace_id: str = Field(min_length=1, max_length=512)
    metastore_id: str = Field(min_length=1, max_length=512)
    catalog_name: str = Field(min_length=1, max_length=255)
    schema_name: str = Field(min_length=1, max_length=255)
    table_name: str = Field(min_length=1, max_length=255)
    table_id: str = Field(min_length=1, max_length=512)
    delta_version: int = Field(ge=0)
    snapshot_timestamp: datetime
    record_count: int | None = Field(default=None, ge=0)
    owner_references: list[str] = Field(default_factory=list)
    steward_references: list[str] = Field(default_factory=list)
    upstream_asset_references: list[str] = Field(default_factory=list)

    _utc_snapshot_timestamp = field_validator("snapshot_timestamp")(normalize_utc)

    @field_validator(
        "workspace_id",
        "metastore_id",
        "catalog_name",
        "schema_name",
        "table_name",
        "table_id",
    )
    @classmethod
    def reject_control_characters(cls, value: str) -> str:
        if any(ord(character) < 32 or ord(character) == 127 for character in value):
            raise ValueError("Databricks identifiers cannot contain control characters")
        return value

    @property
    def full_name(self) -> str:
        return f"{self.catalog_name}.{self.schema_name}.{self.table_name}"

    @property
    def immutable_snapshot_id(self) -> str:
        return f"databricks:delta:{self.table_id}:version:{self.delta_version}"

    @property
    def platform_identifier(self) -> str:
        return (
            f"databricks:workspace:{self.workspace_id}:metastore:{self.metastore_id}:"
            f"table:{self.full_name}"
        )


def load_databricks_snapshot(path: str | Path) -> DatabricksDeltaSnapshot:
    """Load a strict descriptor without contacting or authenticating to Databricks."""

    try:
        return DatabricksDeltaSnapshot.model_validate(load_json(path))
    except PydanticValidationError as exc:
        raise ValidationError(f"Invalid Databricks snapshot descriptor: {exc}") from exc


def register_databricks_snapshot(
    descriptor: DatabricksDeltaSnapshot,
    *,
    assessment_scope: str = "entire_artifact",
) -> PrivacyAsset:
    """Create a platform-bound asset registration from an exported Delta snapshot descriptor."""

    return PrivacyAsset.from_snapshot(
        name=descriptor.full_name,
        version=f"delta-v{descriptor.delta_version}",
        asset_id=f"urn:databricks:table:{descriptor.table_id}",
        asset_type=AssetType.LAKEHOUSE_TABLE,
        artifact_format="delta",
        created_at=descriptor.snapshot_timestamp,
        record_count=descriptor.record_count,
        assessment_scope=assessment_scope,
        immutable_snapshot_id=descriptor.immutable_snapshot_id,
        platform_identifier=descriptor.platform_identifier,
        owner_references=descriptor.owner_references,
        steward_references=descriptor.steward_references,
        upstream_asset_references=descriptor.upstream_asset_references,
    )
