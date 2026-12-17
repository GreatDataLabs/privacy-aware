"""Version-bound enterprise data and AI asset registration."""

from __future__ import annotations

import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from pydantic import ValidationError as PydanticValidationError

from .errors import ValidationError
from .fingerprints import inspect_dataset
from .jsonutil import load_json, write_json
from .models import AssetIdentity, AssetType
from .schema import validate_schema


class PrivacyAsset:
    """Convenience wrapper around a strictly version-bound ``AssetIdentity``."""

    def __init__(self, identity: AssetIdentity, *, source_path: Path | None = None) -> None:
        self.identity = identity
        self.source_path = source_path

    @classmethod
    def from_file(
        cls,
        path: str | Path,
        *,
        name: str,
        version: str,
        asset_type: str | AssetType = AssetType.STRUCTURED_DATASET,
        asset_id: str | None = None,
        assessment_scope: str = "entire_artifact",
        immutable_snapshot_id: str | None = None,
        platform_identifier: str | None = None,
        owner_references: list[str] | None = None,
        steward_references: list[str] | None = None,
        upstream_asset_references: list[str] | None = None,
        downstream_asset_references: list[str] | None = None,
    ) -> PrivacyAsset:
        target = Path(path)
        inspection = inspect_dataset(target)
        created_at = datetime.fromtimestamp(target.stat().st_mtime, tz=timezone.utc)
        identity = AssetIdentity(
            id=asset_id or f"urn:uuid:{uuid.uuid4()}",
            name=name,
            version=version,
            asset_type=AssetType(asset_type),
            artifact_format=inspection.artifact_format,
            created_at=created_at,
            record_count=inspection.record_count,
            assessment_scope=assessment_scope,
            immutable_snapshot_id=immutable_snapshot_id,
            platform_identifier=platform_identifier,
            owner_references=owner_references or [],
            steward_references=steward_references or [],
            upstream_asset_references=upstream_asset_references or [],
            downstream_asset_references=downstream_asset_references or [],
            fingerprints=inspection.fingerprints,
            artifacts=inspection.artifacts,
        )
        return cls(identity)

    @classmethod
    def from_snapshot(
        cls,
        *,
        name: str,
        version: str,
        immutable_snapshot_id: str,
        platform_identifier: str,
        artifact_format: str,
        created_at: datetime,
        asset_type: str | AssetType = AssetType.LAKEHOUSE_TABLE,
        asset_id: str | None = None,
        record_count: int | None = None,
        assessment_scope: str = "entire_artifact",
        owner_references: list[str] | None = None,
        steward_references: list[str] | None = None,
        upstream_asset_references: list[str] | None = None,
        downstream_asset_references: list[str] | None = None,
    ) -> PrivacyAsset:
        """Register an externally immutable snapshot without asserting local byte integrity."""

        identity = AssetIdentity(
            id=asset_id or f"urn:uuid:{uuid.uuid4()}",
            name=name,
            version=version,
            asset_type=AssetType(asset_type),
            artifact_format=artifact_format,
            created_at=created_at,
            record_count=record_count,
            assessment_scope=assessment_scope,
            immutable_snapshot_id=immutable_snapshot_id,
            platform_identifier=platform_identifier,
            owner_references=owner_references or [],
            steward_references=steward_references or [],
            upstream_asset_references=upstream_asset_references or [],
            downstream_asset_references=downstream_asset_references or [],
        )
        return cls(identity)

    @classmethod
    def load(cls, path: str | Path) -> PrivacyAsset:
        target = Path(path)
        raw: Any = load_json(target)
        if not isinstance(raw, dict):
            raise ValidationError("Asset registration must be a JSON object")
        validate_schema(raw, "asset")
        try:
            identity = AssetIdentity.model_validate(raw)
        except PydanticValidationError as exc:
            raise ValidationError(f"Asset registration is invalid: {exc}") from exc
        return cls(identity, source_path=target)

    def save(self, path: str | Path) -> None:
        value = self.identity.model_dump(mode="json")
        validate_schema(value, "asset")
        target = Path(path)
        write_json(target, value)
        self.source_path = target
