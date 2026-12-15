"""Adapter for an already-normalized Open Privacy Evidence JSON record."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from pydantic import ValidationError as PydanticValidationError

from ..errors import EvidenceError
from ..fingerprints import hash_file
from ..jsonutil import load_json
from ..models import EvidenceRecord, Fingerprint, FingerprintKind
from ..schema import validate_schema


class GenericEvidenceAdapter:
    name = "generic"

    def import_file(self, path: str | Path) -> EvidenceRecord:
        target = Path(path)
        value: Any = load_json(target)
        if isinstance(value, dict) and set(value) == {"evidence"}:
            value = value["evidence"]
        if not isinstance(value, dict):
            raise EvidenceError("Generic evidence report must be a JSON object")
        digest, size = hash_file(target)
        value = dict(value)
        value["evidence_artifact"] = Fingerprint(
            kind=FingerprintKind.ARTIFACT_BYTES,
            digest=digest,
            scope=target.name,
            size_bytes=size,
        ).model_dump(mode="json")
        value["source_uri"] = target.name
        try:
            record = EvidenceRecord.model_validate(value)
            serialized = record.model_dump(mode="json")
            validate_schema(serialized, "evidence")
            return record
        except (PydanticValidationError, ValueError) as exc:
            raise EvidenceError(f"Invalid generic evidence report: {exc}") from exc
