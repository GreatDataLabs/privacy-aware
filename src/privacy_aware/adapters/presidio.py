"""Normalize a privacy-safe summary exported from Microsoft Presidio Analyzer."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from pydantic import ValidationError as PydanticValidationError

from ..errors import EvidenceError
from ..fingerprints import hash_file
from ..jsonutil import load_json
from ..models import (
    EvidenceCategory,
    EvidenceKind,
    EvidenceRecord,
    EvidenceStatus,
    Fingerprint,
    FingerprintKind,
    SoftwareComponent,
)


class PresidioAdapter:
    """Import aggregate Presidio results without copying detected text into a passport."""

    name = "presidio"
    _required = {
        "presidio_version",
        "observed_at",
        "scope",
        "language",
        "entity_counts",
        "records_scanned",
        "analyzer_configuration",
        "limitations",
    }
    _allowed = _required | {"expires_at", "sample_description"}
    _sensitive_keys = {"text", "value", "snippet", "matched_text", "raw_record"}
    _allowed_configuration_keys = {
        "score_threshold",
        "recognizer_names",
        "entities",
        "configuration_digest",
        "nlp_engine",
        "context_enhancement",
    }

    @classmethod
    def _reject_sensitive_payloads(cls, value: Any, path: str = "$") -> None:
        if isinstance(value, dict):
            for key, nested in value.items():
                if str(key).casefold() in cls._sensitive_keys:
                    raise EvidenceError(
                        f"Presidio summary must not contain detected or source text ({path}.{key})"
                    )
                cls._reject_sensitive_payloads(nested, f"{path}.{key}")
        elif isinstance(value, list):
            for index, nested in enumerate(value):
                cls._reject_sensitive_payloads(nested, f"{path}[{index}]")

    def import_file(self, path: str | Path) -> EvidenceRecord:
        target = Path(path)
        raw: Any = load_json(target)
        if not isinstance(raw, dict):
            raise EvidenceError("Presidio export must be a JSON object")
        missing = self._required - set(raw)
        unknown = set(raw) - self._allowed
        if missing:
            raise EvidenceError(f"Presidio summary is missing fields: {sorted(missing)}")
        if unknown:
            raise EvidenceError(f"Presidio summary has unsupported fields: {sorted(unknown)}")
        self._reject_sensitive_payloads(raw)

        version = raw["presidio_version"]
        observed_at = raw["observed_at"]
        scope = raw["scope"]
        language = raw["language"]
        if not all(
            isinstance(value, str) and value for value in (version, observed_at, scope, language)
        ):
            raise EvidenceError(
                "presidio_version, observed_at, scope, and language must be non-empty strings"
            )
        counts = raw["entity_counts"]
        if not isinstance(counts, dict) or any(
            not isinstance(key, str)
            or not key
            or not isinstance(value, int)
            or isinstance(value, bool)
            or value < 0
            for key, value in counts.items()
        ):
            raise EvidenceError("entity_counts must map entity names to non-negative integers")
        records_scanned = raw["records_scanned"]
        if (
            not isinstance(records_scanned, int)
            or isinstance(records_scanned, bool)
            or records_scanned < 0
        ):
            raise EvidenceError("records_scanned must be a non-negative integer")
        configuration = raw["analyzer_configuration"]
        if not isinstance(configuration, dict):
            raise EvidenceError("analyzer_configuration must be an object")
        unknown_configuration = set(configuration) - self._allowed_configuration_keys
        if unknown_configuration:
            raise EvidenceError(
                "analyzer_configuration contains fields that are not safe for the aggregate "
                f"profile: {sorted(unknown_configuration)}"
            )
        limitations = raw["limitations"]
        if (
            not isinstance(limitations, list)
            or not limitations
            or any(not isinstance(value, str) or not value for value in limitations)
        ):
            raise EvidenceError("limitations must be a non-empty string array")

        digest, size = hash_file(target)
        normalized_limitations = list(limitations)
        normalized_limitations.append(
            "Entity non-detection does not establish that identifiers or sensitive data are absent; "
            "results depend on configured recognizers, language, thresholds, and sampled scope."
        )
        payload = {
            "id": f"urn:privacy-aware:evidence:sha256:{digest}",
            "kind": EvidenceKind.DIAGNOSTIC,
            "category": EvidenceCategory.DATA_CLASSIFICATION,
            "type": "presidio.entity-detection-summary",
            "version": "1",
            "status": EvidenceStatus.MECHANICALLY_COLLECTED,
            "evaluator": SoftwareComponent(
                name="microsoft-presidio",
                version=version,
                uri="https://microsoft.github.io/presidio/",
            ),
            "observed_at": observed_at,
            "expires_at": raw.get("expires_at"),
            "scope": scope,
            "configuration": {"language": language, **configuration},
            "sample_sizes": {"records_scanned": records_scanned},
            "result": {"entity_counts": counts},
            "limitations": normalized_limitations,
            "evidence_artifact": Fingerprint(
                kind=FingerprintKind.ARTIFACT_BYTES,
                digest=digest,
                scope=target.name,
                size_bytes=size,
            ),
            "source_uri": target.name,
            "extensions": {
                "org.privacyaware.presidio": {"sample_description": raw.get("sample_description")}
            },
        }
        try:
            return EvidenceRecord.model_validate(payload)
        except PydanticValidationError as exc:
            raise EvidenceError(f"Invalid normalized Presidio evidence: {exc}") from exc
