from __future__ import annotations

from datetime import datetime, timezone

import pytest
from pydantic import ValidationError

from privacy_aware.models import (
    EvidenceKind,
    EvidenceRecord,
    EvidenceStatus,
    SoftwareComponent,
)


def _base_evidence() -> dict[str, object]:
    return {
        "id": "evidence-1",
        "kind": EvidenceKind.EMPIRICAL_EVALUATION,
        "type": "membership_inference",
        "version": "1",
        "status": EvidenceStatus.EMPIRICALLY_EVALUATED,
        "evaluator": SoftwareComponent(name="tester", version="1"),
        "observed_at": datetime(2026, 1, 1, tzinfo=timezone.utc),
        "scope": "all records",
        "adversary_assumptions": ["black-box access"],
        "result": {"auc": 0.5},
        "limitations": ["Artificial fixture"],
    }


def test_empirical_evidence_requires_threat_model() -> None:
    with pytest.raises(ValidationError, match="threat_model"):
        EvidenceRecord.model_validate(_base_evidence())


def test_formal_evidence_requires_full_formal_claim() -> None:
    value = _base_evidence()
    value.update(
        {
            "kind": EvidenceKind.FORMAL_PRIVACY_CLAIM,
            "status": EvidenceStatus.FORMAL_CLAIM_DOCUMENTED,
            "threat_model": None,
        }
    )
    with pytest.raises(ValidationError, match="formal_claim"):
        EvidenceRecord.model_validate(value)


def test_expiry_must_follow_observation() -> None:
    value = _base_evidence()
    value["threat_model"] = "declared"
    value["expires_at"] = datetime(2025, 1, 1, tzinfo=timezone.utc)
    with pytest.raises(ValidationError, match="later"):
        EvidenceRecord.model_validate(value)


def test_timestamps_require_timezone_and_normalize_to_utc() -> None:
    value = _base_evidence()
    value["threat_model"] = "declared"
    value["observed_at"] = datetime(2026, 1, 1)
    with pytest.raises(ValidationError, match="timezone"):
        EvidenceRecord.model_validate(value)

    value["observed_at"] = datetime.fromisoformat("2026-01-01T05:00:00+05:00")
    record = EvidenceRecord.model_validate(value)
    assert record.observed_at == datetime(2026, 1, 1, tzinfo=timezone.utc)
