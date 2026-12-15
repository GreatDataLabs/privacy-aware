from __future__ import annotations

import json
from pathlib import Path

import pytest

from privacy_aware.adapters.anonymeter import AnonymeterAdapter
from privacy_aware.adapters.generic import GenericEvidenceAdapter
from privacy_aware.errors import EvidenceError
from privacy_aware.evidence import get_adapter
from privacy_aware.models import EvidenceKind, EvidenceStatus


def test_anonymeter_adapter_preserves_empirical_semantics(anonymeter_report: Path) -> None:
    evidence = AnonymeterAdapter().import_file(anonymeter_report)
    assert evidence.kind == EvidenceKind.EMPIRICAL_EVALUATION
    assert evidence.status == EvidenceStatus.EMPIRICALLY_EVALUATED
    assert evidence.result["risk"] == 0.1
    assert evidence.formal_claim is None
    assert evidence.evidence_artifact is not None


def test_anonymeter_adapter_requires_assumptions(anonymeter_report: Path) -> None:
    value = json.loads(anonymeter_report.read_text(encoding="utf-8"))
    value.pop("adversary_assumptions")
    anonymeter_report.write_text(json.dumps(value), encoding="utf-8")
    with pytest.raises(EvidenceError, match="adversary_assumptions"):
        AnonymeterAdapter().import_file(anonymeter_report)


def test_anonymeter_adapter_rejects_out_of_range_risk(anonymeter_report: Path) -> None:
    value = json.loads(anonymeter_report.read_text(encoding="utf-8"))
    value["risk"] = 1.1
    anonymeter_report.write_text(json.dumps(value), encoding="utf-8")
    with pytest.raises(EvidenceError, match="between 0 and 1"):
        AnonymeterAdapter().import_file(anonymeter_report)


def test_generic_adapter_round_trip(anonymeter_report: Path) -> None:
    normalized = AnonymeterAdapter().import_file(anonymeter_report)
    path = anonymeter_report.with_name("normalized.json")
    value = normalized.model_dump(mode="json")
    value["evidence_artifact"] = None
    value["source_uri"] = None
    path.write_text(json.dumps(value), encoding="utf-8")
    imported = GenericEvidenceAdapter().import_file(path)
    assert imported.id == normalized.id
    assert imported.evidence_artifact is not None


def test_unknown_adapter_is_rejected() -> None:
    with pytest.raises(EvidenceError, match="Unknown evidence adapter"):
        get_adapter("does-not-exist")


@pytest.mark.parametrize("value", [[], "text", 42])
def test_generic_adapter_requires_object(tmp_path: Path, value: object) -> None:
    path = tmp_path / "generic.json"
    path.write_text(json.dumps(value), encoding="utf-8")
    with pytest.raises(EvidenceError, match="JSON object"):
        GenericEvidenceAdapter().import_file(path)


def test_generic_adapter_rejects_invalid_record(tmp_path: Path) -> None:
    path = tmp_path / "generic.json"
    path.write_text('{"id":"not-enough-fields"}', encoding="utf-8")
    with pytest.raises(EvidenceError, match="Invalid generic evidence"):
        GenericEvidenceAdapter().import_file(path)


@pytest.mark.parametrize(
    ("change", "message"),
    [
        ({"evaluation_type": "unknown"}, "evaluation_type"),
        ({"observed_at": ""}, "requires"),
        ({"risk": "high"}, "numeric risk"),
    ],
)
def test_anonymeter_rejects_invalid_core_fields(
    anonymeter_report: Path,
    change: dict[str, object],
    message: str,
) -> None:
    value = json.loads(anonymeter_report.read_text(encoding="utf-8"))
    value.update(change)
    anonymeter_report.write_text(json.dumps(value), encoding="utf-8")
    with pytest.raises(EvidenceError, match=message):
        AnonymeterAdapter().import_file(anonymeter_report)


def test_anonymeter_imports_scalar_risk_as_inconclusive(anonymeter_report: Path) -> None:
    value = json.loads(anonymeter_report.read_text(encoding="utf-8"))
    value["risk"] = 0.2
    value["inconclusive"] = True
    anonymeter_report.write_text(json.dumps(value), encoding="utf-8")
    record = AnonymeterAdapter().import_file(anonymeter_report)
    assert record.status == EvidenceStatus.INCONCLUSIVE
    assert record.uncertainty is None
