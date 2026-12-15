from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path

import pytest

from privacy_aware import PrivacyAsset, PrivacyPassport, evaluate_release, verify
from privacy_aware.errors import EvidenceError
from privacy_aware.evidence import import_evidence
from privacy_aware.models import (
    CheckStatus,
    EvidenceCategory,
    Party,
    PolicyStatus,
    PrivacyClaim,
    TrustedIssuer,
    TrustStore,
)


def test_asset_registration_round_trip(dataset_path: Path, tmp_path: Path) -> None:
    asset = PrivacyAsset.from_file(
        dataset_path,
        name="customer-analytics",
        version="2026-12-15",
        asset_type="sensitive_production_dataset",
        owner_references=["team:data-governance"],
    )
    path = tmp_path / "asset.json"
    asset.save(path)
    loaded = PrivacyAsset.load(path)
    assert loaded.identity.id == asset.identity.id
    assert loaded.identity.asset_type.value == "sensitive_production_dataset"
    assert loaded.identity.owner_references == ["team:data-governance"]


def test_presidio_summary_is_normalized_without_detected_text(tmp_path: Path) -> None:
    path = tmp_path / "presidio-summary.json"
    path.write_text(
        json.dumps(
            {
                "presidio_version": "2.2.360",
                "observed_at": "2026-12-15T12:00:00Z",
                "scope": "approved 500-row sample",
                "language": "en",
                "entity_counts": {"EMAIL_ADDRESS": 4, "PHONE_NUMBER": 1},
                "records_scanned": 500,
                "analyzer_configuration": {"score_threshold": 0.7},
                "limitations": ["Only the approved sample was scanned."],
            }
        ),
        encoding="utf-8",
    )
    record = import_evidence(path, adapter="presidio")
    assert record.category == EvidenceCategory.DATA_CLASSIFICATION
    assert record.result == {"entity_counts": {"EMAIL_ADDRESS": 4, "PHONE_NUMBER": 1}}
    assert "text" not in record.model_dump_json().lower()


def test_presidio_adapter_rejects_source_text(tmp_path: Path) -> None:
    path = tmp_path / "unsafe-presidio.json"
    path.write_text(
        json.dumps(
            {
                "presidio_version": "2.2.360",
                "observed_at": "2026-12-15T12:00:00Z",
                "scope": "one record",
                "language": "en",
                "entity_counts": {"EMAIL_ADDRESS": 1},
                "records_scanned": 1,
                "analyzer_configuration": {"text": "person@example.test"},
                "limitations": ["fixture"],
            }
        ),
        encoding="utf-8",
    )
    with pytest.raises(EvidenceError, match="must not contain"):
        import_evidence(path, adapter="presidio")


@pytest.mark.parametrize(
    ("mutation", "message"),
    [
        (lambda value: value.pop("scope"), "missing fields"),
        (lambda value: value.update({"unexpected": True}), "unsupported fields"),
        (lambda value: value.update({"language": ""}), "non-empty strings"),
        (lambda value: value.update({"entity_counts": {"EMAIL_ADDRESS": -1}}), "entity_counts"),
        (lambda value: value.update({"records_scanned": -1}), "records_scanned"),
        (lambda value: value.update({"analyzer_configuration": []}), "analyzer_configuration"),
        (
            lambda value: value.update(
                {"analyzer_configuration": {"custom_deny_list": ["secret"]}}
            ),
            "not safe",
        ),
        (lambda value: value.update({"limitations": []}), "limitations"),
    ],
)
def test_presidio_summary_validation_errors(tmp_path: Path, mutation: object, message: str) -> None:
    value = {
        "presidio_version": "2.2.360",
        "observed_at": "2026-12-15T12:00:00Z",
        "scope": "approved sample",
        "language": "en",
        "entity_counts": {"EMAIL_ADDRESS": 1},
        "records_scanned": 10,
        "analyzer_configuration": {"score_threshold": 0.7},
        "limitations": ["sample only"],
    }
    mutation(value)  # type: ignore[operator]
    path = tmp_path / "invalid-presidio.json"
    path.write_text(json.dumps(value), encoding="utf-8")
    with pytest.raises(EvidenceError, match=message):
        import_evidence(path, adapter="presidio")


def test_presidio_summary_must_be_an_object(tmp_path: Path) -> None:
    path = tmp_path / "presidio-list.json"
    path.write_text("[]", encoding="utf-8")
    with pytest.raises(EvidenceError, match="JSON object"):
        import_evidence(path, adapter="presidio")


def test_release_gate_is_bound_to_context(passport: PrivacyPassport) -> None:
    passport.document.context.purpose = "model evaluation"
    passport.document.context.destination = "internal sandbox"
    claim = PrivacyClaim(
        id="claim:disclosure-risk-reviewed",
        claim_type="disclosure-risk-reviewed",
        subject_asset_id=passport.document.asset.id,
        subject_asset_version=passport.document.asset.version,
        scope="entire artifact",
        issuer=Party(id="privacy-review-board", role="reviewer"),
        supporting_evidence_ids=[passport.document.evidence[0].id],
        limitations=["Bound to the declared evaluation context."],
        applicability_conditions={"purpose": "model evaluation"},
        issued_at=datetime(2026, 12, 15, tzinfo=timezone.utc),
    )
    passport.add_claim(claim)
    policy = {
        "policy_version": "0.1",
        "policy_id": "internal-evaluation",
        "context": {
            "purpose": "model evaluation",
            "destination": "internal sandbox",
        },
        "evidence": {"required_categories": ["disclosure_risk_assessment"]},
    }
    allowed = evaluate_release(
        passport=passport,
        policy=policy,
        purpose="model evaluation",
        destination="internal sandbox",
    )
    denied = evaluate_release(
        passport=passport,
        policy=policy,
        purpose="model training",
        destination="external partner",
    )
    assert allowed.status == PolicyStatus.PASS
    assert allowed.request_digest is not None
    assert denied.status == PolicyStatus.FAIL


def test_trusted_but_unauthorized_issuer_is_separate_dimension(
    passport: PrivacyPassport,
    keypair: tuple[Path, Path, str],
    trust_store: TrustStore,
) -> None:
    private, _, _ = keypair
    passport.sign(private_key_path=private, issuer_id="test-issuer", issuer_role="producer")
    restricted_issuer = trust_store.issuers[0].model_copy(
        update={"authorized_roles": ["independent_assessor"]}
    )
    restricted = TrustStore(
        revocation_checked_at=datetime(2026, 12, 15, tzinfo=timezone.utc),
        revocation_max_age_days=7,
        issuers=[TrustedIssuer.model_validate(restricted_issuer.model_dump())],
    )
    result = verify(
        passport=passport,
        trust_store=restricted,
        now=datetime(2026, 12, 15, tzinfo=timezone.utc),
    )
    assert result.issuer_trust.status == CheckStatus.VALID
    assert result.issuer_authorization.status == CheckStatus.INVALID
    assert result.revocation_status.status == CheckStatus.VALID


def test_unknown_claim_applicability_condition_is_indeterminate(
    passport: PrivacyPassport,
) -> None:
    passport.add_claim(
        PrivacyClaim(
            id="claim:unknown-condition",
            claim_type="test-claim",
            subject_asset_id=passport.document.asset.id,
            subject_asset_version=passport.document.asset.version,
            scope="entire artifact",
            issuer=Party(id="test-reviewer"),
            supporting_evidence_ids=[passport.document.evidence[0].id],
            limitations=["Test claim."],
            applicability_conditions={"unmodeled_environment_property": "required"},
            issued_at=datetime(2026, 12, 15, tzinfo=timezone.utc),
        )
    )
    result = verify(
        passport=passport.document,
        now=datetime(2026, 12, 15, tzinfo=timezone.utc),
    )
    assert result.assessment_applicability.status == CheckStatus.INDETERMINATE
