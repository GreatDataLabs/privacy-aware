from __future__ import annotations

from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from pydantic import ValidationError

from privacy_aware import PrivacyPassport, evaluate_policy, verify
from privacy_aware.models import (
    AssessmentMethod,
    EvidenceCategory,
    EvidenceKind,
    EvidenceRecord,
    EvidenceStatus,
    Party,
    PolicyStatus,
    SoftwareComponent,
    TrustedIssuer,
    TrustedKey,
    TrustStore,
)

NOW = datetime(2026, 12, 22, 12, tzinfo=timezone.utc)


def _empirical(
    evidence_id: str = "empirical-1",
    *,
    result: dict[str, object] | None = None,
    sample_sizes: dict[str, int] | None = None,
) -> EvidenceRecord:
    return EvidenceRecord(
        id=evidence_id,
        kind=EvidenceKind.EMPIRICAL_EVALUATION,
        category=EvidenceCategory.DISCLOSURE_RISK_ASSESSMENT,
        type="example.disclosure-risk",
        version="1",
        status=EvidenceStatus.EMPIRICALLY_EVALUATED,
        assessment_method=AssessmentMethod.EMPIRICAL,
        evaluator=SoftwareComponent(name="risk-tool", version="1"),
        observed_at=NOW - timedelta(days=1),
        scope="entire artifact",
        threat_model="Attacker receives the release and auxiliary population data.",
        adversary_assumptions=["Auxiliary data is bounded to the documented population."],
        result=result if result is not None else {"risk": 0.08},
        sample_sizes=sample_sizes if sample_sizes is not None else {"attacks": 100},
        limitations=["Empirical result is conditional on this threat model."],
    )


def _empirical_policy(**overrides: object) -> dict[str, object]:
    requirement: dict[str, object] = {
        "requirement_id": "disclosure-risk",
        "category": "disclosure_risk_assessment",
        "method": "empirical",
        "require_measured_results": True,
        "require_threat_model": True,
        "require_asset_binding": True,
    }
    requirement.update(overrides)
    return {
        "policy_version": "0.1",
        "evidence": {"required_evidence": [requirement]},
        "decision": {"on_missing_evidence": "deny"},
    }


def _required_rule(decision: object) -> object:
    return next(
        item for item in decision.rules if item.rule == "evidence.required_evidence.disclosure-risk"
    )


def test_valid_producer_executed_empirical_assessment_can_pass(
    passport: PrivacyPassport,
) -> None:
    passport.document.evidence = []
    passport.add_evidence(_empirical())
    verification = verify(passport=passport.document, now=NOW)
    decision = evaluate_policy(
        passport=passport,
        policy=_empirical_policy(),
        verification=verification,
        now=NOW,
    )
    assert decision.status == PolicyStatus.PASS
    assert _required_rule(decision).status == PolicyStatus.PASS


def test_self_declaration_and_status_escalation_cannot_satisfy_empirical_requirement(
    passport: PrivacyPassport,
) -> None:
    passport.document.evidence = []
    declaration = EvidenceRecord(
        id="producer-declaration",
        kind=EvidenceKind.GOVERNANCE_DECLARATION,
        category=EvidenceCategory.DISCLOSURE_RISK_ASSESSMENT,
        type="producer.anonymization-claim",
        version="1",
        status=EvidenceStatus.SELF_DECLARED,
        assessment_method=AssessmentMethod.PRODUCER_DECLARATION,
        evaluator=SoftwareComponent(name="producer", version="1"),
        observed_at=NOW,
        scope="entire artifact",
        result={"claim": "anonymous"},
        limitations=["Producer assertion only."],
    )
    passport.add_evidence(declaration)
    decision = evaluate_policy(
        passport=passport,
        policy=_empirical_policy(),
        verification=verify(passport=passport.document, now=NOW),
        now=NOW,
    )
    rule = _required_rule(decision)
    assert decision.status == PolicyStatus.FAIL
    assert "UNSUPPORTED_EVIDENCE_CLASSIFICATION" in rule.reason_codes
    with pytest.raises(ValidationError, match="inconsistent"):
        declaration.status = EvidenceStatus.EMPIRICALLY_EVALUATED


def test_missing_measurements_and_wrong_asset_fail_with_specific_reasons(
    passport: PrivacyPassport,
) -> None:
    passport.document.evidence = []
    evidence = _empirical(result={"conclusion": "low"}, sample_sizes={})
    passport.add_evidence(evidence)
    passport.document.evidence[0].assessed_asset_id = "urn:other:asset"
    decision = evaluate_policy(
        passport=passport,
        policy=_empirical_policy(),
        verification=verify(passport=passport.document, now=NOW),
        now=NOW,
    )
    reasons = _required_rule(decision).reason_codes
    assert "MISSING_ASSESSMENT_MEASUREMENTS" in reasons
    assert "INAPPLICABLE_EVIDENCE" in reasons


def test_unrelated_records_cannot_manufacture_linked_support(
    passport: PrivacyPassport,
) -> None:
    passport.document.evidence = []
    passport.add_evidence(_empirical())
    passport.add_evidence(
        EvidenceRecord(
            id="classification-1",
            kind=EvidenceKind.DIAGNOSTIC,
            category=EvidenceCategory.DATA_CLASSIFICATION,
            type="example.classifier",
            version="1",
            status=EvidenceStatus.MECHANICALLY_COLLECTED,
            assessment_method=AssessmentMethod.TOOL_MEASURED,
            evaluator=SoftwareComponent(name="classifier", version="1"),
            observed_at=NOW,
            scope="entire artifact",
            sample_sizes={"records": 2},
            result={"direct_identifiers": 0},
            limitations=["Limited recognizer set."],
        )
    )
    policy = _empirical_policy(required_supporting_categories=["data_classification"])
    decision = evaluate_policy(
        passport=passport,
        policy=policy,
        verification=verify(passport=passport.document, now=NOW),
        now=NOW,
    )
    assert _required_rule(decision).status == PolicyStatus.FAIL
    assert "INSUFFICIENT_EVIDENCE" in _required_rule(decision).reason_codes


@pytest.mark.parametrize(
    ("status", "reason"),
    [
        (EvidenceStatus.EVIDENCE_EXPIRED, "EXPIRED_EVIDENCE"),
        (EvidenceStatus.CONFLICTING, "CONFLICTING_EVIDENCE"),
    ],
)
def test_expired_and_conflicting_evidence_cannot_qualify(
    passport: PrivacyPassport,
    status: EvidenceStatus,
    reason: str,
) -> None:
    passport.document.evidence = []
    evidence = _empirical()
    evidence.status = status
    passport.add_evidence(evidence)
    decision = evaluate_policy(
        passport=passport,
        policy=_empirical_policy(),
        verification=verify(passport=passport.document, now=NOW),
        now=NOW,
    )
    assert reason in _required_rule(decision).reason_codes


def _independent_review() -> EvidenceRecord:
    return EvidenceRecord(
        id="independent-review-1",
        kind=EvidenceKind.GOVERNANCE_DECLARATION,
        category=EvidenceCategory.INDEPENDENT_ASSESSMENT,
        type="example.independent-review",
        version="1",
        status=EvidenceStatus.INDEPENDENTLY_REVIEWED,
        assessment_method=AssessmentMethod.INDEPENDENT_REVIEW,
        evaluator=SoftwareComponent(name="review-method", version="1"),
        evaluator_identity=Party(id="external-reviewer", role="independent_assessor"),
        observed_at=NOW,
        scope="entire artifact",
        result={"review_disposition": "accepted_with_limitations"},
        independence_assertion="Reviewer is outside the producer organization for this fixture.",
        limitations=["Identity is established only by the consumer trust configuration."],
    )


def _review_policy() -> dict[str, object]:
    return {
        "policy_version": "0.1",
        "evidence": {
            "required_evidence": [
                {
                    "requirement_id": "disclosure-risk",
                    "category": "independent_assessment",
                    "method": "independent_review",
                    "require_authenticated_evaluator": True,
                    "require_authorized_evaluator": True,
                    "require_independent_evaluator": True,
                }
            ]
        },
        "decision": {"on_missing_evidence": "deny"},
    }


def test_fictitious_reviewer_identity_does_not_establish_independence(
    passport: PrivacyPassport,
) -> None:
    passport.document.evidence = []
    passport.add_evidence(_independent_review())
    decision = evaluate_policy(
        passport=passport,
        policy=_review_policy(),
        verification=verify(passport=passport.document, now=NOW),
        now=NOW,
    )
    reasons = _required_rule(decision).reason_codes
    assert "UNVERIFIED_EVALUATOR_IDENTITY" in reasons
    assert "UNAUTHORIZED_EVALUATOR" in reasons
    assert "UNESTABLISHED_INDEPENDENCE" in reasons


def test_authenticated_authorized_independent_review_can_pass(
    passport: PrivacyPassport,
    dataset_path: Path,
    keypair: tuple[Path, Path, str],
) -> None:
    private, public, key_id = keypair
    passport.document.evidence = []
    evidence = _independent_review()
    passport.add_evidence(evidence)
    passport.sign(
        private_key_path=private,
        issuer_id="external-reviewer",
        issuer_role="independent_assessor",
        claim_types=[evidence.id],
        scope=passport.document.asset.assessment_scope,
    )
    store = TrustStore(
        revocation_checked_at=NOW,
        revocation_max_age_days=1,
        issuers=[
            TrustedIssuer(
                issuer_id="external-reviewer",
                keys=[TrustedKey(key_id=key_id, public_key_pem=public.read_text(encoding="ascii"))],
                authorized_roles=["independent_assessor"],
                authorized_claim_types=[evidence.id],
                authorized_scopes=[passport.document.asset.assessment_scope],
            )
        ],
    )
    verification = verify(
        passport=passport.document,
        asset=dataset_path,
        trust_store=store,
        now=NOW,
    )
    decision = evaluate_policy(
        passport=passport,
        policy=_review_policy(),
        verification=verification,
        now=NOW,
    )
    assert verification.scientific_review_status.status.value == "VALID"
    assert _required_rule(decision).status == PolicyStatus.PASS
    assert decision.status == PolicyStatus.PASS


@pytest.mark.parametrize(
    ("updates", "message"),
    [
        ({"assessment_method": "tool_measured"}, "empirical assessment method"),
        ({"threat_model": None}, "explicit threat_model"),
        ({"adversary_assumptions": []}, "adversary_assumptions"),
        ({"result": {}}, "requires a result"),
        (
            {
                "status": "MECHANICALLY_COLLECTED",
                "assessment_method": "empirical",
            },
            "inconsistent",
        ),
        ({"supporting_evidence_ids": ["empirical-1"]}, "cannot support itself"),
        (
            {"supporting_evidence_ids": ["support-1", "support-1"]},
            "must be unique",
        ),
    ],
)
def test_empirical_model_rejects_inconsistent_structures(
    updates: dict[str, object],
    message: str,
) -> None:
    payload = _empirical().model_dump(mode="json")
    payload.update(updates)
    with pytest.raises(ValidationError, match=message):
        EvidenceRecord.model_validate(payload)


@pytest.mark.parametrize(
    ("updates", "message"),
    [
        ({"evaluator_identity": None}, "evaluator identity"),
        ({"independence_assertion": None}, "independence assertion"),
    ],
)
def test_independent_review_requires_identity_and_assertion(
    updates: dict[str, object],
    message: str,
) -> None:
    payload = _independent_review().model_dump(mode="json")
    payload.update(updates)
    with pytest.raises(ValidationError, match=message):
        EvidenceRecord.model_validate(payload)


def test_policy_reports_all_unmet_substantive_dimensions(
    passport: PrivacyPassport,
) -> None:
    passport.document.evidence = []
    declaration = EvidenceRecord(
        id="producer-declaration",
        kind=EvidenceKind.GOVERNANCE_DECLARATION,
        category=EvidenceCategory.DISCLOSURE_RISK_ASSESSMENT,
        type="producer.claim",
        version="1",
        status=EvidenceStatus.SELF_DECLARED,
        assessment_method=AssessmentMethod.PRODUCER_DECLARATION,
        evaluator=SoftwareComponent(name="producer", version="1"),
        evaluator_identity=Party(id=passport.document.governance.issuer.id, role="producer"),
        observed_at=NOW - timedelta(days=30),
        scope="entire artifact",
        result={"claim": "low risk"},
        limitations=["Declaration only."],
    )
    passport.add_evidence(declaration)
    policy = _empirical_policy(
        method="producer_declaration",
        accepted_statuses=["MECHANICALLY_COLLECTED"],
        require_evaluator_identity=True,
        require_authenticated_evaluator=True,
        require_authorized_evaluator=True,
        require_independent_evaluator=True,
        allow_producer_evaluator=False,
        require_evidence_artifact=True,
        max_age_days=1,
        claim_type="anonymization",
        required_supporting_types=["missing.support"],
    )
    decision = evaluate_policy(
        passport=passport,
        policy=policy,
        verification=verify(passport=passport.document, now=NOW),
        now=NOW,
    )
    reasons = set(_required_rule(decision).reason_codes)
    assert {
        "INSUFFICIENT_EVIDENCE",
        "MISSING_ASSESSMENT_MEASUREMENTS",
        "UNVERIFIED_EVALUATOR_IDENTITY",
        "UNAUTHORIZED_EVALUATOR",
        "UNESTABLISHED_INDEPENDENCE",
        "EXPIRED_EVIDENCE",
        "INAPPLICABLE_EVIDENCE",
    } <= reasons


def test_explicit_linked_support_can_satisfy_one_requirement(
    passport: PrivacyPassport,
) -> None:
    passport.document.evidence = []
    empirical = _empirical()
    empirical.supporting_evidence_ids = ["classification-1"]
    classification = EvidenceRecord(
        id="classification-1",
        kind=EvidenceKind.DIAGNOSTIC,
        category=EvidenceCategory.DATA_CLASSIFICATION,
        type="example.classifier",
        version="1",
        status=EvidenceStatus.MECHANICALLY_COLLECTED,
        assessment_method=AssessmentMethod.TOOL_MEASURED,
        evaluator=SoftwareComponent(name="classifier", version="1"),
        observed_at=NOW,
        scope="entire artifact",
        sample_sizes={"records": 100},
        result={"direct_identifiers": 0},
        limitations=["Limited recognizer set."],
    )
    passport.add_evidence(empirical)
    passport.add_evidence(classification)
    decision = evaluate_policy(
        passport=passport,
        policy=_empirical_policy(
            required_supporting_categories=["data_classification"],
            required_supporting_types=["example.classifier"],
        ),
        verification=verify(passport=passport.document, now=NOW),
        now=NOW,
    )
    assert _required_rule(decision).status == PolicyStatus.PASS
