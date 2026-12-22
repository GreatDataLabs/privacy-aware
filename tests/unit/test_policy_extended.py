from __future__ import annotations

from datetime import datetime, timedelta, timezone

from privacy_aware import PrivacyPassport, evaluate_policy, verify
from privacy_aware.models import (
    AssessmentMethod,
    CheckStatus,
    EvidenceKind,
    EvidenceRecord,
    EvidenceStatus,
    FormalDPClaim,
    Party,
    PolicyStatus,
    SoftwareComponent,
)


def _dp_evidence(epsilon: float = 2.0, privacy_unit: str = "individual") -> EvidenceRecord:
    component = SoftwareComponent(name="reviewed-dp", version="1.0")
    return EvidenceRecord(
        id="dp-claim-1",
        kind=EvidenceKind.FORMAL_PRIVACY_CLAIM,
        type="approximate_differential_privacy",
        version="1",
        status=EvidenceStatus.FORMAL_CLAIM_DOCUMENTED,
        assessment_method=AssessmentMethod.FORMAL,
        evaluator=component,
        observed_at=datetime(2026, 12, 1, tzinfo=timezone.utc),
        scope="training and one released dataset",
        formal_claim=FormalDPClaim(
            epsilon=epsilon,
            delta=1e-6,
            privacy_definition="approximate differential privacy",
            privacy_unit=privacy_unit,
            neighboring_dataset_definition="add or remove one individual's bounded contributions",
            sensitivity_assumptions=["one individual contributes at most one row"],
            contribution_bounds={"rows_per_individual": 1},
            noise_mechanism="Gaussian mechanism",
            privacy_accountant=component,
            accounting_method="RDP converted to approximate DP",
            training_and_release_scope="one training run and one dataset release",
            mechanism_implementation=component,
            claim_issuer=Party(id="dp-issuer"),
            independent_review_status="not independently reviewed",
            known_limitations=["Claim is issuer-documented and not mathematically verified here."],
        ),
        limitations=["Signature validity does not prove mechanism correctness."],
    )


def test_dp_thresholds_and_privacy_unit(passport: PrivacyPassport) -> None:
    passport.add_evidence(_dp_evidence(epsilon=4.0, privacy_unit="household"))
    policy = {
        "policy_version": "0.1",
        "differential_privacy": {
            "required": True,
            "max_epsilon": 3.0,
            "max_delta": 0.00001,
            "allowed_privacy_units": ["individual"],
        },
    }
    decision = evaluate_policy(passport=passport, policy=policy)
    assert decision.status == PolicyStatus.FAIL
    assert {item.rule for item in decision.rules if item.status == PolicyStatus.FAIL} == {
        "differential_privacy.max_epsilon",
        "differential_privacy.allowed_privacy_units",
    }


def test_evidence_age_and_independent_review(passport: PrivacyPassport) -> None:
    passport.document.evidence[0].observed_at = datetime(2020, 1, 1, tzinfo=timezone.utc)
    policy = {
        "policy_version": "0.1",
        "evidence": {"max_age_days": 30},
        "governance": {"require_independent_review": True},
    }
    decision = evaluate_policy(
        passport=passport,
        policy=policy,
        now=datetime(2026, 12, 14, tzinfo=timezone.utc),
    )
    assert decision.status == PolicyStatus.FAIL
    assert any(item.status == PolicyStatus.INDETERMINATE for item in decision.rules)


def test_integrity_rule_needs_verification(passport: PrivacyPassport) -> None:
    policy = {
        "policy_version": "0.1",
        "integrity": {"require_valid_signature": True, "require_trusted_issuer": True},
    }
    decision = evaluate_policy(passport=passport, policy=policy)
    assert decision.status == PolicyStatus.INDETERMINATE


def test_integrity_rule_fails_invalid_verification(passport: PrivacyPassport) -> None:
    passport.document.governance.expires_at = datetime.now(timezone.utc) - timedelta(days=1)
    verification = verify(passport=passport.document)
    policy = {
        "policy_version": "0.1",
        "integrity": {"require_valid_signature": True},
    }
    decision = evaluate_policy(passport=passport, policy=policy, verification=verification)
    assert decision.status == PolicyStatus.INDETERMINATE


def test_human_review_marker(passport: PrivacyPassport) -> None:
    policy = {"policy_version": "0.1", "governance": {"require_human_review": True}}
    assert evaluate_policy(passport=passport, policy=policy).status == PolicyStatus.FAIL
    passport.document.governance.human_review_required = True
    assert evaluate_policy(passport=passport, policy=policy).status == PolicyStatus.PASS


def test_unreviewed_formal_claim_is_not_reported_as_independent_review(
    passport: PrivacyPassport,
) -> None:
    evidence = _dp_evidence()
    passport.add_evidence(evidence)
    result = verify(passport=passport.document)
    assert result.scientific_review_status.status == CheckStatus.INDETERMINATE
    assert evidence.formal_claim is not None
    evidence.formal_claim.independent_review_status = "independently reviewed"
    result = verify(passport=passport.document)
    assert result.scientific_review_status.status == CheckStatus.INDETERMINATE
