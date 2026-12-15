from __future__ import annotations

from privacy_aware import PrivacyPassport, evaluate_policy
from privacy_aware.models import EvidenceStatus, PolicyStatus


def test_policy_passes_supported_evidence(passport: PrivacyPassport) -> None:
    policy = {
        "policy_version": "0.1",
        "dataset": {"require_fingerprint": True, "allowed_generation_methods": ["schema_only"]},
        "evidence": {
            "require_explicit_threat_model": True,
            "reject_inconclusive": True,
            "required_types": ["anonymeter.singling_out"],
        },
        "governance": {"reject_revoked_evidence": True},
    }
    decision = evaluate_policy(passport=passport, policy=policy)
    assert decision.status == PolicyStatus.PASS


def test_missing_required_dp_claim_is_indeterminate(passport: PrivacyPassport) -> None:
    policy = {"policy_version": "0.1", "differential_privacy": {"required": True}}
    decision = evaluate_policy(passport=passport, policy=policy)
    assert decision.status == PolicyStatus.INDETERMINATE


def test_inconclusive_evidence_fails(passport: PrivacyPassport) -> None:
    passport.document.evidence[0].status = EvidenceStatus.INCONCLUSIVE
    policy = {"policy_version": "0.1", "evidence": {"reject_inconclusive": True}}
    decision = evaluate_policy(passport=passport, policy=policy)
    assert decision.status == PolicyStatus.FAIL


def test_invalid_policy_returns_error(passport: PrivacyPassport) -> None:
    decision = evaluate_policy(passport=passport, policy={"policy_version": "9"})
    assert decision.status == PolicyStatus.ERROR
