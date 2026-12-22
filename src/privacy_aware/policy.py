"""Deterministic privacy-as-code policy evaluation."""

from __future__ import annotations

import hashlib
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from .errors import PolicyError, ValidationError
from .formats import load_json_or_yaml
from .jsonutil import canonicalize
from .models import (
    CheckStatus,
    EvidenceKind,
    EvidenceStatus,
    PassportDocument,
    PolicyDecision,
    PolicyStatus,
    ReleaseRequest,
    RevocationStatus,
    RuleResult,
    VerificationResult,
)
from .passport import PrivacyPassport
from .schema import validate_schema
from .verification import record_substantiation_reason_codes


def load_policy(path: str | Path) -> dict[str, Any]:
    value = load_json_or_yaml(path)
    if not isinstance(value, dict):
        raise PolicyError("Policy must be an object")
    try:
        validate_schema(value, "policy")
    except ValidationError as exc:
        raise PolicyError(str(exc)) from exc
    return value


def _rule(
    rule: str,
    status: PolicyStatus,
    message: str,
    ids: list[str] | None = None,
    reason_codes: list[str] | None = None,
) -> RuleResult:
    return RuleResult(
        rule=rule,
        status=status,
        message=message,
        evidence_ids=ids or [],
        reason_codes=reason_codes or [],
    )


def _check_verification(
    name: str,
    check_name: str,
    verification: VerificationResult | None,
) -> RuleResult:
    if verification is None:
        return _rule(name, PolicyStatus.INDETERMINATE, "No verification result was supplied")
    check = getattr(verification, check_name)
    if check.status == CheckStatus.VALID:
        return _rule(name, PolicyStatus.PASS, check.summary)
    if check.status == CheckStatus.INVALID:
        return _rule(name, PolicyStatus.FAIL, check.summary)
    return _rule(name, PolicyStatus.INDETERMINATE, check.summary)


def _document(value: str | Path | PrivacyPassport | PassportDocument) -> PassportDocument:
    if isinstance(value, PassportDocument):
        return value
    if isinstance(value, PrivacyPassport):
        return value.document
    return PrivacyPassport.load(value).document


def _digest(value: Any) -> str:
    return f"sha256:{hashlib.sha256(canonicalize(value)).hexdigest()}"


def _asset_digest(document: PassportDocument) -> str | None:
    exact = sorted(
        item.digest
        for item in document.asset.fingerprints
        if item.kind.value in {"artifact_bytes", "directory_manifest"}
    )
    return f"sha256:{exact[0]}" if exact else None


def _evaluator_result(verification: VerificationResult | None, evidence_id: str) -> object | None:
    if verification is None:
        return None
    return next(
        (item for item in verification.evaluator_verifications if item.evidence_id == evidence_id),
        None,
    )


def _requirement_failures(
    *,
    record: object,
    requirement: dict[str, Any],
    document: PassportDocument,
    verification: VerificationResult | None,
    now: datetime,
) -> list[str]:
    from .models import EvaluatorVerification, EvidenceRecord

    if not isinstance(record, EvidenceRecord):
        return ["UNSUPPORTED_EVIDENCE_CLASSIFICATION"]
    failures = record_substantiation_reason_codes(record, document, now)
    if requirement.get("method") is not None and (
        record.assessment_method is None or record.assessment_method.value != requirement["method"]
    ):
        failures.append("UNSUPPORTED_EVIDENCE_CLASSIFICATION")
    accepted_statuses = requirement.get("accepted_statuses")
    if accepted_statuses is not None and record.status.value not in accepted_statuses:
        failures.append("INSUFFICIENT_EVIDENCE")
    if requirement.get("require_measured_results") and (
        not record.result or not record.sample_sizes
    ):
        failures.append("MISSING_ASSESSMENT_MEASUREMENTS")
    if requirement.get("require_threat_model") and (
        not record.threat_model or not record.adversary_assumptions
    ):
        failures.append("UNSUPPORTED_EVIDENCE_CLASSIFICATION")
    if requirement.get("require_evaluator_identity") and record.evaluator_identity is None:
        failures.append("UNVERIFIED_EVALUATOR_IDENTITY")
    evaluator = _evaluator_result(verification, record.id)
    if requirement.get("require_authenticated_evaluator") and (
        not isinstance(evaluator, EvaluatorVerification)
        or evaluator.identity.status != CheckStatus.VALID
    ):
        failures.append("UNVERIFIED_EVALUATOR_IDENTITY")
    if requirement.get("require_authorized_evaluator") and (
        not isinstance(evaluator, EvaluatorVerification)
        or evaluator.authorization.status != CheckStatus.VALID
    ):
        failures.append("UNAUTHORIZED_EVALUATOR")
    if requirement.get("require_independent_evaluator") and (
        not isinstance(evaluator, EvaluatorVerification)
        or evaluator.independence.status != CheckStatus.VALID
    ):
        failures.append("UNESTABLISHED_INDEPENDENCE")
    if requirement.get("allow_producer_evaluator") is False and (
        record.evaluator_identity is None
        or record.evaluator_identity.id == document.governance.issuer.id
    ):
        failures.append("UNESTABLISHED_INDEPENDENCE")
    if requirement.get("require_assessment_scope", True) and not record.scope.strip():
        failures.append("MISSING_ASSESSMENT_SCOPE")
    if requirement.get("require_asset_binding", True) and (
        record.assessed_asset_id != document.asset.id
        or record.assessed_asset_version != document.asset.version
    ):
        failures.append("INAPPLICABLE_EVIDENCE")
    if requirement.get("require_evidence_artifact") and record.evidence_artifact is None:
        failures.append("INSUFFICIENT_EVIDENCE")
    if "max_age_days" in requirement and (
        record.observed_at > now
        or (now - record.observed_at).total_seconds() > requirement["max_age_days"] * 86400
    ):
        failures.append("EXPIRED_EVIDENCE")
    claim_type = requirement.get("claim_type")
    if claim_type is not None and not any(
        claim.claim_type == claim_type
        and record.id in claim.supporting_evidence_ids
        and claim.subject_asset_id == document.asset.id
        and claim.subject_asset_version == document.asset.version
        and claim.revocation == RevocationStatus.ACTIVE
        for claim in document.claims
    ):
        failures.append("INAPPLICABLE_EVIDENCE")
    linked = {
        item.id: item for item in document.evidence if item.id in record.supporting_evidence_ids
    }
    for category in requirement.get("required_supporting_categories") or []:
        if not any(
            item.category.value == category
            and not record_substantiation_reason_codes(item, document, now)
            for item in linked.values()
        ):
            failures.append("INSUFFICIENT_EVIDENCE")
    for evidence_type in requirement.get("required_supporting_types") or []:
        if not any(
            item.type == evidence_type
            and not record_substantiation_reason_codes(item, document, now)
            for item in linked.values()
        ):
            failures.append("INSUFFICIENT_EVIDENCE")
    return list(dict.fromkeys(failures))


def evaluate_policy(
    *,
    passport: str | Path | PrivacyPassport | PassportDocument,
    policy: str | Path | dict[str, Any],
    verification: VerificationResult | None = None,
    request: ReleaseRequest | None = None,
    now: datetime | None = None,
) -> PolicyDecision:
    try:
        document = _document(passport)
        configuration = load_policy(policy) if not isinstance(policy, dict) else policy
        validate_schema(configuration, "policy")
    except (ValidationError, PolicyError, OSError) as exc:
        return PolicyDecision(
            status=PolicyStatus.ERROR,
            policy_version="unknown",
            policy_id="invalid-policy",
            reasons=[str(exc)],
            rules=[],
        )
    current = now or datetime.now(timezone.utc)
    rules: list[RuleResult] = []
    policy_id = str(configuration.get("policy_id", "unnamed-policy"))
    policy_digest = _digest(configuration)
    passport_digest = _digest(document.model_dump(mode="json"))
    asset_digest = _asset_digest(document)
    evidence_manifest_digest = (
        verification.evidence_manifest_digest
        if verification is not None and verification.evidence_manifest_digest is not None
        else _digest([item.model_dump(mode="json") for item in document.evidence])
    )
    trust_store_digest = verification.trust_store_digest if verification is not None else None
    release_request = request or ReleaseRequest(
        asset_id=document.asset.id,
        asset_version=document.asset.version,
        purpose=document.context.purpose,
        destination=document.context.destination,
        consumer_id=document.context.consumer_id,
        consumer_class=document.context.consumer_class,
        policy_id=policy_id,
        passport_digest=passport_digest,
        asset_digest=asset_digest,
        evidence_manifest_digest=evidence_manifest_digest,
        policy_digest=policy_digest,
        trust_store_digest=trust_store_digest,
    )
    request_updates = {
        key: value
        for key, value in {
            "policy_id": policy_id,
            "passport_digest": passport_digest,
            "asset_digest": asset_digest,
            "evidence_manifest_digest": evidence_manifest_digest,
            "policy_digest": policy_digest,
            "trust_store_digest": trust_store_digest,
        }.items()
        if getattr(release_request, key) is None and value is not None
    }
    if request_updates:
        release_request = release_request.model_copy(update=request_updates)

    asset_matches = (
        release_request.asset_id == document.asset.id
        and release_request.asset_version == document.asset.version
    )
    rules.append(
        _rule(
            "request.asset_binding",
            PolicyStatus.PASS if asset_matches else PolicyStatus.FAIL,
            "Release request is bound to this asset version"
            if asset_matches
            else "Release request refers to a different asset or version",
        )
    )
    if verification is not None:
        verification_matches = (
            verification.passport_digest == passport_digest
            and verification.passport_id == document.id
            and verification.asset_id == document.asset.id
            and verification.asset_version == document.asset.version
            and verification.context == document.context
            and verification.evidence_manifest_digest == evidence_manifest_digest
        )
        rules.append(
            _rule(
                "request.verification_binding",
                PolicyStatus.PASS if verification_matches else PolicyStatus.FAIL,
                "Verification result is bound to this exact passport"
                if verification_matches
                else "Verification result does not bind this exact passport",
            )
        )
    binding_values_match = (
        release_request.passport_digest == passport_digest
        and release_request.asset_digest == asset_digest
        and release_request.evidence_manifest_digest == evidence_manifest_digest
        and release_request.policy_digest == policy_digest
        and release_request.trust_store_digest == trust_store_digest
        and release_request.policy_id == policy_id
    )
    rules.append(
        _rule(
            "request.assurance_binding",
            PolicyStatus.PASS if binding_values_match else PolicyStatus.FAIL,
            "Release request binds the asset, evidence, policy, and trust configuration"
            if binding_values_match
            else "Release request assurance bindings do not match current inputs",
        )
    )
    declared_context = {
        "purpose": document.context.purpose,
        "destination": document.context.destination,
        "consumer_id": document.context.consumer_id,
        "consumer_class": document.context.consumer_class,
    }
    requested_context = {
        "purpose": release_request.purpose,
        "destination": release_request.destination,
        "consumer_id": release_request.consumer_id,
        "consumer_class": release_request.consumer_class,
    }
    context_matches = all(
        declared_context[key] == value
        for key, value in requested_context.items()
        if value is not None
    )
    rules.append(
        _rule(
            "request.context_binding",
            PolicyStatus.PASS if context_matches else PolicyStatus.FAIL,
            "Release request matches the passport assessment context"
            if context_matches
            else "Release request does not match the passport assessment context",
        )
    )
    for field_name, expected in (configuration.get("context") or {}).items():
        observed = requested_context[field_name]
        rules.append(
            _rule(
                f"context.{field_name}",
                PolicyStatus.PASS if observed == expected else PolicyStatus.FAIL,
                f"Required {field_name} matches"
                if observed == expected
                else f"Required {field_name} is {expected!r}; observed {observed!r}",
            )
        )

    asset_rules = configuration.get("asset") or configuration.get("dataset") or {}
    if asset_rules.get("require_fingerprint"):
        present = any(
            item.kind.value in {"artifact_bytes", "directory_manifest"}
            for item in document.asset.fingerprints
        )
        rules.append(
            _rule(
                "asset.require_fingerprint",
                PolicyStatus.PASS if present else PolicyStatus.INDETERMINATE,
                "Exact artifact fingerprint is present"
                if present
                else "Required fingerprint is missing",
            )
        )
    allowed_asset_types = asset_rules.get("allowed_asset_types")
    if allowed_asset_types is not None:
        accepted_asset = document.asset.asset_type.value in allowed_asset_types
        rules.append(
            _rule(
                "asset.allowed_asset_types",
                PolicyStatus.PASS if accepted_asset else PolicyStatus.FAIL,
                f"Asset type is {document.asset.asset_type.value}",
            )
        )
    allowed = asset_rules.get("allowed_generation_methods")
    if allowed is not None:
        generation_method = (
            document.generation.method.value if document.generation is not None else None
        )
        accepted = generation_method in allowed
        rules.append(
            _rule(
                "asset.allowed_generation_methods",
                PolicyStatus.PASS if accepted else PolicyStatus.FAIL,
                f"Generation method is {generation_method or 'not applicable'}",
            )
        )

    integrity_rules = configuration.get("integrity") or {}
    if integrity_rules.get("require_valid_signature"):
        rules.append(
            _check_verification(
                "integrity.require_valid_signature", "signature_validity", verification
            )
        )
    if integrity_rules.get("require_attestation_binding"):
        rules.append(
            _check_verification(
                "integrity.require_attestation_binding", "attestation_binding", verification
            )
        )
    if integrity_rules.get("require_trusted_issuer"):
        rules.append(
            _check_verification("integrity.require_trusted_issuer", "issuer_trust", verification)
        )
    if integrity_rules.get("require_authorized_issuer"):
        rules.append(
            _check_verification(
                "integrity.require_authorized_issuer",
                "issuer_authorization",
                verification,
            )
        )
    if integrity_rules.get("require_verified_asset") or integrity_rules.get(
        "require_artifact_match"
    ):
        rules.append(
            _check_verification("integrity.require_verified_asset", "asset_integrity", verification)
        )
    if integrity_rules.get("require_current_evidence"):
        rules.append(
            _check_verification(
                "integrity.require_current_evidence", "evidence_freshness", verification
            )
        )
    for rule_name, check_name in (
        ("require_verified_evidence", "evidence_integrity"),
        ("require_complete_evidence", "evidence_completeness"),
        ("require_substantiated_evidence", "evidence_substantiation"),
        ("require_applicable_evidence", "assessment_applicability"),
        ("require_current_revocation", "revocation_status"),
    ):
        if integrity_rules.get(rule_name):
            rules.append(_check_verification(f"integrity.{rule_name}", check_name, verification))

    evidence_rules = configuration.get("evidence") or {}
    if "max_age_days" in evidence_rules:
        if not document.evidence:
            rules.append(
                _rule("evidence.max_age_days", PolicyStatus.INDETERMINATE, "No evidence is present")
            )
        else:
            max_days = evidence_rules["max_age_days"]
            stale = [
                item.id
                for item in document.evidence
                if (current - item.observed_at).total_seconds() > max_days * 86400
                or item.observed_at > current
            ]
            rules.append(
                _rule(
                    "evidence.max_age_days",
                    PolicyStatus.FAIL if stale else PolicyStatus.PASS,
                    f"Evidence exceeds {max_days} day maximum"
                    if stale
                    else "Evidence age is acceptable",
                    stale,
                )
            )
    if evidence_rules.get("require_explicit_threat_model"):
        empirical = [
            item for item in document.evidence if item.kind == EvidenceKind.EMPIRICAL_EVALUATION
        ]
        missing = [item.id for item in empirical if not item.threat_model]
        if not empirical:
            status = PolicyStatus.INDETERMINATE
            message = "No empirical evidence is present"
        elif missing:
            status = PolicyStatus.FAIL
            message = "Empirical evidence is missing a threat model"
        else:
            status = PolicyStatus.PASS
            message = "Every empirical evaluation declares a threat model"
        rules.append(_rule("evidence.require_explicit_threat_model", status, message, missing))
    if evidence_rules.get("reject_inconclusive"):
        inconclusive = [
            item.id for item in document.evidence if item.status == EvidenceStatus.INCONCLUSIVE
        ]
        rules.append(
            _rule(
                "evidence.reject_inconclusive",
                PolicyStatus.FAIL if inconclusive else PolicyStatus.PASS,
                "Inconclusive evidence is present"
                if inconclusive
                else "No evidence is inconclusive",
                inconclusive,
            )
        )
    if evidence_rules.get("reject_conflicting"):
        conflicting = [
            item.id for item in document.evidence if item.status == EvidenceStatus.CONFLICTING
        ]
        rules.append(
            _rule(
                "evidence.reject_conflicting",
                PolicyStatus.FAIL if conflicting else PolicyStatus.PASS,
                "Conflicting evidence is present"
                if conflicting
                else "No evidence is marked as conflicting",
                conflicting,
            )
        )
    for required_type in evidence_rules.get("required_types") or []:
        matches = [item.id for item in document.evidence if item.type == required_type]
        rules.append(
            _rule(
                f"evidence.required_types.{required_type}",
                PolicyStatus.PASS if matches else PolicyStatus.INDETERMINATE,
                f"Required evidence type {required_type} is present"
                if matches
                else f"Required evidence type {required_type} is missing",
                matches,
            )
        )
    for required_category in evidence_rules.get("required_categories") or []:
        matches = [
            item.id for item in document.evidence if item.category.value == required_category
        ]
        rules.append(
            _rule(
                f"evidence.required_categories.{required_category}",
                PolicyStatus.PASS if matches else PolicyStatus.INDETERMINATE,
                f"Required evidence category {required_category} is present"
                if matches
                else f"Required evidence category {required_category} is missing",
                matches,
            )
        )

    for index, requirement in enumerate(evidence_rules.get("required_evidence") or [], start=1):
        candidates = [
            item
            for item in document.evidence
            if (
                requirement.get("category") is None
                or item.category.value == requirement["category"]
            )
            and (requirement.get("type") is None or item.type == requirement["type"])
            and (requirement.get("kind") is None or item.kind.value == requirement["kind"])
        ]
        evaluated = {
            item.id: _requirement_failures(
                record=item,
                requirement=requirement,
                document=document,
                verification=verification,
                now=current,
            )
            for item in candidates
        }
        qualified = [evidence_id for evidence_id, failures in evaluated.items() if not failures]
        failures = list(dict.fromkeys(code for codes in evaluated.values() for code in codes))
        requirement_id = str(requirement.get("requirement_id", index))
        if qualified:
            status = PolicyStatus.PASS
            message = "A single evidence record satisfies every substantive requirement"
            reason_codes = ["EVIDENCE_REQUIREMENT_SATISFIED"]
        elif candidates:
            status = PolicyStatus.FAIL
            message = "Evidence records are present but none satisfies the complete requirement"
            reason_codes = failures or ["INSUFFICIENT_EVIDENCE"]
        else:
            status = PolicyStatus.INDETERMINATE
            message = "No evidence record matches the required category, type, or kind"
            reason_codes = ["INSUFFICIENT_EVIDENCE"]
        rules.append(
            _rule(
                f"evidence.required_evidence.{requirement_id}",
                status,
                message,
                qualified or [item.id for item in candidates],
                reason_codes,
            )
        )

    dp_rules = configuration.get("differential_privacy") or {}
    claims = [
        item
        for item in document.evidence
        if item.kind == EvidenceKind.FORMAL_PRIVACY_CLAIM
        and not record_substantiation_reason_codes(item, document, current)
    ]
    if dp_rules.get("required"):
        rules.append(
            _rule(
                "differential_privacy.required",
                PolicyStatus.PASS if claims else PolicyStatus.INDETERMINATE,
                "Documented formal privacy claim is present"
                if claims
                else "Required formal privacy claim is missing",
                [item.id for item in claims],
            )
        )
    for field_name in ("max_epsilon", "max_delta"):
        if field_name not in dp_rules:
            continue
        if not claims:
            rules.append(
                _rule(
                    f"differential_privacy.{field_name}",
                    PolicyStatus.INDETERMINATE,
                    "No formal privacy claim is available",
                )
            )
            continue
        claim_field = field_name.removeprefix("max_")
        violations = [
            item.id
            for item in claims
            if item.formal_claim is not None
            and getattr(item.formal_claim, claim_field) > dp_rules[field_name]
        ]
        rules.append(
            _rule(
                f"differential_privacy.{field_name}",
                PolicyStatus.FAIL if violations else PolicyStatus.PASS,
                f"A formal claim exceeds {field_name}"
                if violations
                else f"Claims satisfy {field_name}",
                violations or [item.id for item in claims],
            )
        )
    allowed_units = dp_rules.get("allowed_privacy_units")
    if allowed_units is not None:
        if not claims:
            status = PolicyStatus.INDETERMINATE
            violations = []
            message = "No formal privacy claim is available"
        else:
            violations = [
                item.id
                for item in claims
                if item.formal_claim is not None
                and item.formal_claim.privacy_unit not in allowed_units
            ]
            status = PolicyStatus.FAIL if violations else PolicyStatus.PASS
            message = (
                "A formal claim uses a disallowed privacy unit"
                if violations
                else "Formal claims use allowed privacy units"
            )
        rules.append(
            _rule("differential_privacy.allowed_privacy_units", status, message, violations)
        )

    governance_rules = configuration.get("governance") or {}
    if governance_rules.get("reject_revoked_evidence"):
        revoked = [
            item.id for item in document.evidence if item.status == EvidenceStatus.EVIDENCE_REVOKED
        ]
        if document.governance.revocation.status == RevocationStatus.REVOKED:
            revoked.append(document.id)
        rules.append(
            _rule(
                "governance.reject_revoked_evidence",
                PolicyStatus.FAIL if revoked else PolicyStatus.PASS,
                "Revoked passport or evidence is present"
                if revoked
                else "No revocation is declared",
                revoked,
            )
        )
    if governance_rules.get("require_independent_review"):
        review_check = verification.scientific_review_status if verification is not None else None
        reviewed = review_check.details if review_check is not None else []
        review_valid = review_check is not None and review_check.status == CheckStatus.VALID
        rules.append(
            _rule(
                "governance.require_independent_review",
                PolicyStatus.PASS if review_valid else PolicyStatus.INDETERMINATE,
                "Independent review is authenticated, authorized, and established"
                if review_valid
                else "Authenticated independent review is not established",
                reviewed,
                [] if review_valid else ["UNESTABLISHED_INDEPENDENCE"],
            )
        )
    if governance_rules.get("require_human_review"):
        required = document.governance.human_review_required
        rules.append(
            _rule(
                "governance.require_human_review",
                PolicyStatus.PASS if required else PolicyStatus.FAIL,
                "Passport marks human review as required"
                if required
                else "Passport does not require human review",
            )
        )

    approval_rules = configuration.get("approval") or {}
    if approval_rules.get("require_human_review"):
        human_review_required = document.governance.human_review_required
        rules.append(
            _rule(
                "approval.require_human_review",
                PolicyStatus.PASS if human_review_required else PolicyStatus.INDETERMINATE,
                "Human review is required by the passport"
                if human_review_required
                else "Human review or an approved exception is still required",
            )
        )

    if any(item.status == PolicyStatus.ERROR for item in rules):
        status = PolicyStatus.ERROR
    elif any(item.status == PolicyStatus.FAIL for item in rules):
        status = PolicyStatus.FAIL
    elif any(item.status == PolicyStatus.INDETERMINATE for item in rules):
        decision_behavior = configuration.get("decision") or {}
        deny_missing = decision_behavior.get("on_missing_evidence") == "deny"
        deny_unknown = decision_behavior.get("on_unknown_applicability") == "deny"
        status = PolicyStatus.FAIL if deny_missing or deny_unknown else PolicyStatus.INDETERMINATE
    else:
        status = PolicyStatus.PASS
    reasons = [item.message for item in rules if item.status != PolicyStatus.PASS]
    if not reasons:
        reasons = ["All configured policy rules passed"]
    validity_seconds = int((configuration.get("decision") or {}).get("valid_for_seconds", 300))
    expires_at = current + timedelta(seconds=validity_seconds)
    request_digest = _digest(release_request.model_dump(mode="json"))
    binding_digest = _digest(
        {
            "request_digest": request_digest,
            "passport_digest": passport_digest,
            "policy_digest": policy_digest,
            "asset_digest": asset_digest,
            "evidence_manifest_digest": evidence_manifest_digest,
            "trust_store_digest": trust_store_digest,
            "evaluated_at": current.isoformat().replace("+00:00", "Z"),
            "expires_at": expires_at.isoformat().replace("+00:00", "Z"),
            "status": status.value,
            "reasons": reasons,
            "rules": [item.model_dump(mode="json") for item in rules],
        }
    )
    return PolicyDecision(
        status=status,
        policy_version=str(configuration["policy_version"]),
        policy_id=policy_id,
        request=release_request,
        request_digest=request_digest,
        binding_digest=binding_digest,
        passport_digest=passport_digest,
        policy_digest=policy_digest,
        asset_digest=asset_digest,
        evidence_manifest_digest=evidence_manifest_digest,
        trust_store_digest=trust_store_digest,
        reasons=reasons,
        rules=rules,
        evaluated_at=current,
        expires_at=expires_at,
    )


def evaluate_release(
    *,
    passport: str | Path | PrivacyPassport | PassportDocument,
    policy: str | Path | dict[str, Any],
    purpose: str,
    destination: str,
    consumer_id: str | None = None,
    consumer_class: str | None = None,
    verification: VerificationResult | None = None,
    now: datetime | None = None,
) -> PolicyDecision:
    """Evaluate a context-bound release request and return a machine-readable decision."""

    try:
        document = _document(passport)
    except (ValidationError, OSError) as exc:
        return PolicyDecision(
            status=PolicyStatus.ERROR,
            policy_version="unknown",
            policy_id="invalid-policy",
            reasons=[str(exc)],
            rules=[],
        )
    request = ReleaseRequest(
        asset_id=document.asset.id,
        asset_version=document.asset.version,
        purpose=purpose,
        destination=destination,
        consumer_id=consumer_id,
        consumer_class=consumer_class,
    )
    return evaluate_policy(
        passport=document,
        policy=policy,
        verification=verification,
        request=request,
        now=now,
    )
