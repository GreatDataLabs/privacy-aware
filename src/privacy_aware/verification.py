"""Dimensioned, offline passport verification."""

from __future__ import annotations

import hashlib
from datetime import datetime, timedelta, timezone
from pathlib import Path
from urllib.parse import urlparse

from pydantic import ValidationError as PydanticValidationError

from .errors import FingerprintError, ValidationError
from .fingerprints import hash_file, inspect_dataset
from .formats import load_json_or_yaml
from .jsonutil import canonicalize
from .models import (
    AssessmentMethod,
    Attestation,
    CheckResult,
    CheckStatus,
    EvaluatorVerification,
    EvidenceStatus,
    EvidenceVisibility,
    FingerprintKind,
    PassportDocument,
    RevocationStatus,
    TrustStore,
    VerificationResult,
)
from .passport import PrivacyPassport
from .signing import AttestationVerification, verify_attestation


def load_trust_store(path: str | Path) -> TrustStore:
    value = load_json_or_yaml(path)
    try:
        return TrustStore.model_validate(value)
    except PydanticValidationError as exc:
        raise ValidationError(f"Invalid trust store: {exc}") from exc


def _unchecked(summary: str) -> CheckResult:
    return CheckResult(status=CheckStatus.NOT_CHECKED, summary=summary)


def _invalid_passport_result(detail: str) -> VerificationResult:
    return VerificationResult(
        spec_validity=CheckResult(
            status=CheckStatus.INVALID,
            summary="Passport is invalid",
            details=[detail],
            reason_codes=["PASSPORT_INVALID"],
        ),
        asset_integrity=CheckResult(
            status=CheckStatus.NOT_CHECKED,
            summary="Asset was not checked because the passport is invalid",
            reason_codes=["ASSET_NOT_CHECKED"],
        ),
        evidence_integrity=CheckResult(
            status=CheckStatus.NOT_CHECKED,
            summary="Evidence was not checked because the passport is invalid",
            reason_codes=["EVIDENCE_NOT_CHECKED"],
        ),
        signature_validity=_unchecked(
            "Signatures were not checked because the passport is invalid"
        ),
        attestation_binding=CheckResult(
            status=CheckStatus.NOT_CHECKED,
            summary="Attestation binding was not checked because the passport is invalid",
            reason_codes=["ATTESTATION_BINDING_NOT_CHECKED"],
        ),
        issuer_trust=_unchecked("Issuer trust was not checked because the passport is invalid"),
        evidence_completeness=_unchecked(
            "Evidence completeness was not checked because the passport is invalid"
        ),
        evidence_freshness=_unchecked(
            "Evidence freshness was not checked because the passport is invalid"
        ),
    )


def _asset_check(document: PassportDocument, asset: str | Path | None) -> CheckResult:
    if asset is None:
        if document.asset.immutable_snapshot_id:
            return CheckResult(
                status=CheckStatus.NOT_CHECKED,
                summary="No local asset was supplied; the immutable platform snapshot was not queried",
                reason_codes=["ASSET_NOT_SUPPLIED"],
            )
        return CheckResult(
            status=CheckStatus.NOT_CHECKED,
            summary="No local asset artifact was supplied",
            reason_codes=["ASSET_NOT_SUPPLIED"],
        )
    try:
        actual = inspect_dataset(asset)
    except FingerprintError as exc:
        return CheckResult(
            status=CheckStatus.INVALID,
            summary="Asset could not be fingerprinted",
            details=[str(exc)],
            reason_codes=["ASSET_FINGERPRINT_ERROR"],
        )
    expected_exact = {
        item.digest
        for item in document.asset.fingerprints
        if item.kind in {FingerprintKind.ARTIFACT_BYTES, FingerprintKind.DIRECTORY_MANIFEST}
    }
    actual_exact = {
        item.digest
        for item in actual.fingerprints
        if item.kind in {FingerprintKind.ARTIFACT_BYTES, FingerprintKind.DIRECTORY_MANIFEST}
    }
    if expected_exact & actual_exact:
        details = [f"Matched SHA-256 {next(iter(expected_exact & actual_exact))}"]
        expected_schema = {
            item.digest
            for item in document.asset.fingerprints
            if item.kind == FingerprintKind.SCHEMA
        }
        actual_schema = {
            item.digest for item in actual.fingerprints if item.kind == FingerprintKind.SCHEMA
        }
        if expected_schema and actual_schema and not expected_schema & actual_schema:
            details.append("Schema fingerprint differs even though the exact artifact matched")
        return CheckResult(
            status=CheckStatus.VALID,
            summary="Asset artifact fingerprint matches",
            details=details,
            reason_codes=["ASSET_DIGEST_MATCH"],
        )
    return CheckResult(
        status=CheckStatus.INVALID,
        summary="Asset artifact fingerprint does not match",
        details=[
            f"Expected one of {sorted(expected_exact)}",
            f"Observed {sorted(actual_exact)}",
        ],
        reason_codes=["ASSET_DIGEST_MISMATCH"],
    )


def _safe_local_evidence_path(source_uri: str, base: Path) -> Path | None:
    parsed = urlparse(source_uri)
    if parsed.scheme and parsed.scheme != "file":
        return None
    value = parsed.path if parsed.scheme == "file" else source_uri
    relative = Path(value)
    if relative.is_absolute() or ".." in relative.parts:
        return None
    candidate = (base / relative).resolve()
    try:
        candidate.relative_to(base.resolve())
    except ValueError:
        return None
    return candidate


def _evidence_integrity_check(document: PassportDocument, base: Path | None) -> CheckResult:
    if not document.evidence:
        return CheckResult(status=CheckStatus.MISSING, summary="No evidence records are present")
    invalid: list[str] = []
    unavailable: list[str] = []
    matched: list[str] = []
    for record in document.evidence:
        if record.evidence_artifact is None or record.source_uri is None:
            unavailable.append(f"{record.id}: no external evidence artifact binding")
            continue
        if base is None:
            unavailable.append(f"{record.id}: passport base directory is unavailable")
            continue
        candidate = _safe_local_evidence_path(record.source_uri, base)
        if candidate is None:
            unavailable.append(f"{record.id}: source URI is not a safe local relative path")
            continue
        if not candidate.is_file():
            unavailable.append(f"{record.id}: evidence artifact is not locally available")
            continue
        try:
            digest, _ = hash_file(candidate)
        except FingerprintError as exc:
            invalid.append(f"{record.id}: {exc}")
            continue
        if digest != record.evidence_artifact.digest:
            invalid.append(f"{record.id}: evidence artifact digest mismatch")
        else:
            matched.append(record.id)
    if invalid:
        return CheckResult(
            status=CheckStatus.INVALID,
            summary="One or more evidence artifacts changed",
            details=invalid,
            reason_codes=["EVIDENCE_DIGEST_MISMATCH"],
        )
    if unavailable:
        return CheckResult(
            status=CheckStatus.INDETERMINATE,
            summary="Some evidence artifact bindings could not be checked",
            details=matched + unavailable,
            reason_codes=["EVIDENCE_BINDING_UNAVAILABLE"],
        )
    return CheckResult(
        status=CheckStatus.VALID,
        summary="All bound evidence artifacts match",
        details=[f"Matched evidence {item}" for item in matched],
        reason_codes=["EVIDENCE_DIGEST_MATCH"],
    )


def _completeness_check(document: PassportDocument) -> CheckResult:
    if not document.evidence:
        return CheckResult(status=CheckStatus.MISSING, summary="No privacy evidence is present")
    problematic = [
        item.id
        for item in document.evidence
        if item.status
        in {
            EvidenceStatus.NOT_ASSESSED,
            EvidenceStatus.INCONCLUSIVE,
            EvidenceStatus.UNSUPPORTED,
            EvidenceStatus.UNKNOWN_APPLICABILITY,
        }
    ]
    invalid = [
        item.id
        for item in document.evidence
        if item.status
        in {
            EvidenceStatus.EVIDENCE_EXPIRED,
            EvidenceStatus.EVIDENCE_REVOKED,
            EvidenceStatus.CONFLICTING,
        }
    ]
    if invalid:
        return CheckResult(
            status=CheckStatus.INVALID,
            summary="Evidence includes expired, revoked, or conflicting records",
            details=invalid,
        )
    if problematic:
        return CheckResult(
            status=CheckStatus.INDETERMINATE,
            summary="Evidence includes records that do not support a determinate conclusion",
            details=problematic,
        )
    return CheckResult(
        status=CheckStatus.VALID,
        summary="Evidence records are explicitly assessed",
        details=[item.id for item in document.evidence],
    )


def _contains_measurement(value: object) -> bool:
    if isinstance(value, bool):
        return False
    if isinstance(value, (int, float)):
        return True
    if isinstance(value, dict):
        return any(_contains_measurement(item) for item in value.values())
    if isinstance(value, list):
        return any(_contains_measurement(item) for item in value)
    return False


def record_substantiation_reason_codes(
    record: object,
    document: PassportDocument,
    now: datetime,
) -> list[str]:
    """Return stable reasons why one evidence record is not substantively usable."""

    from .models import EvidenceRecord

    if not isinstance(record, EvidenceRecord):
        return ["UNSUPPORTED_EVIDENCE_CLASSIFICATION"]
    reasons: list[str] = []
    expected_methods = {
        EvidenceStatus.SELF_DECLARED: AssessmentMethod.PRODUCER_DECLARATION,
        EvidenceStatus.MECHANICALLY_COLLECTED: AssessmentMethod.TOOL_MEASURED,
        EvidenceStatus.EMPIRICALLY_EVALUATED: AssessmentMethod.EMPIRICAL,
        EvidenceStatus.FORMAL_CLAIM_DOCUMENTED: AssessmentMethod.FORMAL,
        EvidenceStatus.INDEPENDENTLY_REVIEWED: AssessmentMethod.INDEPENDENT_REVIEW,
    }
    expected = expected_methods.get(record.status)
    if expected is not None and record.assessment_method != expected:
        reasons.append("UNSUPPORTED_EVIDENCE_CLASSIFICATION")
    if record.kind.value == "empirical_evaluation":
        if record.assessment_method != AssessmentMethod.EMPIRICAL:
            reasons.append("UNSUPPORTED_EVIDENCE_CLASSIFICATION")
        if not _contains_measurement(record.result) or not any(
            value > 0 for value in record.sample_sizes.values()
        ):
            reasons.append("MISSING_ASSESSMENT_MEASUREMENTS")
        if not record.threat_model or not record.adversary_assumptions:
            reasons.append("UNSUPPORTED_EVIDENCE_CLASSIFICATION")
    if record.kind.value == "formal_privacy_claim" and (
        record.assessment_method != AssessmentMethod.FORMAL or record.formal_claim is None
    ):
        reasons.append("UNSUPPORTED_EVIDENCE_CLASSIFICATION")
    if record.status == EvidenceStatus.INDEPENDENTLY_REVIEWED and (
        record.assessment_method != AssessmentMethod.INDEPENDENT_REVIEW
        or record.evaluator_identity is None
        or not record.independence_assertion
    ):
        reasons.append("UNSUPPORTED_EVIDENCE_CLASSIFICATION")
    if not record.scope.strip():
        reasons.append("MISSING_ASSESSMENT_SCOPE")
    if (
        record.assessed_asset_id != document.asset.id
        or record.assessed_asset_version != document.asset.version
    ):
        reasons.append("INAPPLICABLE_EVIDENCE")
    if record.status in {EvidenceStatus.EVIDENCE_EXPIRED, EvidenceStatus.EVIDENCE_REVOKED} or (
        record.expires_at is not None and record.expires_at < now
    ):
        reasons.append("EXPIRED_EVIDENCE")
    if record.status == EvidenceStatus.CONFLICTING:
        reasons.append("CONFLICTING_EVIDENCE")
    return list(dict.fromkeys(reasons))


def _substantiation_check(document: PassportDocument, now: datetime) -> CheckResult:
    if not document.evidence:
        return CheckResult(
            status=CheckStatus.MISSING,
            summary="No evidence is present for substantiation",
            reason_codes=["INSUFFICIENT_EVIDENCE"],
        )
    failures = {
        item.id: record_substantiation_reason_codes(item, document, now)
        for item in document.evidence
    }
    failures = {key: value for key, value in failures.items() if value}
    if failures:
        return CheckResult(
            status=CheckStatus.INVALID,
            summary="One or more evidence records are unsupported or inapplicable",
            details=[
                f"{evidence_id}: {', '.join(codes)}" for evidence_id, codes in failures.items()
            ],
            reason_codes=list(dict.fromkeys(code for codes in failures.values() for code in codes)),
        )
    return CheckResult(
        status=CheckStatus.VALID,
        summary="Evidence methods, measurements, scope, and asset bindings are structurally supported",
        details=[item.id for item in document.evidence],
        reason_codes=["EVIDENCE_SUBSTANTIATED"],
    )


def _freshness_check(
    document: PassportDocument, now: datetime, attestation_freshness: list[bool]
) -> CheckResult:
    stale: list[str] = []
    if document.governance.expires_at and now > document.governance.expires_at:
        stale.append("passport governance evidence has expired")
    if document.governance.revocation.status != RevocationStatus.ACTIVE:
        stale.append(f"passport is {document.governance.revocation.status.value}")
    for item in document.evidence:
        if item.expires_at and now > item.expires_at:
            stale.append(f"{item.id}: expired by timestamp")
        if item.status in {EvidenceStatus.EVIDENCE_EXPIRED, EvidenceStatus.EVIDENCE_REVOKED}:
            stale.append(f"{item.id}: status is {item.status.value}")
    for index, fresh in enumerate(attestation_freshness):
        if not fresh:
            stale.append(f"attestation {index}: expired")
    if stale:
        return CheckResult(
            status=CheckStatus.INVALID,
            summary="Passport or evidence is not current",
            details=stale,
        )
    if not document.evidence:
        return CheckResult(
            status=CheckStatus.MISSING,
            summary="No evidence exists to assess for freshness",
        )
    return CheckResult(
        status=CheckStatus.VALID,
        summary="Passport and evidence are current at verification time",
    )


def _issuer_identity_check(
    document: PassportDocument, valid_bindings: list[AttestationVerification]
) -> CheckResult:
    if not document.attestations:
        return CheckResult(status=CheckStatus.MISSING, summary="No issuer attestation is present")
    if valid_bindings:
        return CheckResult(
            status=CheckStatus.VALID,
            summary="A cryptographic issuer identifier controls a valid signing key",
            details=[
                "This validates key control and document binding, not a legal or organizational identity"
            ],
        )
    return CheckResult(
        status=CheckStatus.INVALID,
        summary="No cryptographically valid issuer identity binding was found",
    )


def _authorization_check(
    document: PassportDocument,
    store: TrustStore | None,
    attestation_results: list[AttestationVerification],
) -> CheckResult:
    if store is None:
        return _unchecked("No trust store was supplied; issuer authorization was not checked")
    if not document.attestations:
        return CheckResult(status=CheckStatus.MISSING, summary="No issuer attestation is present")
    authorized = [
        item
        for item in attestation_results
        if item.signature_valid and item.binding_valid and item.trusted and item.authorized
    ]
    if authorized:
        return CheckResult(
            status=CheckStatus.VALID,
            summary="A trusted issuer is authorized for the attested role, claims, and scope",
        )
    return CheckResult(
        status=CheckStatus.INVALID,
        summary="No valid attestation is both trusted and authorized",
        details=[detail for item in attestation_results for detail in item.details],
    )


def _evaluator_verifications(
    document: PassportDocument,
    store: TrustStore | None,
    attestation_results: list[AttestationVerification],
) -> list[EvaluatorVerification]:
    results: list[EvaluatorVerification] = []
    for evidence in document.evidence:
        evaluator_id = evidence.evaluator_identity.id if evidence.evaluator_identity else None
        if evaluator_id is None:
            missing = CheckResult(
                status=CheckStatus.MISSING,
                summary="Evidence does not declare an evaluator identity",
                reason_codes=["UNVERIFIED_EVALUATOR_IDENTITY"],
            )
            results.append(
                EvaluatorVerification(
                    evidence_id=evidence.id,
                    evaluator_id=None,
                    identity=missing,
                    authorization=CheckResult(
                        status=CheckStatus.NOT_CHECKED,
                        summary="Evaluator authorization cannot be checked without an identity",
                        reason_codes=["UNAUTHORIZED_EVALUATOR"],
                    ),
                    independence=CheckResult(
                        status=CheckStatus.NOT_CHECKED,
                        summary="Evaluator independence was not requested or established",
                        reason_codes=["UNESTABLISHED_INDEPENDENCE"],
                    ),
                )
            )
            continue
        matching: list[tuple[Attestation, AttestationVerification]] = []
        for attestation, attestation_result in zip(
            document.attestations, attestation_results, strict=True
        ):
            claim_bound = bool(
                {"*", evidence.id, evidence.type, evidence.category.value}
                & set(attestation.claim_types)
            )
            scope_bound = attestation.scope in {
                "*",
                "entire_asset",
                "entire_artifact",
                document.asset.assessment_scope,
                evidence.scope,
            }
            if attestation.issuer_id == evaluator_id and claim_bound and scope_bound:
                matching.append((attestation, attestation_result))
        authenticated = [
            pair
            for pair in matching
            if pair[1].signature_valid and pair[1].binding_valid and pair[1].trusted
        ]
        authorized = [pair for pair in authenticated if pair[1].authorized]
        if authenticated:
            identity = CheckResult(
                status=CheckStatus.VALID,
                summary="Evaluator controls a trusted key bound to this evidence and asset",
                reason_codes=["EVALUATOR_IDENTITY_VERIFIED"],
            )
        elif matching and store is None:
            identity = CheckResult(
                status=CheckStatus.NOT_CHECKED,
                summary="Evaluator signature is present but no consumer trust store was supplied",
                reason_codes=["UNVERIFIED_EVALUATOR_IDENTITY"],
            )
        else:
            identity = CheckResult(
                status=CheckStatus.INVALID,
                summary="No trusted attestation binds this evaluator to the evidence",
                reason_codes=["UNVERIFIED_EVALUATOR_IDENTITY"],
            )
        authorization = CheckResult(
            status=CheckStatus.VALID if authorized else CheckStatus.INVALID,
            summary=(
                "Evaluator is authorized for the attested role, evidence, and scope"
                if authorized
                else "Evaluator is not authorized for the evidence and scope"
            ),
            reason_codes=["EVALUATOR_AUTHORIZED" if authorized else "UNAUTHORIZED_EVALUATOR"],
        )
        if evidence.assessment_method != AssessmentMethod.INDEPENDENT_REVIEW:
            independence = CheckResult(
                status=CheckStatus.NOT_CHECKED,
                summary="This evidence does not claim an independent review",
            )
        else:
            independent_roles = {"independent_assessor", "reviewer"}
            role_valid = any(pair[0].issuer_role in independent_roles for pair in authorized)
            independent = bool(
                authorized
                and role_valid
                and evaluator_id != document.governance.issuer.id
                and evidence.independence_assertion
            )
            independence = CheckResult(
                status=CheckStatus.VALID if independent else CheckStatus.INVALID,
                summary=(
                    "Authenticated authorized reviewer is distinct from the passport issuer"
                    if independent
                    else "Evaluator independence is not established"
                ),
                reason_codes=[
                    "EVALUATOR_INDEPENDENCE_ESTABLISHED"
                    if independent
                    else "UNESTABLISHED_INDEPENDENCE"
                ],
            )
        results.append(
            EvaluatorVerification(
                evidence_id=evidence.id,
                evaluator_id=evaluator_id,
                identity=identity,
                authorization=authorization,
                independence=independence,
            )
        )
    return results


def _revocation_check(
    document: PassportDocument,
    store: TrustStore | None,
    now: datetime,
    attestation_results: list[AttestationVerification],
) -> CheckResult:
    revoked = []
    if document.governance.revocation.status != RevocationStatus.ACTIVE:
        revoked.append(f"passport is {document.governance.revocation.status.value}")
    revoked.extend(
        f"claim {claim.id} is {claim.revocation.value}"
        for claim in document.claims
        if claim.revocation != RevocationStatus.ACTIVE
    )
    revoked.extend(
        f"evidence {item.id} is revoked"
        for item in document.evidence
        if item.status == EvidenceStatus.EVIDENCE_REVOKED
    )
    revoked.extend(
        "attestation signing key is revoked" for item in attestation_results if item.revoked
    )
    if revoked:
        return CheckResult(
            status=CheckStatus.INVALID,
            summary="Revoked or superseded content is present",
            details=revoked,
        )
    if store is None:
        return _unchecked("No trust store was supplied; signer revocation was not checked")
    if store.revocation_checked_at is None or store.revocation_max_age_days is None:
        return CheckResult(
            status=CheckStatus.INDETERMINATE,
            summary="Trust-store revocation freshness is not fully declared",
        )
    if store.revocation_checked_at > now:
        return CheckResult(
            status=CheckStatus.INVALID,
            summary="Trust-store revocation timestamp is in the future",
        )
    maximum_age = timedelta(days=store.revocation_max_age_days)
    if now - store.revocation_checked_at > maximum_age:
        return CheckResult(
            status=CheckStatus.INDETERMINATE,
            summary="Trust-store revocation information is stale",
            details=[f"last checked {store.revocation_checked_at.isoformat()}"],
        )
    return CheckResult(
        status=CheckStatus.VALID,
        summary="No declared revocation was found and trust-store status is current",
    )


def _applicability_check(
    document: PassportDocument,
    now: datetime,
    asset_integrity: CheckResult,
    attestation_binding: CheckResult,
) -> CheckResult:
    if not document.evidence:
        return CheckResult(
            status=CheckStatus.MISSING,
            summary="No evidence exists for an applicability assessment",
        )
    invalid: list[str] = []
    indeterminate: list[str] = []
    reason_codes: list[str] = []
    if asset_integrity.status == CheckStatus.INVALID:
        invalid.append("supplied asset does not match the passport's exact artifact binding")
        reason_codes.append("SIGNED_ASSERTION_ASSET_MISMATCH")
    elif asset_integrity.status != CheckStatus.VALID:
        indeterminate.append("the supplied asset was not independently matched to the passport")
        reason_codes.append("ASSET_APPLICABILITY_UNKNOWN")
    if attestation_binding.status == CheckStatus.INVALID:
        invalid.append("a cryptographically authentic attestation is not bound to current content")
        reason_codes.append("ATTESTATION_NOT_APPLICABLE")
    for item in document.evidence:
        if item.status in {
            EvidenceStatus.EVIDENCE_EXPIRED,
            EvidenceStatus.EVIDENCE_REVOKED,
            EvidenceStatus.CONFLICTING,
        } or (item.expires_at is not None and item.expires_at < now):
            invalid.append(f"{item.id}: {item.status.value}")
        elif (
            item.status
            in {
                EvidenceStatus.NOT_ASSESSED,
                EvidenceStatus.INCONCLUSIVE,
                EvidenceStatus.UNSUPPORTED,
                EvidenceStatus.UNKNOWN_APPLICABILITY,
            }
            or item.visibility == EvidenceVisibility.WITHHELD
        ):
            indeterminate.append(f"{item.id}: applicability cannot be established")
    context_values = {
        "purpose": document.context.purpose,
        "destination": document.context.destination,
        "consumer_id": document.context.consumer_id,
        "consumer_class": document.context.consumer_class,
        "distribution_model": document.context.distribution_model,
        "sharing_context": document.context.sharing_context,
        "jurisdictions": document.context.jurisdictions,
        "data_categories": document.context.data_categories,
        "sensitivity_classification": document.context.sensitivity_classification,
    }
    for claim in document.claims:
        if claim.expires_at is not None and claim.expires_at < now:
            invalid.append(f"{claim.id}: claim has expired")
        for key, expected in claim.applicability_conditions.items():
            if key not in context_values:
                indeterminate.append(
                    f"{claim.id}: applicability condition {key!r} is not supported"
                )
            elif context_values[key] != expected:
                invalid.append(
                    f"{claim.id}: requires {key}={expected!r}, observed {context_values[key]!r}"
                )
    if invalid:
        return CheckResult(
            status=CheckStatus.INVALID,
            summary="Evidence or claims are not applicable to this asset release context",
            details=invalid,
            reason_codes=reason_codes or ["ASSESSMENT_NOT_APPLICABLE"],
        )
    if indeterminate:
        return CheckResult(
            status=CheckStatus.INDETERMINATE,
            summary="Applicability cannot be established for all evidence",
            details=indeterminate,
            reason_codes=reason_codes or ["ASSESSMENT_APPLICABILITY_UNKNOWN"],
        )
    return CheckResult(
        status=CheckStatus.VALID,
        summary="Evidence and claim applicability conditions match the declared context",
        reason_codes=["ASSESSMENT_APPLICABLE"],
    )


def _claim_consistency_check(document: PassportDocument) -> CheckResult:
    if not document.claims:
        return CheckResult(
            status=CheckStatus.MISSING, summary="No explicit privacy claims are present"
        )
    conflicts = [item.id for item in document.evidence if item.status == EvidenceStatus.CONFLICTING]
    conflicts.extend(
        claim.id for claim in document.claims if claim.revocation != RevocationStatus.ACTIVE
    )
    if conflicts:
        return CheckResult(
            status=CheckStatus.INVALID,
            summary="Claims conflict with evidence or revocation state",
            details=conflicts,
        )
    return CheckResult(
        status=CheckStatus.VALID,
        summary="Claim bindings are internally consistent with referenced evidence",
        details=[claim.id for claim in document.claims],
    )


def _scientific_review_check(
    document: PassportDocument,
    evaluator_verifications: list[EvaluatorVerification],
) -> CheckResult:
    reviewed = [
        item.evidence_id
        for item in evaluator_verifications
        if item.independence.status == CheckStatus.VALID
    ]
    if reviewed:
        return CheckResult(
            status=CheckStatus.VALID,
            summary="At least one independent review is authenticated and authorized",
            details=reviewed,
        )
    if not document.evidence:
        return CheckResult(status=CheckStatus.MISSING, summary="No evidence is present")
    return CheckResult(
        status=CheckStatus.INDETERMINATE,
        summary="No authenticated, authorized independent review is established",
        reason_codes=["UNESTABLISHED_INDEPENDENCE"],
    )


def verify(
    *,
    passport: str | Path | PrivacyPassport | PassportDocument,
    asset: str | Path | None = None,
    dataset: str | Path | None = None,
    trust_store: str | Path | TrustStore | None = None,
    now: datetime | None = None,
) -> VerificationResult:
    if asset is not None and dataset is not None:
        return _invalid_passport_result("Supply only one of asset or legacy dataset")
    local_asset = asset if asset is not None else dataset
    source_path: Path | None = None
    try:
        if isinstance(passport, PassportDocument):
            document = passport
        elif isinstance(passport, PrivacyPassport):
            document = passport.document
            source_path = passport.source_path
        else:
            loaded = PrivacyPassport.load(passport)
            document = loaded.document
            source_path = loaded.source_path
    except (ValidationError, PydanticValidationError, OSError) as exc:
        return _invalid_passport_result(str(exc))

    if isinstance(trust_store, TrustStore):
        store = trust_store
    elif trust_store is not None:
        try:
            store = load_trust_store(trust_store)
        except ValidationError as exc:
            return _invalid_passport_result(f"Trust store is invalid: {exc}")
    else:
        store = None
    current = now or datetime.now(timezone.utc)
    attestation_results = [
        verify_attestation(item, document, trust_store=store, now=current)
        for item in document.attestations
    ]
    valid_bindings = [
        item for item in attestation_results if item.signature_valid and item.binding_valid
    ]
    valid_signatures = [item for item in attestation_results if item.signature_valid]
    if not document.attestations:
        signature_check = CheckResult(
            status=CheckStatus.MISSING,
            summary="Passport has no attestations",
            reason_codes=["SIGNATURE_MISSING"],
        )
    elif valid_signatures:
        signature_check = CheckResult(
            status=CheckStatus.VALID,
            summary="At least one cryptographic signature is authentic",
            details=[detail for result in valid_signatures for detail in result.details],
            reason_codes=["SIGNATURE_VALID"],
        )
    else:
        signature_check = CheckResult(
            status=CheckStatus.INVALID,
            summary="No attestation has a valid cryptographic signature",
            details=[detail for result in attestation_results for detail in result.details],
            reason_codes=["SIGNATURE_INVALID"],
        )
    if not document.attestations:
        binding_check = CheckResult(
            status=CheckStatus.MISSING,
            summary="Passport has no attestation binding",
            reason_codes=["ATTESTATION_BINDING_MISSING"],
        )
    elif valid_bindings:
        binding_check = CheckResult(
            status=CheckStatus.VALID,
            summary="At least one authentic attestation is bound to current passport content",
            details=[detail for result in valid_bindings for detail in result.details],
            reason_codes=["ATTESTATION_BINDING_VALID"],
        )
    elif valid_signatures:
        binding_check = CheckResult(
            status=CheckStatus.INVALID,
            summary="Authentic signature does not bind the current passport content",
            details=[detail for result in valid_signatures for detail in result.details],
            reason_codes=["ATTESTATION_BINDING_INVALID"],
        )
    else:
        binding_check = CheckResult(
            status=CheckStatus.NOT_CHECKED,
            summary="Attestation binding cannot be checked without an authentic signature",
            reason_codes=["ATTESTATION_BINDING_NOT_CHECKED"],
        )
    if store is None:
        trust_check = _unchecked("No trust store was supplied; issuer trust is not established")
    elif any(
        item.signature_valid and item.binding_valid and item.trusted for item in attestation_results
    ):
        trust_check = CheckResult(
            status=CheckStatus.VALID,
            summary="At least one valid signer is trusted",
            reason_codes=["ISSUER_TRUSTED"],
        )

    elif valid_bindings:
        trust_check = CheckResult(
            status=CheckStatus.INVALID,
            summary="Valid signatures were found, but none are trusted",
            details=[detail for result in valid_bindings for detail in result.details],
            reason_codes=["ISSUER_UNTRUSTED"],
        )
    else:
        trust_check = CheckResult(
            status=CheckStatus.INVALID,
            summary="Issuer trust cannot be established without a valid bound signature",
            reason_codes=["ISSUER_TRUST_UNESTABLISHED"],
        )
    identity_check = _issuer_identity_check(document, valid_bindings)
    authorization_check = _authorization_check(document, store, attestation_results)
    asset_check = _asset_check(document, local_asset)
    evidence_check = _evidence_integrity_check(
        document, source_path.parent if source_path is not None else None
    )
    evidence_manifest_digest = f"sha256:{hashlib.sha256(canonicalize([item.model_dump(mode='json') for item in document.evidence])).hexdigest()}"
    passport_digest = (
        f"sha256:{hashlib.sha256(canonicalize(document.model_dump(mode='json'))).hexdigest()}"
    )
    trust_store_digest = (
        f"sha256:{hashlib.sha256(canonicalize(store.model_dump(mode='json'))).hexdigest()}"
        if store is not None
        else None
    )
    evaluator_checks = _evaluator_verifications(document, store, attestation_results)

    return VerificationResult(
        passport_id=document.id,
        passport_digest=passport_digest,
        asset_id=document.asset.id,
        asset_version=document.asset.version,
        context=document.context,
        evidence_categories=sorted(
            {item.category for item in document.evidence}, key=lambda item: item.value
        ),
        evaluator_verifications=evaluator_checks,
        spec_validity=CheckResult(
            status=CheckStatus.VALID,
            summary="Passport conforms to the Open Privacy Evidence Specification 0.1",
            reason_codes=["PASSPORT_VALID"],
        ),
        asset_integrity=asset_check,
        evidence_integrity=evidence_check,
        signature_validity=signature_check,
        attestation_binding=binding_check,
        issuer_trust=trust_check,
        evidence_completeness=_completeness_check(document),
        evidence_substantiation=_substantiation_check(document, current),
        evidence_freshness=_freshness_check(
            document, current, [item.fresh for item in attestation_results]
        ),
        issuer_identity=identity_check,
        issuer_authorization=authorization_check,
        revocation_status=_revocation_check(document, store, current, attestation_results),
        assessment_applicability=_applicability_check(
            document, current, asset_check, binding_check
        ),
        claim_consistency=_claim_consistency_check(document),
        scientific_review_status=_scientific_review_check(document, evaluator_checks),
        evidence_manifest_digest=evidence_manifest_digest,
        trust_store_digest=trust_store_digest,
        verified_at=current,
    )
