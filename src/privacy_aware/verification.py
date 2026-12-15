"""Dimensioned, offline passport verification."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from pathlib import Path
from urllib.parse import urlparse

from pydantic import ValidationError as PydanticValidationError

from .errors import FingerprintError, ValidationError
from .fingerprints import hash_file, inspect_dataset
from .formats import load_json_or_yaml
from .models import (
    CheckResult,
    CheckStatus,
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
        ),
        asset_integrity=_unchecked("Asset was not checked because the passport is invalid"),
        evidence_integrity=_unchecked("Evidence was not checked because the passport is invalid"),
        signature_validity=_unchecked(
            "Signatures were not checked because the passport is invalid"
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
            return _unchecked(
                "No local asset was supplied; the immutable platform snapshot was not queried"
            )
        return _unchecked("No local asset artifact was supplied")
    try:
        actual = inspect_dataset(asset)
    except FingerprintError as exc:
        return CheckResult(
            status=CheckStatus.INVALID,
            summary="Asset could not be fingerprinted",
            details=[str(exc)],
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
        )
    return CheckResult(
        status=CheckStatus.INVALID,
        summary="Asset artifact fingerprint does not match",
        details=[
            f"Expected one of {sorted(expected_exact)}",
            f"Observed {sorted(actual_exact)}",
        ],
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
        )
    if unavailable:
        return CheckResult(
            status=CheckStatus.INDETERMINATE,
            summary="Some evidence artifact bindings could not be checked",
            details=matched + unavailable,
        )
    return CheckResult(
        status=CheckStatus.VALID,
        summary="All bound evidence artifacts match",
        details=[f"Matched evidence {item}" for item in matched],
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


def _applicability_check(document: PassportDocument, now: datetime) -> CheckResult:
    if not document.evidence:
        return CheckResult(
            status=CheckStatus.MISSING,
            summary="No evidence exists for an applicability assessment",
        )
    invalid: list[str] = []
    indeterminate: list[str] = []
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
        )
    if indeterminate:
        return CheckResult(
            status=CheckStatus.INDETERMINATE,
            summary="Applicability cannot be established for all evidence",
            details=indeterminate,
        )
    return CheckResult(
        status=CheckStatus.VALID,
        summary="Evidence and claim applicability conditions match the declared context",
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


def _scientific_review_check(document: PassportDocument) -> CheckResult:
    accepted_formal_review_states = {
        "independent_reviewed",
        "independently_reviewed",
        "reviewed_by_independent_party",
        "peer_reviewed",
    }
    reviewed = [
        item.id
        for item in document.evidence
        if item.status == EvidenceStatus.INDEPENDENTLY_REVIEWED
        or (
            item.formal_claim is not None
            and item.formal_claim.independent_review_status.lower().replace(" ", "_")
            in accepted_formal_review_states
        )
    ]
    if reviewed:
        return CheckResult(
            status=CheckStatus.VALID,
            summary="At least one evidence record declares independent review",
            details=reviewed,
        )
    if not document.evidence:
        return CheckResult(status=CheckStatus.MISSING, summary="No evidence is present")
    return CheckResult(
        status=CheckStatus.INDETERMINATE,
        summary="No independent scientific or technical review is documented",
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
    if not document.attestations:
        signature_check = CheckResult(
            status=CheckStatus.MISSING,
            summary="Passport has no attestations",
        )
    elif valid_bindings:
        signature_check = CheckResult(
            status=CheckStatus.VALID,
            summary="At least one asset-bound signature is valid",
            details=[detail for result in valid_bindings for detail in result.details],
        )
    else:
        signature_check = CheckResult(
            status=CheckStatus.INVALID,
            summary="No attestation has a valid signature and passport binding",
            details=[detail for result in attestation_results for detail in result.details],
        )
    if store is None:
        trust_check = _unchecked("No trust store was supplied; issuer trust is not established")
    elif any(
        item.signature_valid and item.binding_valid and item.trusted for item in attestation_results
    ):
        trust_check = CheckResult(
            status=CheckStatus.VALID,
            summary="At least one valid signer is trusted",
        )

    elif valid_bindings:
        trust_check = CheckResult(
            status=CheckStatus.INVALID,
            summary="Valid signatures were found, but none are trusted",
            details=[detail for result in valid_bindings for detail in result.details],
        )
    else:
        trust_check = CheckResult(
            status=CheckStatus.INVALID,
            summary="Issuer trust cannot be established without a valid bound signature",
        )
    identity_check = _issuer_identity_check(document, valid_bindings)
    authorization_check = _authorization_check(document, store, attestation_results)

    return VerificationResult(
        passport_id=document.id,
        asset_id=document.asset.id,
        asset_version=document.asset.version,
        context=document.context,
        evidence_categories=sorted(
            {item.category for item in document.evidence}, key=lambda item: item.value
        ),
        spec_validity=CheckResult(
            status=CheckStatus.VALID,
            summary="Passport conforms to the Open Privacy Evidence Specification 0.1",
        ),
        asset_integrity=_asset_check(document, local_asset),
        evidence_integrity=_evidence_integrity_check(
            document, source_path.parent if source_path is not None else None
        ),
        signature_validity=signature_check,
        issuer_trust=trust_check,
        evidence_completeness=_completeness_check(document),
        evidence_freshness=_freshness_check(
            document, current, [item.fresh for item in attestation_results]
        ),
        issuer_identity=identity_check,
        issuer_authorization=authorization_check,
        revocation_status=_revocation_check(document, store, current, attestation_results),
        assessment_applicability=_applicability_check(document, current),
        claim_consistency=_claim_consistency_check(document),
        scientific_review_status=_scientific_review_check(document),
        verified_at=current,
    )
