"""Versioned assurance context and an optional Open Policy Agent boundary."""

from __future__ import annotations

import hashlib
import json
import subprocess
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Literal

from pydantic import Field, field_validator

from .errors import PolicyError, ValidationError
from .jsonutil import canonicalize, dumps_pretty
from .models import (
    AssetIdentity,
    CheckResult,
    EvidenceCategory,
    EvidenceRecord,
    GenerationProvenance,
    Governance,
    PassportDocument,
    PolicyStatus,
    PrivacyClaim,
    ProcessingContext,
    ReleaseRequest,
    StrictModel,
    VerificationResult,
    normalize_utc,
)
from .passport import PrivacyPassport

_VERIFICATION_DIMENSIONS = (
    "spec_validity",
    "asset_integrity",
    "evidence_integrity",
    "signature_validity",
    "attestation_binding",
    "issuer_identity",
    "issuer_trust",
    "issuer_authorization",
    "revocation_status",
    "evidence_completeness",
    "evidence_substantiation",
    "evidence_freshness",
    "assessment_applicability",
    "claim_consistency",
    "scientific_review_status",
)


class AssuranceContext(StrictModel):
    """Normalized, engine-neutral input for release policy evaluation."""

    context_version: Literal["0.1"] = "0.1"
    generated_at: datetime
    request: ReleaseRequest
    asset: AssetIdentity
    processing_context: ProcessingContext
    generation: GenerationProvenance | None = None
    governance: Governance
    evidence: list[EvidenceRecord] = Field(default_factory=list)
    claims: list[PrivacyClaim] = Field(default_factory=list)
    evidence_categories: list[EvidenceCategory] = Field(default_factory=list)
    verification_dimensions: dict[str, CheckResult]
    context_digest: str = Field(pattern=r"^sha256:[0-9a-f]{64}$")

    _utc_generated_at = field_validator("generated_at")(normalize_utc)


class OpaDecision(StrictModel):
    """A bounded interpretation of one OPA query result."""

    status: PolicyStatus
    query: str
    context_digest: str = Field(pattern=r"^sha256:[0-9a-f]{64}$")
    policy_digest: str = Field(pattern=r"^sha256:[0-9a-f]{64}$")
    reasons: list[str] = Field(min_length=1)
    evaluated_at: datetime

    _utc_evaluated_at = field_validator("evaluated_at")(normalize_utc)


def _digest(value: Any) -> str:
    return f"sha256:{hashlib.sha256(canonicalize(value)).hexdigest()}"


def _document(value: str | Path | PrivacyPassport | PassportDocument) -> PassportDocument:
    if isinstance(value, PassportDocument):
        return value
    if isinstance(value, PrivacyPassport):
        return value.document
    return PrivacyPassport.load(value).document


def _asset_digest(document: PassportDocument) -> str | None:
    exact = sorted(
        item.digest
        for item in document.asset.fingerprints
        if item.kind.value in {"artifact_bytes", "directory_manifest"}
    )
    return f"sha256:{exact[0]}" if exact else None


def build_assurance_context(
    *,
    passport: str | Path | PrivacyPassport | PassportDocument,
    request: ReleaseRequest,
    verification: VerificationResult,
    now: datetime | None = None,
) -> AssuranceContext:
    """Build a deterministic-shape policy input while rejecting inconsistent bindings."""

    document = _document(passport)
    if request.asset_id != document.asset.id or request.asset_version != document.asset.version:
        raise ValidationError("Assurance request does not identify the passport asset version")
    if verification.asset_id not in {None, document.asset.id}:
        raise ValidationError("Verification result refers to a different asset")
    if verification.asset_version not in {None, document.asset.version}:
        raise ValidationError("Verification result refers to a different asset version")

    passport_digest = _digest(document.model_dump(mode="json"))
    evidence_digest = _digest([item.model_dump(mode="json") for item in document.evidence])
    expected_bindings = {
        "passport_digest": passport_digest,
        "asset_digest": _asset_digest(document),
        "evidence_manifest_digest": evidence_digest,
        "trust_store_digest": verification.trust_store_digest,
    }
    if verification.passport_digest not in {None, passport_digest}:
        raise ValidationError("Verification result passport digest is inconsistent")
    if verification.evidence_manifest_digest not in {None, evidence_digest}:
        raise ValidationError("Verification result evidence digest is inconsistent")
    for field_name, expected in expected_bindings.items():
        supplied = getattr(request, field_name)
        if supplied is not None and supplied != expected:
            raise ValidationError(f"Assurance request {field_name} is inconsistent")
    bound_request = request.model_copy(
        update={
            field_name: expected
            for field_name, expected in expected_bindings.items()
            if getattr(request, field_name) is None
        }
    )
    dimensions = {name: getattr(verification, name) for name in _VERIFICATION_DIMENSIONS}
    context_value: dict[str, Any] = {
        "context_version": "0.1",
        "generated_at": now or datetime.now(timezone.utc),
        "request": bound_request,
        "asset": document.asset,
        "processing_context": document.context,
        "generation": document.generation,
        "governance": document.governance,
        "evidence": document.evidence,
        "claims": document.claims,
        "evidence_categories": verification.evidence_categories,
        "verification_dimensions": dimensions,
        "context_digest": f"sha256:{'0' * 64}",
    }
    unsigned = AssuranceContext.model_validate(context_value)
    digest = _digest(unsigned.model_dump(mode="json", exclude={"context_digest"}))
    return unsigned.model_copy(update={"context_digest": digest})


def _opa_value(payload: Any) -> Any:
    if not isinstance(payload, dict):
        raise PolicyError("OPA output is not a JSON object")
    results = payload.get("result")
    if results == []:
        return None
    if not isinstance(results, list) or len(results) != 1:
        raise PolicyError("OPA output must contain exactly one result")
    result = results[0]
    if not isinstance(result, dict):
        raise PolicyError("OPA result is malformed")
    expressions = result.get("expressions")
    if not isinstance(expressions, list) or len(expressions) != 1:
        raise PolicyError("OPA result must contain exactly one expression")
    expression = expressions[0]
    if not isinstance(expression, dict) or "value" not in expression:
        raise PolicyError("OPA expression is missing its value")
    return expression["value"]


def evaluate_opa(
    *,
    context: AssuranceContext,
    policy_path: str | Path,
    query: str = "data.privacyaware.release",
    executable: str = "opa",
    timeout_seconds: float = 10.0,
    now: datetime | None = None,
) -> OpaDecision:
    """Evaluate a Rego query without installing, downloading, or emulating OPA."""

    policy = Path(policy_path)
    if not policy.is_file():
        raise PolicyError(f"Rego policy is not a readable file: {policy}")
    policy_digest = f"sha256:{hashlib.sha256(policy.read_bytes()).hexdigest()}"
    evaluated_at = now or datetime.now(timezone.utc)
    mandatory_failures = [
        name
        for name, result in context.verification_dimensions.items()
        if result.status.value == "INVALID"
    ]
    if mandatory_failures:
        return OpaDecision(
            status=PolicyStatus.FAIL,
            query=query,
            context_digest=context.context_digest,
            policy_digest=policy_digest,
            reasons=[
                "OPA was not invoked because mandatory verification failed: "
                + ", ".join(sorted(mandatory_failures))
            ],
            evaluated_at=evaluated_at,
        )
    try:
        completed = subprocess.run(  # noqa: S603 - explicit argv, no shell
            [
                executable,
                "eval",
                "--format=json",
                "--stdin-input",
                "--data",
                str(policy),
                query,
            ],
            input=dumps_pretty(context.model_dump(mode="json")).encode("utf-8"),
            capture_output=True,
            check=False,
            timeout=timeout_seconds,
        )
    except FileNotFoundError:
        return OpaDecision(
            status=PolicyStatus.ERROR,
            query=query,
            context_digest=context.context_digest,
            policy_digest=policy_digest,
            reasons=[f"OPA executable is unavailable: {executable}"],
            evaluated_at=evaluated_at,
        )
    except subprocess.TimeoutExpired:
        return OpaDecision(
            status=PolicyStatus.ERROR,
            query=query,
            context_digest=context.context_digest,
            policy_digest=policy_digest,
            reasons=["OPA evaluation exceeded its configured timeout"],
            evaluated_at=evaluated_at,
        )
    stdout = completed.stdout or b""
    stderr = completed.stderr or b""
    if len(stdout) > 4 * 1024 * 1024 or len(stderr) > 1024 * 1024:
        return OpaDecision(
            status=PolicyStatus.ERROR,
            query=query,
            context_digest=context.context_digest,
            policy_digest=policy_digest,
            reasons=["OPA output exceeded the configured safety limit"],
            evaluated_at=evaluated_at,
        )
    if completed.returncode != 0:
        detail = stderr.decode("utf-8", errors="replace").strip()[:2048]
        return OpaDecision(
            status=PolicyStatus.ERROR,
            query=query,
            context_digest=context.context_digest,
            policy_digest=policy_digest,
            reasons=[f"OPA evaluation failed: {detail or 'no diagnostic'}"],
            evaluated_at=evaluated_at,
        )
    try:
        value = _opa_value(json.loads(stdout))
    except (json.JSONDecodeError, UnicodeDecodeError, PolicyError) as exc:
        return OpaDecision(
            status=PolicyStatus.ERROR,
            query=query,
            context_digest=context.context_digest,
            policy_digest=policy_digest,
            reasons=[f"OPA returned malformed output: {exc}"],
            evaluated_at=evaluated_at,
        )
    reasons: list[str]
    if value is None:
        status = PolicyStatus.INDETERMINATE
        reasons = ["OPA query was undefined"]
    elif isinstance(value, bool):
        status = PolicyStatus.PASS if value else PolicyStatus.FAIL
        reasons = ["OPA query allowed the release" if value else "OPA query denied the release"]
    elif isinstance(value, dict) and isinstance(value.get("allow"), bool):
        status = PolicyStatus.PASS if value["allow"] else PolicyStatus.FAIL
        supplied_reasons = value.get("reasons")
        reasons = (
            [str(item) for item in supplied_reasons]
            if isinstance(supplied_reasons, list) and supplied_reasons
            else ["OPA policy returned a structured release decision"]
        )
    else:
        status = PolicyStatus.ERROR
        reasons = ["OPA query must return a boolean or an object containing boolean allow"]
    return OpaDecision(
        status=status,
        query=query,
        context_digest=context.context_digest,
        policy_digest=policy_digest,
        reasons=reasons,
        evaluated_at=evaluated_at,
    )
