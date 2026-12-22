"""Typed Open Privacy Evidence Specification 0.1 models."""

from __future__ import annotations

from datetime import datetime, timezone
from enum import Enum
from typing import Any, Literal

from pydantic import AliasChoices, BaseModel, ConfigDict, Field, field_validator, model_validator


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


def normalize_utc(value: datetime | None) -> datetime | None:
    """Require an aware instant and normalize it to UTC."""

    if value is None:
        return None
    if value.tzinfo is None or value.utcoffset() is None:
        raise ValueError("timestamp must include a timezone")
    return value.astimezone(timezone.utc)


class StrictModel(BaseModel):
    model_config = ConfigDict(extra="forbid", validate_assignment=True, populate_by_name=True)


class AssetType(str, Enum):
    STRUCTURED_DATASET = "structured_dataset"
    SENSITIVE_PRODUCTION_DATASET = "sensitive_production_dataset"
    DEIDENTIFIED_DATASET = "deidentified_dataset"
    ANONYMIZED_DATASET = "anonymized_dataset"
    PSEUDONYMIZED_DATASET = "pseudonymized_dataset"
    MASKED_DATASET = "masked_dataset"
    SYNTHETIC_DATASET = "synthetic_dataset"
    DATA_PRODUCT = "data_product"
    LAKEHOUSE_TABLE = "lakehouse_table"
    RESEARCH_DATASET = "research_dataset"
    AI_TRAINING_DATASET = "ai_training_dataset"
    AI_EVALUATION_DATASET = "ai_evaluation_dataset"
    RAG_KNOWLEDGE_SOURCE = "rag_knowledge_source"
    OTHER = "other"


class GenerationMethod(str, Enum):
    SCHEMA_ONLY = "schema_only"
    RULE_BASED = "rule_based"
    NON_DP_LEARNED = "non_differentially_private_learned"
    DIFFERENTIALLY_PRIVATE = "differentially_private"
    HYBRID = "hybrid"
    UNKNOWN = "unknown"


class SourceDataClassification(str, Enum):
    PUBLIC = "public"
    INTERNAL = "internal"
    CONFIDENTIAL = "confidential"
    RESTRICTED = "restricted"
    UNKNOWN = "unknown"


class FingerprintKind(str, Enum):
    ARTIFACT_BYTES = "artifact_bytes"
    DIRECTORY_MANIFEST = "directory_manifest"
    SCHEMA = "schema"
    LOGICAL_CONTENT = "logical_content"


class EvidenceKind(str, Enum):
    FORMAL_PRIVACY_CLAIM = "formal_privacy_claim"
    EMPIRICAL_EVALUATION = "empirical_evaluation"
    DIAGNOSTIC = "diagnostic"
    GOVERNANCE_DECLARATION = "governance_declaration"


class EvidenceCategory(str, Enum):
    DATA_CLASSIFICATION = "data_classification"
    DATA_MINIMIZATION = "data_minimization"
    DIRECT_IDENTIFIER_REMOVAL = "direct_identifier_removal"
    PSEUDONYMIZATION = "pseudonymization"
    ANONYMIZATION = "anonymization"
    MASKING_TOKENIZATION = "masking_tokenization"
    DISCLOSURE_RISK_ASSESSMENT = "disclosure_risk_assessment"
    DIFFERENTIAL_PRIVACY = "differential_privacy"
    SYNTHETIC_DATA_PROVENANCE = "synthetic_data_provenance"
    ACCESS_CONTROL = "access_control"
    PURPOSE_RESTRICTION = "purpose_restriction"
    RETENTION_DELETION = "retention_deletion"
    DATA_SHARING_APPROVAL = "data_sharing_approval"
    PET_EXECUTION = "pet_execution"
    INDEPENDENT_ASSESSMENT = "independent_assessment"
    HUMAN_REVIEW_EXCEPTION = "human_review_exception"
    OTHER = "other"


class EvidenceVisibility(str, Enum):
    PUBLIC = "public"
    RESTRICTED = "restricted"
    WITHHELD = "withheld"


class AssessmentMethod(str, Enum):
    PRODUCER_DECLARATION = "producer_declaration"
    TOOL_MEASURED = "tool_measured"
    EMPIRICAL = "empirical"
    FORMAL = "formal"
    DOCUMENT_REVIEW = "document_review"
    INDEPENDENT_REVIEW = "independent_review"


class EvidenceStatus(str, Enum):
    NOT_ASSESSED = "NOT_ASSESSED"
    SELF_DECLARED = "SELF_DECLARED"
    MECHANICALLY_COLLECTED = "MECHANICALLY_COLLECTED"
    EMPIRICALLY_EVALUATED = "EMPIRICALLY_EVALUATED"
    FORMAL_CLAIM_DOCUMENTED = "FORMAL_CLAIM_DOCUMENTED"
    INDEPENDENTLY_REVIEWED = "INDEPENDENTLY_REVIEWED"
    INCONCLUSIVE = "INCONCLUSIVE"
    EVIDENCE_EXPIRED = "EVIDENCE_EXPIRED"
    EVIDENCE_REVOKED = "EVIDENCE_REVOKED"
    CONFLICTING = "CONFLICTING"
    UNSUPPORTED = "UNSUPPORTED"
    UNKNOWN_APPLICABILITY = "UNKNOWN_APPLICABILITY"


class RevocationStatus(str, Enum):
    ACTIVE = "active"
    REVOKED = "revoked"
    SUPERSEDED = "superseded"


class CheckStatus(str, Enum):
    VALID = "VALID"
    INVALID = "INVALID"
    MISSING = "MISSING"
    NOT_CHECKED = "NOT_CHECKED"
    INDETERMINATE = "INDETERMINATE"


class PolicyStatus(str, Enum):
    PASS = "PASS"
    FAIL = "FAIL"
    INDETERMINATE = "INDETERMINATE"
    ERROR = "ERROR"


class Party(StrictModel):
    id: str = Field(min_length=1, max_length=512)
    name: str | None = Field(default=None, max_length=512)
    role: str | None = Field(default=None, max_length=128)
    uri: str | None = Field(default=None, max_length=2048)


class SoftwareComponent(StrictModel):
    name: str = Field(min_length=1, max_length=256)
    version: str = Field(min_length=1, max_length=128)
    uri: str | None = Field(default=None, max_length=2048)


class Fingerprint(StrictModel):
    kind: FingerprintKind
    algorithm: Literal["sha256"] = "sha256"
    digest: str = Field(pattern=r"^[0-9a-f]{64}$")
    scope: str = Field(min_length=1, max_length=2048)
    size_bytes: int | None = Field(default=None, ge=0)
    canonicalization: str | None = Field(default=None, max_length=256)


class ArtifactEntry(StrictModel):
    path: str = Field(min_length=1, max_length=4096)
    size_bytes: int = Field(ge=0)
    sha256: str = Field(pattern=r"^[0-9a-f]{64}$")

    @field_validator("path")
    @classmethod
    def safe_relative_path(cls, value: str) -> str:
        if value.startswith(("/", "\\")) or "\\" in value or ".." in value.split("/"):
            raise ValueError("artifact path must be a safe POSIX relative path")
        return value


class AssetIdentity(StrictModel):
    id: str = Field(min_length=1, max_length=512)
    name: str = Field(min_length=1, max_length=512)
    version: str = Field(min_length=1, max_length=128)
    asset_type: AssetType = AssetType.STRUCTURED_DATASET
    artifact_format: str = Field(min_length=1, max_length=128)
    created_at: datetime
    record_count: int | None = Field(default=None, ge=0)
    assessment_scope: str = Field(default="entire_artifact", min_length=1, max_length=2048)
    immutable_snapshot_id: str | None = Field(default=None, max_length=2048)
    platform_identifier: str | None = Field(default=None, max_length=2048)
    owner_references: list[str] = Field(default_factory=list)
    steward_references: list[str] = Field(default_factory=list)
    upstream_asset_references: list[str] = Field(default_factory=list)
    downstream_asset_references: list[str] = Field(default_factory=list)
    fingerprints: list[Fingerprint] = Field(default_factory=list)
    artifacts: list[ArtifactEntry] = Field(default_factory=list)

    _utc_created_at = field_validator("created_at")(normalize_utc)

    @model_validator(mode="after")
    def require_version_binding(self) -> AssetIdentity:
        if (
            not any(
                item.kind in {FingerprintKind.ARTIFACT_BYTES, FingerprintKind.DIRECTORY_MANIFEST}
                for item in self.fingerprints
            )
            and not self.immutable_snapshot_id
        ):
            raise ValueError(
                "an exact artifact/directory fingerprint or immutable snapshot identifier is required"
            )
        return self


# Compatibility name for pre-PrivacyAware integrations. New code should use AssetIdentity.
DatasetIdentity = AssetIdentity


class PrivateDataUse(StrictModel):
    preprocessing: bool | None = None
    model_selection: bool | None = None
    training: bool | None = None
    validation: bool | None = None
    generation: bool | None = None
    postprocessing: bool | None = None


class GenerationProvenance(StrictModel):
    generator: SoftwareComponent
    method: GenerationMethod
    methodology: str = Field(min_length=1, max_length=4096)
    source_data_classification: SourceDataClassification = SourceDataClassification.UNKNOWN
    private_data_use: PrivateDataUse = Field(default_factory=PrivateDataUse)
    model_identifier: str | None = Field(default=None, max_length=512)
    training_methodology: str | None = Field(default=None, max_length=4096)
    configuration_digest: str | None = Field(default=None, pattern=r"^sha256:[0-9a-f]{64}$")
    preprocessing: list[str] = Field(default_factory=list)
    postprocessing: list[str] = Field(default_factory=list)
    upstream_dataset_references: list[str] = Field(default_factory=list)
    pipeline_identifier: str | None = Field(default=None, max_length=512)
    environment_identifier: str | None = Field(default=None, max_length=512)


class FormalDPClaim(StrictModel):
    epsilon: float = Field(ge=0)
    delta: float = Field(ge=0, lt=1)
    privacy_definition: str = Field(min_length=1, max_length=256)
    privacy_unit: str = Field(min_length=1, max_length=256)
    neighboring_dataset_definition: str = Field(min_length=1, max_length=4096)
    sensitivity_assumptions: list[str] = Field(min_length=1)
    contribution_bounds: dict[str, Any]
    clipping_parameters: dict[str, Any] = Field(default_factory=dict)
    noise_mechanism: str = Field(min_length=1, max_length=512)
    privacy_accountant: SoftwareComponent
    accounting_method: str = Field(min_length=1, max_length=512)
    training_and_release_scope: str = Field(min_length=1, max_length=4096)
    composition_history: list[dict[str, Any]] = Field(default_factory=list)
    mechanism_implementation: SoftwareComponent
    claim_issuer: Party
    independent_review_status: str = Field(min_length=1, max_length=256)
    supporting_references: list[str] = Field(default_factory=list)
    known_limitations: list[str] = Field(min_length=1)


class EvidenceRecord(StrictModel):
    id: str = Field(min_length=1, max_length=512)
    kind: EvidenceKind
    category: EvidenceCategory = EvidenceCategory.OTHER
    type: str = Field(min_length=1, max_length=256)
    version: str = Field(min_length=1, max_length=128)
    status: EvidenceStatus
    assessment_method: AssessmentMethod | None = None
    evaluator: SoftwareComponent
    evaluator_identity: Party | None = None
    assessed_asset_id: str | None = Field(default=None, max_length=512)
    assessed_asset_version: str | None = Field(default=None, max_length=128)
    supporting_evidence_ids: list[str] = Field(default_factory=list)
    independence_assertion: str | None = Field(default=None, max_length=4096)
    observed_at: datetime
    expires_at: datetime | None = None
    scope: str = Field(min_length=1, max_length=4096)
    threat_model: str | None = Field(default=None, max_length=8192)
    adversary_assumptions: list[str] = Field(default_factory=list)
    configuration: dict[str, Any] = Field(default_factory=dict)
    sample_sizes: dict[str, int] = Field(default_factory=dict)
    baseline: dict[str, Any] | None = None
    control: dict[str, Any] | None = None
    uncertainty: dict[str, Any] | None = None
    result: dict[str, Any] = Field(default_factory=dict)
    formal_claim: FormalDPClaim | None = None
    limitations: list[str] = Field(min_length=1)
    visibility: EvidenceVisibility = EvidenceVisibility.PUBLIC
    withheld_fields: list[str] = Field(default_factory=list)
    evidence_artifact: Fingerprint | None = None
    source_uri: str | None = Field(default=None, max_length=2048)
    extensions: dict[str, Any] = Field(default_factory=dict)

    _utc_timestamps = field_validator("observed_at", "expires_at")(normalize_utc)

    @model_validator(mode="after")
    def kind_specific_requirements(self) -> EvidenceRecord:
        if self.expires_at is not None and self.expires_at <= self.observed_at:
            raise ValueError("evidence expires_at must be later than observed_at")
        if self.kind == EvidenceKind.FORMAL_PRIVACY_CLAIM and self.formal_claim is None:
            raise ValueError("formal_privacy_claim evidence requires formal_claim")
        if self.kind != EvidenceKind.FORMAL_PRIVACY_CLAIM and self.formal_claim is not None:
            raise ValueError("formal_claim is only valid for formal_privacy_claim evidence")
        if self.kind == EvidenceKind.EMPIRICAL_EVALUATION:
            if self.assessment_method not in {None, AssessmentMethod.EMPIRICAL}:
                raise ValueError("empirical evidence requires the empirical assessment method")
            if not self.threat_model:
                raise ValueError("empirical evidence requires an explicit threat_model")
            if not self.adversary_assumptions:
                raise ValueError("empirical evidence requires adversary_assumptions")
            if not self.result:
                raise ValueError("empirical evidence requires a result")
        if self.kind == EvidenceKind.FORMAL_PRIVACY_CLAIM and self.assessment_method not in {
            None,
            AssessmentMethod.FORMAL,
        }:
            raise ValueError("formal privacy evidence requires the formal assessment method")
        expected_methods = {
            EvidenceStatus.SELF_DECLARED: AssessmentMethod.PRODUCER_DECLARATION,
            EvidenceStatus.MECHANICALLY_COLLECTED: AssessmentMethod.TOOL_MEASURED,
            EvidenceStatus.EMPIRICALLY_EVALUATED: AssessmentMethod.EMPIRICAL,
            EvidenceStatus.FORMAL_CLAIM_DOCUMENTED: AssessmentMethod.FORMAL,
            EvidenceStatus.INDEPENDENTLY_REVIEWED: AssessmentMethod.INDEPENDENT_REVIEW,
        }
        expected_method = expected_methods.get(self.status)
        if expected_method is not None and self.assessment_method not in {None, expected_method}:
            raise ValueError(
                f"status {self.status.value} is inconsistent with assessment method "
                f"{self.assessment_method.value}"
            )
        if self.assessment_method == AssessmentMethod.INDEPENDENT_REVIEW:
            if self.evaluator_identity is None:
                raise ValueError("independent review requires an evaluator identity")
            if not self.independence_assertion:
                raise ValueError("independent review requires an independence assertion")
        if self.id in self.supporting_evidence_ids:
            raise ValueError("evidence cannot support itself")
        if len(self.supporting_evidence_ids) != len(set(self.supporting_evidence_ids)):
            raise ValueError("supporting evidence IDs must be unique")
        if self.visibility == EvidenceVisibility.WITHHELD and not self.withheld_fields:
            raise ValueError("withheld evidence must identify unavailable fields")
        return self


class ProcessingContext(StrictModel):
    purpose: str = Field(min_length=1, max_length=512)
    destination: str = Field(min_length=1, max_length=512)
    consumer_id: str | None = Field(default=None, max_length=512)
    consumer_class: str | None = Field(default=None, max_length=256)
    distribution_model: str | None = Field(default=None, max_length=256)
    sharing_context: str | None = Field(default=None, max_length=2048)
    jurisdictions: list[str] = Field(default_factory=list)
    data_categories: list[str] = Field(default_factory=list)
    sensitivity_classification: str = Field(default="unknown", min_length=1, max_length=256)
    retention_requirements: list[str] = Field(default_factory=list)
    policy_references: list[str] = Field(default_factory=list)


class PrivacyClaim(StrictModel):
    id: str = Field(min_length=1, max_length=512)
    claim_type: str = Field(min_length=1, max_length=256)
    subject_asset_id: str = Field(min_length=1, max_length=512)
    subject_asset_version: str = Field(min_length=1, max_length=128)
    scope: str = Field(min_length=1, max_length=4096)
    issuer: Party
    supporting_evidence_ids: list[str] = Field(min_length=1)
    assumptions: list[str] = Field(default_factory=list)
    limitations: list[str] = Field(min_length=1)
    applicability_conditions: dict[str, Any] = Field(default_factory=dict)
    issued_at: datetime
    expires_at: datetime | None = None
    review_status: str = Field(default="not_reviewed", min_length=1, max_length=128)
    supersedes: list[str] = Field(default_factory=list)
    revocation: RevocationStatus = RevocationStatus.ACTIVE

    _utc_timestamps = field_validator("issued_at", "expires_at")(normalize_utc)

    @model_validator(mode="after")
    def valid_window(self) -> PrivacyClaim:
        if self.expires_at is not None and self.expires_at <= self.issued_at:
            raise ValueError("claim expires_at must be later than issued_at")
        return self


class Revocation(StrictModel):
    status: RevocationStatus = RevocationStatus.ACTIVE
    checked_at: datetime | None = None
    effective_at: datetime | None = None
    reason: str | None = Field(default=None, max_length=2048)
    references: list[str] = Field(default_factory=list)

    _utc_timestamps = field_validator("checked_at", "effective_at")(normalize_utc)


class Governance(StrictModel):
    issuer: Party
    intended_uses: list[str] = Field(default_factory=list)
    restricted_uses: list[str] = Field(default_factory=list)
    data_classification: str = Field(default="unknown", min_length=1, max_length=256)
    retention_policy_references: list[str] = Field(default_factory=list)
    applicable_policy_references: list[str] = Field(default_factory=list)
    expires_at: datetime | None = None
    revocation: Revocation = Field(default_factory=Revocation)
    human_review_required: bool = False
    independent_assessment_references: list[str] = Field(default_factory=list)

    _utc_expires_at = field_validator("expires_at")(normalize_utc)


class Attestation(StrictModel):
    issuer_id: str = Field(min_length=1, max_length=512)
    key_id: str = Field(pattern=r"^sha256:[0-9a-f]{64}$")
    algorithm: Literal["ed25519"] = "ed25519"
    public_key_pem: str = Field(min_length=1, max_length=8192)
    issued_at: datetime
    expires_at: datetime | None = None
    purpose: str = Field(default="privacy-aware-passport-issuance", min_length=1, max_length=256)
    issuer_role: str = Field(default="producer", min_length=1, max_length=128)
    claim_types: list[str] = Field(default_factory=list)
    scope: str = Field(default="entire_asset", min_length=1, max_length=2048)
    envelope: dict[str, Any]

    _utc_timestamps = field_validator("issued_at", "expires_at")(normalize_utc)

    @model_validator(mode="after")
    def valid_window(self) -> Attestation:
        if self.expires_at is not None and self.expires_at <= self.issued_at:
            raise ValueError("attestation expires_at must be later than issued_at")
        return self


class PassportDocument(StrictModel):
    spec_version: Literal["0.1"] = "0.1"
    id: str = Field(min_length=1, max_length=512)
    created_at: datetime = Field(default_factory=utc_now)
    asset: AssetIdentity
    context: ProcessingContext
    generation: GenerationProvenance | None = None
    governance: Governance
    evidence: list[EvidenceRecord] = Field(default_factory=list)
    claims: list[PrivacyClaim] = Field(default_factory=list)
    attestations: list[Attestation] = Field(default_factory=list)
    extensions: dict[str, Any] = Field(default_factory=dict)

    _utc_created_at = field_validator("created_at")(normalize_utc)

    @field_validator("extensions")
    @classmethod
    def extension_namespaces(cls, value: dict[str, Any]) -> dict[str, Any]:
        for key in value:
            if "." not in key or key.startswith(".") or key.endswith("."):
                raise ValueError(f"extension key must use a reverse-DNS namespace: {key!r}")
        return value

    @model_validator(mode="after")
    def validate_claim_bindings(self) -> PassportDocument:
        evidence_ids = {item.id for item in self.evidence}
        if len(evidence_ids) != len(self.evidence):
            raise ValueError("evidence identifiers must be unique within a passport")
        claim_ids = {item.id for item in self.claims}
        if len(claim_ids) != len(self.claims):
            raise ValueError("claim identifiers must be unique within a passport")
        for claim in self.claims:
            if (
                claim.subject_asset_id != self.asset.id
                or claim.subject_asset_version != self.asset.version
            ):
                raise ValueError(f"claim {claim.id!r} is not bound to the passport asset version")
            missing = set(claim.supporting_evidence_ids) - evidence_ids
            if missing:
                raise ValueError(
                    f"claim {claim.id!r} references missing evidence: {sorted(missing)}"
                )
        return self


class CheckResult(StrictModel):
    status: CheckStatus
    summary: str
    details: list[str] = Field(default_factory=list)
    reason_codes: list[str] = Field(default_factory=list)


class EvaluatorVerification(StrictModel):
    evidence_id: str = Field(min_length=1, max_length=512)
    evaluator_id: str | None = Field(default=None, max_length=512)
    identity: CheckResult
    authorization: CheckResult
    independence: CheckResult


class VerificationResult(StrictModel):
    passport_id: str | None = None
    passport_digest: str | None = Field(default=None, pattern=r"^sha256:[0-9a-f]{64}$")
    asset_id: str | None = None
    asset_version: str | None = None
    context: ProcessingContext | None = None
    evidence_categories: list[EvidenceCategory] = Field(default_factory=list)
    evaluator_verifications: list[EvaluatorVerification] = Field(default_factory=list)
    spec_validity: CheckResult
    asset_integrity: CheckResult = Field(
        validation_alias=AliasChoices("asset_integrity", "artifact_integrity")
    )
    evidence_integrity: CheckResult
    signature_validity: CheckResult
    attestation_binding: CheckResult = Field(
        default_factory=lambda: CheckResult(
            status=CheckStatus.NOT_CHECKED,
            summary="Attestation binding was not checked",
            reason_codes=["ATTESTATION_BINDING_NOT_CHECKED"],
        )
    )
    issuer_trust: CheckResult
    evidence_completeness: CheckResult
    evidence_substantiation: CheckResult = Field(
        default_factory=lambda: CheckResult(
            status=CheckStatus.NOT_CHECKED,
            summary="Evidence substantiation was not checked",
            reason_codes=["EVIDENCE_SUBSTANTIATION_NOT_CHECKED"],
        )
    )
    evidence_freshness: CheckResult
    issuer_identity: CheckResult = Field(
        default_factory=lambda: CheckResult(
            status=CheckStatus.NOT_CHECKED, summary="Issuer identity was not checked"
        )
    )
    issuer_authorization: CheckResult = Field(
        default_factory=lambda: CheckResult(
            status=CheckStatus.NOT_CHECKED, summary="Issuer authorization was not checked"
        )
    )
    revocation_status: CheckResult = Field(
        default_factory=lambda: CheckResult(
            status=CheckStatus.NOT_CHECKED, summary="Revocation was not checked"
        )
    )
    assessment_applicability: CheckResult = Field(
        default_factory=lambda: CheckResult(
            status=CheckStatus.NOT_CHECKED, summary="Assessment applicability was not checked"
        )
    )
    claim_consistency: CheckResult = Field(
        default_factory=lambda: CheckResult(
            status=CheckStatus.NOT_CHECKED, summary="Claim consistency was not checked"
        )
    )
    scientific_review_status: CheckResult = Field(
        default_factory=lambda: CheckResult(
            status=CheckStatus.NOT_CHECKED, summary="Scientific review status was not checked"
        )
    )
    evidence_manifest_digest: str | None = Field(default=None, pattern=r"^sha256:[0-9a-f]{64}$")
    trust_store_digest: str | None = Field(default=None, pattern=r"^sha256:[0-9a-f]{64}$")
    verified_at: datetime = Field(default_factory=utc_now)

    @property
    def integrity_status(self) -> CheckStatus:
        return self.asset_integrity.status

    @property
    def artifact_integrity(self) -> CheckResult:
        """Compatibility alias for the pre-asset terminology."""

        return self.asset_integrity

    @property
    def signature_status(self) -> CheckStatus:
        return self.signature_validity.status

    @property
    def issuer_trust_status(self) -> CheckStatus:
        return self.issuer_trust.status

    @property
    def evidence_status(self) -> CheckStatus:
        return self.evidence_completeness.status


class TrustedKey(StrictModel):
    key_id: str = Field(pattern=r"^sha256:[0-9a-f]{64}$")
    public_key_pem: str = Field(min_length=1, max_length=8192)
    valid_from: datetime | None = None
    valid_until: datetime | None = None
    revoked: bool = False

    _utc_timestamps = field_validator("valid_from", "valid_until")(normalize_utc)


class TrustedIssuer(StrictModel):
    issuer_id: str = Field(min_length=1, max_length=512)
    keys: list[TrustedKey] = Field(min_length=1)
    authorized_roles: list[str] = Field(default_factory=lambda: ["*"])
    authorized_claim_types: list[str] = Field(default_factory=lambda: ["*"])
    authorized_scopes: list[str] = Field(default_factory=lambda: ["*"])


class TrustStore(StrictModel):
    trust_store_version: Literal["0.1"] = "0.1"
    revocation_checked_at: datetime | None = None
    revocation_max_age_days: int | None = Field(default=None, ge=0)
    issuers: list[TrustedIssuer] = Field(default_factory=list)

    _utc_revocation_checked_at = field_validator("revocation_checked_at")(normalize_utc)


class ReleaseRequest(StrictModel):
    asset_id: str = Field(min_length=1, max_length=512)
    asset_version: str = Field(min_length=1, max_length=128)
    purpose: str = Field(min_length=1, max_length=512)
    destination: str = Field(min_length=1, max_length=512)
    consumer_id: str | None = Field(default=None, max_length=512)
    consumer_class: str | None = Field(default=None, max_length=256)
    policy_id: str | None = Field(default=None, max_length=512)
    passport_digest: str | None = Field(default=None, pattern=r"^sha256:[0-9a-f]{64}$")
    asset_digest: str | None = Field(default=None, pattern=r"^sha256:[0-9a-f]{64}$")
    evidence_manifest_digest: str | None = Field(default=None, pattern=r"^sha256:[0-9a-f]{64}$")
    policy_digest: str | None = Field(default=None, pattern=r"^sha256:[0-9a-f]{64}$")
    trust_store_digest: str | None = Field(default=None, pattern=r"^sha256:[0-9a-f]{64}$")


class RuleResult(StrictModel):
    rule: str
    status: PolicyStatus
    message: str
    evidence_ids: list[str] = Field(default_factory=list)
    reason_codes: list[str] = Field(default_factory=list)


class PolicyDecision(StrictModel):
    status: PolicyStatus
    policy_version: str
    policy_id: str = "unnamed-policy"
    request: ReleaseRequest | None = None
    request_digest: str | None = Field(default=None, pattern=r"^sha256:[0-9a-f]{64}$")
    binding_digest: str | None = Field(default=None, pattern=r"^sha256:[0-9a-f]{64}$")
    passport_digest: str | None = Field(default=None, pattern=r"^sha256:[0-9a-f]{64}$")
    policy_digest: str | None = Field(default=None, pattern=r"^sha256:[0-9a-f]{64}$")
    asset_digest: str | None = Field(default=None, pattern=r"^sha256:[0-9a-f]{64}$")
    evidence_manifest_digest: str | None = Field(default=None, pattern=r"^sha256:[0-9a-f]{64}$")
    trust_store_digest: str | None = Field(default=None, pattern=r"^sha256:[0-9a-f]{64}$")
    reasons: list[str]
    rules: list[RuleResult]
    evaluated_at: datetime = Field(default_factory=utc_now)
    expires_at: datetime | None = None

    _utc_decision_timestamps = field_validator("evaluated_at", "expires_at")(normalize_utc)

    def require_pass(self, *, now: datetime | None = None) -> None:
        if self.status != PolicyStatus.PASS:
            from .errors import PolicyError

            raise PolicyError(f"Release decision is {self.status.value}: {'; '.join(self.reasons)}")
        required_bindings = {
            "request": self.request,
            "request_digest": self.request_digest,
            "binding_digest": self.binding_digest,
            "passport_digest": self.passport_digest,
            "policy_digest": self.policy_digest,
            "asset_digest": self.asset_digest,
            "evidence_manifest_digest": self.evidence_manifest_digest,
            "expires_at": self.expires_at,
        }
        missing = [name for name, value in required_bindings.items() if value is None]
        if missing:
            from .errors import PolicyError

            raise PolicyError(
                f"Release decision is missing required bindings: {', '.join(missing)}"
            )
        from hashlib import sha256

        from .errors import PolicyError
        from .jsonutil import canonicalize

        if self.request is None or self.expires_at is None:
            raise PolicyError("Release decision bindings are incomplete")
        expected_request_digest = (
            f"sha256:{sha256(canonicalize(self.request.model_dump(mode='json'))).hexdigest()}"
        )
        if self.request_digest != expected_request_digest:
            raise PolicyError("Release decision request digest does not match its request")
        request_bindings = {
            "policy_id": (self.request.policy_id, self.policy_id),
            "passport_digest": (self.request.passport_digest, self.passport_digest),
            "policy_digest": (self.request.policy_digest, self.policy_digest),
            "asset_digest": (self.request.asset_digest, self.asset_digest),
            "evidence_manifest_digest": (
                self.request.evidence_manifest_digest,
                self.evidence_manifest_digest,
            ),
            "trust_store_digest": (
                self.request.trust_store_digest,
                self.trust_store_digest,
            ),
        }
        inconsistent = [
            name for name, (requested, decided) in request_bindings.items() if requested != decided
        ]
        if inconsistent:
            raise PolicyError(
                "Release decision fields do not match its request: " + ", ".join(inconsistent)
            )
        binding_value = {
            "request_digest": self.request_digest,
            "passport_digest": self.passport_digest,
            "policy_digest": self.policy_digest,
            "asset_digest": self.asset_digest,
            "evidence_manifest_digest": self.evidence_manifest_digest,
            "trust_store_digest": self.trust_store_digest,
            "evaluated_at": self.evaluated_at.isoformat().replace("+00:00", "Z"),
            "expires_at": self.expires_at.isoformat().replace("+00:00", "Z"),
            "status": self.status.value,
            "reasons": self.reasons,
            "rules": [item.model_dump(mode="json") for item in self.rules],
        }
        expected_binding_digest = f"sha256:{sha256(canonicalize(binding_value)).hexdigest()}"
        if self.binding_digest != expected_binding_digest:
            raise PolicyError("Release decision binding digest does not match its contents")
        current = now or utc_now()
        if self.expires_at is not None and current > self.expires_at:
            from .errors import PolicyError

            raise PolicyError("Release decision has expired and must be reevaluated")


class BundleVerificationResult(StrictModel):
    status: CheckStatus
    summary: str
    details: list[str] = Field(default_factory=list)
    passport_id: str | None = None
    entry_count: int = Field(default=0, ge=0)
    verified_at: datetime = Field(default_factory=utc_now)
