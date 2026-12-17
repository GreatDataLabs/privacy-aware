"""Execute controlled PrivacyAware assurance scenarios and generate factual results."""

from __future__ import annotations

import argparse
import copy
import hashlib
import importlib.metadata
import json
import platform
import shutil
import subprocess
import sys
import tempfile
import zipfile
from collections.abc import Callable, Mapping
from dataclasses import asdict, dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from privacy_aware import evaluate_policy, evaluate_release, import_evidence, verify, verify_bundle
from privacy_aware.errors import EvidenceError
from privacy_aware.integrations.great_generator import (
    GreatGeneratorPrivacyConfig,
    SigningConfig,
    generate_from_schema_with_passport,
    generate_relational_with_passport,
)
from privacy_aware.jsonutil import write_json
from privacy_aware.models import (
    CheckStatus,
    EvidenceStatus,
    PolicyStatus,
    ReleaseRequest,
    TrustedIssuer,
    TrustedKey,
    TrustStore,
)
from privacy_aware.passport import PrivacyPassport
from privacy_aware.signing import generate_keypair

NOW = datetime(2026, 12, 15, 12, tzinfo=timezone.utc)
REPOSITORY_ROOT = Path(__file__).resolve().parents[2]

POLICY: dict[str, Any] = {
    "policy_version": "0.1",
    "policy_id": "assurance-scenario-policy-v1",
    "context": {
        "purpose": "software_testing",
        "destination": "nonproduction",
        "consumer_class": "engineering",
    },
    "asset": {
        "allowed_asset_types": ["synthetic_dataset"],
        "allowed_generation_methods": ["schema_only"],
    },
    "integrity": {
        "require_valid_signature": True,
        "require_attestation_binding": True,
        "require_trusted_issuer": True,
        "require_authorized_issuer": True,
        "require_verified_asset": True,
        "require_verified_evidence": True,
        "require_complete_evidence": True,
        "require_current_evidence": True,
        "require_applicable_evidence": True,
        "require_current_revocation": True,
    },
    "evidence": {
        "required_categories": ["synthetic_data_provenance"],
        "reject_conflicting": True,
    },
    "governance": {"reject_revoked_evidence": True},
    "decision": {
        "on_missing_evidence": "deny",
        "on_unknown_applicability": "deny",
        "valid_for_seconds": 3600,
    },
}


@dataclass(frozen=True)
class ScenarioContext:
    root: Path
    dataset: Path
    passport: Path
    manifest: Path
    trust_store: Path
    private_key: Path
    public_key: Path


@dataclass(frozen=True)
class ScenarioDefinition:
    scenario_id: str
    name: str
    threat_model: str
    preconditions: list[str]
    input_artifacts: list[str]
    expected_dimensions: dict[str, str]
    expected_policy: str
    expected_enforcement: str
    limitations: list[str]
    handler: Callable[[ScenarioContext], ObservedOutcome] = field(repr=False)


@dataclass(frozen=True)
class ObservedOutcome:
    dimensions: dict[str, str]
    policy: str
    enforcement: str
    notes: list[str] = field(default_factory=list)


def _make_base(root: Path) -> ScenarioContext:
    root.mkdir(parents=True)
    key_dir = root / ".scenario-keys"
    key_dir.mkdir()
    private_key = key_dir / "private.pem"
    public_key = key_dir / "public.pem"
    key_id = generate_keypair(private_key, public_key)
    result = generate_from_schema_with_passport(
        "customer_id int, email string, balance double",
        rows=20,
        seed=20261215,
        privacy_config=GreatGeneratorPrivacyConfig(
            output_dir=root,
            dataset_name="assurance-customers",
            dataset_version="2026.12.15",
            purpose="software_testing",
            destination="nonproduction",
            issuer_id="scenario-producer",
            consumer_class="engineering",
            source_data_classification="restricted",
            generated_at=NOW,
            signing=SigningConfig(
                private_key_path=private_key,
                issuer_id="scenario-producer",
                issuer_role="producer",
            ),
        ),
    )
    store = TrustStore(
        revocation_checked_at=NOW,
        revocation_max_age_days=1,
        issuers=[
            TrustedIssuer(
                issuer_id="scenario-producer",
                keys=[
                    TrustedKey(
                        key_id=key_id,
                        public_key_pem=public_key.read_text(encoding="ascii"),
                    )
                ],
                authorized_roles=["producer"],
                authorized_claim_types=["*"],
                authorized_scopes=["entire_artifact"],
            )
        ],
    )
    trust_store = root / "trust-store.json"
    write_json(trust_store, store.model_dump(mode="json"))
    return ScenarioContext(
        root=root,
        dataset=result.dataset_path,
        passport=result.passport_path,
        manifest=result.generation_manifest_path,
        trust_store=trust_store,
        private_key=private_key,
        public_key=public_key,
    )


def _clone(source: ScenarioContext, target: Path) -> ScenarioContext:
    shutil.copytree(source.root, target)
    return ScenarioContext(
        root=target,
        dataset=target / source.dataset.relative_to(source.root),
        passport=target / source.passport.relative_to(source.root),
        manifest=target / source.manifest.relative_to(source.root),
        trust_store=target / source.trust_store.relative_to(source.root),
        private_key=target / source.private_key.relative_to(source.root),
        public_key=target / source.public_key.relative_to(source.root),
    )


def _dimensions(value: Any) -> dict[str, str]:
    return {
        name: getattr(value, name).status.value
        for name in (
            "spec_validity",
            "asset_integrity",
            "evidence_integrity",
            "signature_validity",
            "attestation_binding",
            "issuer_trust",
            "issuer_authorization",
            "evidence_completeness",
            "evidence_freshness",
            "revocation_status",
            "assessment_applicability",
            "claim_consistency",
        )
    }


def _assess(
    context: ScenarioContext,
    *,
    purpose: str = "software_testing",
    destination: str = "nonproduction",
    policy: Mapping[str, Any] | None = None,
    asset: Path | None = None,
) -> tuple[Any, Any, ObservedOutcome]:
    verification = verify(
        passport=context.passport,
        asset=asset or context.dataset,
        trust_store=context.trust_store,
        now=NOW,
    )
    decision = evaluate_release(
        passport=context.passport,
        policy=dict(policy or POLICY),
        purpose=purpose,
        destination=destination,
        consumer_class="engineering",
        verification=verification,
        now=NOW,
    )
    enforcement = "ALLOW" if decision.status == PolicyStatus.PASS else "BLOCK"
    return (
        verification,
        decision,
        ObservedOutcome(
            dimensions=_dimensions(verification),
            policy=decision.status.value,
            enforcement=enforcement,
        ),
    )


def _resign(context: ScenarioContext, mutate: Callable[[PrivacyPassport], None]) -> None:
    passport = PrivacyPassport.load(context.passport)
    passport.document.attestations.clear()
    mutate(passport)
    passport.sign(private_key_path=context.private_key, issuer_id="scenario-producer")
    passport.save(context.passport)


def _valid(context: ScenarioContext) -> ObservedOutcome:
    return _assess(context)[2]


def _asset_substitution(context: ScenarioContext) -> ObservedOutcome:
    substitute = context.root / "substitute.csv"
    substitute.write_text(
        "customer_id,email,balance\n999,substitute@example.test,0\n", encoding="utf-8"
    )
    return _assess(context, asset=substitute)[2]


def _modified_after_approval(context: ScenarioContext) -> ObservedOutcome:
    _, approved, _ = _assess(context)
    next(context.dataset.rglob("*.csv")).write_text(
        "customer_id,email,balance\n1,changed@example.test,1\n", encoding="utf-8"
    )
    verification, current, outcome = _assess(context)
    reusable = approved.request_digest == current.request_digest and (
        verification.asset_integrity.status == CheckStatus.VALID
    )
    return ObservedOutcome(
        dimensions=outcome.dimensions,
        policy=outcome.policy,
        enforcement="ALLOW" if reusable else "BLOCK",
        notes=["Prior approval reuse was rejected after re-verification."],
    )


def _evidence_tampering(context: ScenarioContext) -> ObservedOutcome:
    context.manifest.write_text('{"substituted":true}\n', encoding="utf-8")
    return _assess(context)[2]


def _forged_signature(context: ScenarioContext) -> ObservedOutcome:
    passport = PrivacyPassport.load(context.passport)
    passport.document.attestations[0].envelope["signatures"][0]["sig"] = "AAAA"
    passport.save(context.passport)
    return _assess(context)[2]


def _missing_signature(context: ScenarioContext) -> ObservedOutcome:
    passport = PrivacyPassport.load(context.passport)
    passport.document.attestations.clear()
    passport.save(context.passport)
    return _assess(context)[2]


def _untrusted_signer(context: ScenarioContext) -> ObservedOutcome:
    write_json(
        context.trust_store,
        TrustStore(revocation_checked_at=NOW, revocation_max_age_days=1).model_dump(mode="json"),
    )
    return _assess(context)[2]


def _unauthorized_role(context: ScenarioContext) -> ObservedOutcome:
    store = TrustStore.model_validate(json.loads(context.trust_store.read_text(encoding="utf-8")))
    store.issuers[0].authorized_roles = ["independent_assessor"]
    write_json(context.trust_store, store.model_dump(mode="json"))
    return _assess(context)[2]


def _expired_evidence(context: ScenarioContext) -> ObservedOutcome:
    def mutate(passport: PrivacyPassport) -> None:
        passport.document.evidence[0].observed_at = NOW - timedelta(days=2)
        passport.document.evidence[0].expires_at = NOW - timedelta(days=1)

    _resign(context, mutate)
    return _assess(context)[2]


def _revoked_evidence(context: ScenarioContext) -> ObservedOutcome:
    _resign(
        context,
        lambda passport: setattr(
            passport.document.evidence[0], "status", EvidenceStatus.EVIDENCE_REVOKED
        ),
    )
    return _assess(context)[2]


def _stale_revocation(context: ScenarioContext) -> ObservedOutcome:
    store = TrustStore.model_validate(json.loads(context.trust_store.read_text(encoding="utf-8")))
    store.revocation_checked_at = NOW - timedelta(days=10)
    store.revocation_max_age_days = 1
    write_json(context.trust_store, store.model_dump(mode="json"))
    return _assess(context)[2]


def _missing_evidence(context: ScenarioContext) -> ObservedOutcome:
    _resign(context, lambda passport: passport.document.evidence.clear())
    return _assess(context)[2]


def _conflicting_evidence(context: ScenarioContext) -> ObservedOutcome:
    _resign(
        context,
        lambda passport: setattr(
            passport.document.evidence[0], "status", EvidenceStatus.CONFLICTING
        ),
    )
    return _assess(context)[2]


def _context_reuse(context: ScenarioContext) -> ObservedOutcome:
    return _assess(context, purpose="model_training")[2]


def _destination_reuse(context: ScenarioContext) -> ObservedOutcome:
    return _assess(context, destination="production")[2]


def _directory_addition(context: ScenarioContext) -> ObservedOutcome:
    (context.dataset / "unexpected.csv").write_text("id\n1\n", encoding="utf-8")
    return _assess(context)[2]


def _directory_rename(context: ScenarioContext) -> ObservedOutcome:
    source = next(context.dataset.rglob("*.csv"))
    source.rename(source.with_name(f"renamed-{source.name}"))
    return _assess(context)[2]


def _directory_replacement(context: ScenarioContext) -> ObservedOutcome:
    next(context.dataset.rglob("*.csv")).write_text("id\n999\n", encoding="utf-8")
    return _assess(context)[2]


def _version_mismatch(context: ScenarioContext) -> ObservedOutcome:
    verification = verify(
        passport=context.passport,
        asset=context.dataset,
        trust_store=context.trust_store,
        now=NOW,
    )
    document = PrivacyPassport.load(context.passport).document
    decision = evaluate_policy(
        passport=document,
        policy=POLICY,
        verification=verification,
        request=ReleaseRequest(
            asset_id=document.asset.id,
            asset_version="wrong-version",
            purpose="software_testing",
            destination="nonproduction",
            consumer_class="engineering",
        ),
        now=NOW,
    )
    return ObservedOutcome(
        dimensions=_dimensions(verification),
        policy=decision.status.value,
        enforcement="ALLOW" if decision.status == PolicyStatus.PASS else "BLOCK",
    )


def _policy_change(context: ScenarioContext) -> ObservedOutcome:
    _, original, _ = _assess(context)
    revised = copy.deepcopy(POLICY)
    revised["policy_id"] = "assurance-scenario-policy-v2"
    verification, current, outcome = _assess(context, policy=revised)
    reusable = original.request_digest == current.request_digest
    return ObservedOutcome(
        dimensions=_dimensions(verification),
        policy=current.status.value,
        enforcement="ALLOW" if reusable else "BLOCK",
        notes=["Revised policy passed independently, but the prior decision digest did not match."],
    )


def _partial_manifest(context: ScenarioContext) -> ObservedOutcome:
    relational_root = context.root / "relational"
    result = generate_relational_with_passport(
        {
            "customers": {
                "schema": "customer_id int primary key, name string",
                "rows": 5,
            },
            "orders": {
                "schema": "order_id int primary key, customer_id int references customers.customer_id",
                "rows": 10,
            },
        },
        seed=99,
        privacy_config=GreatGeneratorPrivacyConfig(
            output_dir=relational_root,
            dataset_name="relational-release",
            dataset_version="2026.12.15",
            purpose="software_testing",
            destination="nonproduction",
            issuer_id="scenario-producer",
            consumer_class="engineering",
            source_data_classification="restricted",
            generated_at=NOW,
            signing=SigningConfig(
                private_key_path=context.private_key,
                issuer_id="scenario-producer",
            ),
        ),
    )
    removed = next(result.dataset_path.rglob("orders.csv"))
    removed.unlink()
    relational_context = ScenarioContext(
        root=relational_root,
        dataset=result.dataset_path,
        passport=result.passport_path,
        manifest=result.generation_manifest_path,
        trust_store=context.trust_store,
        private_key=context.private_key,
        public_key=context.public_key,
    )
    return _assess(relational_context)[2]


def _unsupported_claim(context: ScenarioContext) -> ObservedOutcome:
    _resign(
        context,
        lambda passport: setattr(
            passport.document.evidence[0], "status", EvidenceStatus.UNSUPPORTED
        ),
    )
    return _assess(context)[2]


def _unsupported_transformation(context: ScenarioContext) -> ObservedOutcome:
    _resign(
        context,
        lambda passport: setattr(
            passport.document.evidence[0], "status", EvidenceStatus.UNKNOWN_APPLICABILITY
        ),
    )
    return _assess(context)[2]


def _metadata_leakage(context: ScenarioContext) -> ObservedOutcome:
    unsafe = context.root / "unsafe-presidio.json"
    unsafe.write_text(
        json.dumps(
            {
                "presidio_version": "2.2.360",
                "observed_at": NOW.isoformat(),
                "scope": "one record",
                "language": "en",
                "entity_counts": {"EMAIL_ADDRESS": 1},
                "records_scanned": 1,
                "analyzer_configuration": {"text": "person@example.test"},
                "limitations": ["controlled fixture"],
            }
        ),
        encoding="utf-8",
    )
    try:
        import_evidence(unsafe, adapter="presidio")
    except EvidenceError as exc:
        return ObservedOutcome(
            dimensions={"metadata_safety": CheckStatus.INVALID.value},
            policy=PolicyStatus.ERROR.value,
            enforcement="BLOCK",
            notes=[str(exc)],
        )
    return ObservedOutcome(
        dimensions={"metadata_safety": CheckStatus.VALID.value},
        policy=PolicyStatus.PASS.value,
        enforcement="ALLOW",
    )


def _unsafe_bundle(context: ScenarioContext) -> ObservedOutcome:
    bundle = context.root / "unsafe.zip"
    with zipfile.ZipFile(bundle, "w") as archive:
        archive.writestr("../escape.txt", "controlled")
    result = verify_bundle(bundle)
    return ObservedOutcome(
        dimensions={"bundle_safety": result.status.value},
        policy=PolicyStatus.ERROR.value,
        enforcement="BLOCK" if result.status != CheckStatus.VALID else "ALLOW",
        notes=[result.summary],
    )


def _definitions() -> list[ScenarioDefinition]:
    block_limits = [
        "A controlled local fixture validates this explicit condition only; it is not proof against all attacks."
    ]
    valid = {
        "asset_integrity": "VALID",
        "evidence_integrity": "VALID",
        "signature_validity": "VALID",
        "attestation_binding": "VALID",
        "issuer_trust": "VALID",
        "issuer_authorization": "VALID",
        "evidence_completeness": "VALID",
        "evidence_freshness": "VALID",
        "revocation_status": "VALID",
        "assessment_applicability": "VALID",
    }
    return [
        ScenarioDefinition(
            "CTRL-001",
            "Valid control",
            "No adversarial action.",
            ["All inputs are current and trusted."],
            ["dataset", "passport", "manifest", "trust store"],
            valid,
            "PASS",
            "ALLOW",
            ["Validates only the declared artificial fixture."],
            _valid,
        ),
        ScenarioDefinition(
            "ADV-001",
            "Asset substitution",
            "A different file is supplied with a valid passport.",
            ["Signed passport remains unchanged."],
            ["substitute dataset", "passport"],
            {
                "asset_integrity": "INVALID",
                "signature_validity": "VALID",
                "assessment_applicability": "INVALID",
            },
            "FAIL",
            "BLOCK",
            block_limits,
            _asset_substitution,
        ),
        ScenarioDefinition(
            "ADV-002",
            "Dataset modification after approval",
            "An approved file changes before use.",
            ["A prior PASS exists."],
            ["approved decision", "modified dataset"],
            {"asset_integrity": "INVALID"},
            "FAIL",
            "BLOCK",
            block_limits,
            _modified_after_approval,
        ),
        ScenarioDefinition(
            "ADV-003",
            "Evidence tampering",
            "A bound evidence artifact is replaced.",
            ["Passport and signature remain unchanged."],
            ["generation manifest", "passport"],
            {"evidence_integrity": "INVALID", "signature_validity": "VALID"},
            "FAIL",
            "BLOCK",
            block_limits,
            _evidence_tampering,
        ),
        ScenarioDefinition(
            "ADV-004",
            "Forged signature",
            "The DSSE signature bytes are corrupted.",
            ["Asset is unchanged."],
            ["passport"],
            {
                "asset_integrity": "VALID",
                "signature_validity": "INVALID",
                "attestation_binding": "NOT_CHECKED",
            },
            "FAIL",
            "BLOCK",
            block_limits,
            _forged_signature,
        ),
        ScenarioDefinition(
            "ADV-005",
            "Missing signature",
            "All producer attestations are removed.",
            ["Unsigned passports remain schema-valid."],
            ["passport"],
            {"signature_validity": "MISSING", "attestation_binding": "MISSING"},
            "FAIL",
            "BLOCK",
            block_limits,
            _missing_signature,
        ),
        ScenarioDefinition(
            "ADV-006",
            "Untrusted signer",
            "A valid signer is absent from consumer trust.",
            ["Cryptographic signature is valid."],
            ["passport", "empty trust store"],
            {"signature_validity": "VALID", "issuer_trust": "INVALID"},
            "FAIL",
            "BLOCK",
            block_limits,
            _untrusted_signer,
        ),
        ScenarioDefinition(
            "ADV-007",
            "Unauthorized issuer role",
            "A trusted key signs outside authorized roles.",
            ["Key remains trusted."],
            ["passport", "restricted trust store"],
            {"issuer_trust": "VALID", "issuer_authorization": "INVALID"},
            "FAIL",
            "BLOCK",
            block_limits,
            _unauthorized_role,
        ),
        ScenarioDefinition(
            "ADV-008",
            "Expired evidence",
            "Evidence is evaluated after its declared expiry.",
            ["Passport is re-signed over the expiry declaration."],
            ["passport", "evidence"],
            {"evidence_freshness": "INVALID", "assessment_applicability": "INVALID"},
            "FAIL",
            "BLOCK",
            block_limits,
            _expired_evidence,
        ),
        ScenarioDefinition(
            "ADV-009",
            "Revoked evidence",
            "Producer declares evidence revoked.",
            ["Revocation is signed."],
            ["passport", "evidence"],
            {"revocation_status": "INVALID", "evidence_completeness": "INVALID"},
            "FAIL",
            "BLOCK",
            block_limits,
            _revoked_evidence,
        ),
        ScenarioDefinition(
            "ADV-010",
            "Stale revocation source",
            "Consumer trust revocation data exceeds maximum age.",
            ["Signer remains trusted."],
            ["trust store"],
            {"revocation_status": "INDETERMINATE"},
            "FAIL",
            "BLOCK",
            block_limits,
            _stale_revocation,
        ),
        ScenarioDefinition(
            "ADV-011",
            "Missing mandatory evidence",
            "Required provenance evidence is absent.",
            ["Passport is validly re-signed."],
            ["passport"],
            {"evidence_integrity": "MISSING", "evidence_completeness": "MISSING"},
            "FAIL",
            "BLOCK",
            block_limits,
            _missing_evidence,
        ),
        ScenarioDefinition(
            "ADV-012",
            "Conflicting evidence",
            "Evidence is explicitly marked conflicting.",
            ["Conflict declaration is signed."],
            ["passport", "evidence"],
            {"evidence_completeness": "INVALID", "assessment_applicability": "INVALID"},
            "FAIL",
            "BLOCK",
            block_limits,
            _conflicting_evidence,
        ),
        ScenarioDefinition(
            "ADV-013",
            "Context reuse",
            "An approval is presented for a new purpose.",
            ["Asset remains unchanged."],
            ["passport", "release request"],
            {"asset_integrity": "VALID"},
            "FAIL",
            "BLOCK",
            block_limits,
            _context_reuse,
        ),
        ScenarioDefinition(
            "ADV-014",
            "Dataset version mismatch",
            "Release request names the wrong asset version.",
            ["Verification itself succeeds."],
            ["passport", "release request"],
            {"asset_integrity": "VALID"},
            "FAIL",
            "BLOCK",
            block_limits,
            _version_mismatch,
        ),
        ScenarioDefinition(
            "ADV-015",
            "Policy version change",
            "A prior decision is reused after policy revision.",
            ["Both policies independently pass."],
            ["old decision", "revised policy"],
            {"asset_integrity": "VALID"},
            "PASS",
            "BLOCK",
            block_limits,
            _policy_change,
        ),
        ScenarioDefinition(
            "ADV-016",
            "Partial artifact manifest",
            "One file is removed from a signed relational dataset directory.",
            ["Directory manifest contains two tables."],
            ["relational directory", "passport"],
            {"asset_integrity": "INVALID"},
            "FAIL",
            "BLOCK",
            block_limits,
            _partial_manifest,
        ),
        ScenarioDefinition(
            "ADV-017",
            "Unsupported privacy claim",
            "Producer evidence is explicitly unsupported.",
            ["Unsupported status is signed."],
            ["passport", "evidence"],
            {"evidence_completeness": "INDETERMINATE"},
            "FAIL",
            "BLOCK",
            block_limits,
            _unsupported_claim,
        ),
        ScenarioDefinition(
            "ADV-018",
            "Unsupported transformation",
            "Evidence applicability after an unmodeled transformation is unknown.",
            ["Unknown applicability is signed."],
            ["passport", "evidence"],
            {"assessment_applicability": "INDETERMINATE"},
            "FAIL",
            "BLOCK",
            [
                "P0 models this conservatively; typed transformation propagation is a later experimental milestone."
            ],
            _unsupported_transformation,
        ),
        ScenarioDefinition(
            "ADV-019",
            "Metadata leakage",
            "An evidence report embeds detected source text.",
            ["Presidio summary adapter is selected."],
            ["unsafe evidence report"],
            {"metadata_safety": "INVALID"},
            "ERROR",
            "BLOCK",
            block_limits,
            _metadata_leakage,
        ),
        ScenarioDefinition(
            "ADV-020",
            "Unsafe bundle input",
            "A ZIP entry attempts path traversal.",
            ["Bundle is untrusted input."],
            ["malicious ZIP"],
            {"bundle_safety": "INVALID"},
            "ERROR",
            "BLOCK",
            block_limits,
            _unsafe_bundle,
        ),
        ScenarioDefinition(
            "ADV-021",
            "Destination reuse",
            "A nonproduction approval is presented for a production destination.",
            ["Asset and signed passport are unchanged."],
            ["passport", "release request"],
            {"asset_integrity": "VALID"},
            "FAIL",
            "BLOCK",
            block_limits,
            _destination_reuse,
        ),
        ScenarioDefinition(
            "ADV-022",
            "Directory file addition",
            "A new file is inserted into an approved directory asset.",
            ["The signed directory manifest remains unchanged."],
            ["dataset directory", "passport"],
            {"asset_integrity": "INVALID"},
            "FAIL",
            "BLOCK",
            block_limits,
            _directory_addition,
        ),
        ScenarioDefinition(
            "ADV-023",
            "Directory file rename",
            "A bound file is renamed after approval.",
            ["File bytes are otherwise unchanged."],
            ["dataset directory", "passport"],
            {"asset_integrity": "INVALID"},
            "FAIL",
            "BLOCK",
            block_limits,
            _directory_rename,
        ),
        ScenarioDefinition(
            "ADV-024",
            "Directory file replacement",
            "A bound file is replaced after approval.",
            ["Relative path remains unchanged."],
            ["dataset directory", "passport"],
            {"asset_integrity": "INVALID"},
            "FAIL",
            "BLOCK",
            block_limits,
            _directory_replacement,
        ),
    ]


def _scenario_passed(definition: ScenarioDefinition, observed: ObservedOutcome) -> bool:
    dimensions_match = all(
        observed.dimensions.get(name) == expected
        for name, expected in definition.expected_dimensions.items()
    )
    return (
        dimensions_match
        and observed.policy == definition.expected_policy
        and observed.enforcement == definition.expected_enforcement
    )


def _summary(results: list[dict[str, Any]]) -> dict[str, Any]:
    threats = [item for item in results if item["scenario_id"].startswith("ADV-")]
    controls = [item for item in results if item["scenario_id"].startswith("CTRL-")]
    false_acceptances = sum(
        item["expected_enforcement"] == "BLOCK" and item["actual"]["enforcement"] == "ALLOW"
        for item in results
    )
    false_rejections = sum(
        item["expected_enforcement"] == "ALLOW" and item["actual"]["enforcement"] == "BLOCK"
        for item in results
    )
    detected = sum(item["passed"] and item["actual"]["enforcement"] == "BLOCK" for item in threats)
    dimension_correct = sum(
        all(
            item["actual"]["dimensions"].get(name) == expected
            for name, expected in item["expected_dimensions"].items()
        )
        for item in results
    )
    return {
        "scenario_count": len(results),
        "controlled_threat_count": len(threats),
        "valid_control_count": len(controls),
        "passed_count": sum(item["passed"] for item in results),
        "controlled_threat_detection_rate": detected / len(threats) if threats else 0.0,
        "false_acceptance_rate": false_acceptances / len(threats) if threats else 0.0,
        "false_rejection_rate": false_rejections / len(controls) if controls else 0.0,
        "verification_dimension_correctness": dimension_correct / len(results),
        "unknown_handling_correct": next(
            item["passed"] for item in results if item["scenario_id"] == "ADV-018"
        ),
        "release_context_enforcement_correct": next(
            item["passed"] for item in results if item["scenario_id"] == "ADV-013"
        ),
        "evidence_invalidation_correct": all(
            next(item["passed"] for item in results if item["scenario_id"] == scenario_id)
            for scenario_id in ("ADV-002", "ADV-003", "ADV-008", "ADV-009", "ADV-015")
        ),
    }


def _digest_json(value: Any) -> str:
    encoded = json.dumps(value, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return f"sha256:{hashlib.sha256(encoded).hexdigest()}"


def _git(*args: str) -> str:
    completed = subprocess.run(
        ["git", *args],
        cwd=REPOSITORY_ROOT,
        check=True,
        capture_output=True,
        text=True,
    )
    return completed.stdout.strip()


def _source_state() -> dict[str, Any]:
    commit = _git("rev-parse", "HEAD")
    status = _git("status", "--porcelain=v1", "--untracked-files=all")
    diff = subprocess.run(
        ["git", "diff", "--binary", "HEAD"],
        cwd=REPOSITORY_ROOT,
        check=True,
        capture_output=True,
    ).stdout
    untracked: list[dict[str, str]] = []
    for relative in _git("ls-files", "--others", "--exclude-standard").splitlines():
        path = REPOSITORY_ROOT / relative
        if path.is_file():
            untracked.append(
                {
                    "path": relative.replace("\\", "/"),
                    "digest": f"sha256:{hashlib.sha256(path.read_bytes()).hexdigest()}",
                }
            )
    state_digest = hashlib.sha256(diff)
    state_digest.update(
        json.dumps(untracked, sort_keys=True, separators=(",", ":")).encode("utf-8")
    )
    return {
        "commit": commit,
        "dirty": bool(status),
        "status": status.splitlines(),
        "source_state_digest": f"sha256:{state_digest.hexdigest()}",
    }


def _environment() -> dict[str, Any]:
    distributions = sorted(
        {
            (dist.metadata.get("Name") or "unknown").lower(): dist.version
            for dist in importlib.metadata.distributions()
        }.items()
    )
    dependency_digest = _digest_json(distributions)

    def version(name: str) -> str | None:
        try:
            return importlib.metadata.version(name)
        except importlib.metadata.PackageNotFoundError:
            return None

    return {
        "python": platform.python_version(),
        "python_implementation": platform.python_implementation(),
        "platform": platform.platform(),
        "privacy_aware_version": version("privacy-aware"),
        "great_generator_version": version("great-generator"),
        "dependency_digest": dependency_digest,
    }


def _definition_digest(definitions: list[ScenarioDefinition]) -> str:
    values = [
        {
            "scenario_id": item.scenario_id,
            "name": item.name,
            "threat_model": item.threat_model,
            "preconditions": item.preconditions,
            "input_artifacts": item.input_artifacts,
            "expected_dimensions": item.expected_dimensions,
            "expected_policy": item.expected_policy,
            "expected_enforcement": item.expected_enforcement,
            "limitations": item.limitations,
            "handler": item.handler.__name__,
        }
        for item in definitions
    ]
    return _digest_json(values)


def _readme_summary(payload: dict[str, Any]) -> str:
    metrics = payload["metrics"]
    lines = [
        "<!-- generated-results:start -->",
        f"Last executed: {payload['executed_at']}",
        "",
        f"- Scenarios passed: {metrics['passed_count']}/{metrics['scenario_count']}",
        f"- Controlled threat detection rate: {metrics['controlled_threat_detection_rate']:.1%}",
        f"- False acceptance rate: {metrics['false_acceptance_rate']:.1%}",
        f"- False rejection rate: {metrics['false_rejection_rate']:.1%}",
        f"- Verification dimension correctness: {metrics['verification_dimension_correctness']:.1%}",
        "",
        "| ID | Scenario | Result | Policy | Enforcement |",
        "|---|---|---|---|---|",
    ]
    for item in payload["scenarios"]:
        lines.append(
            f"| {item['scenario_id']} | {item['name']} | "
            f"{'PASS' if item['passed'] else 'FAIL'} | {item['actual']['policy']} | "
            f"{item['actual']['enforcement']} |"
        )
    lines.append("<!-- generated-results:end -->")
    return "\n".join(lines)


def run_all(output: Path, *, readme: Path | None = None) -> dict[str, Any]:
    definitions = _definitions()
    provenance = {
        "source": _source_state(),
        "suite_definition_digest": _definition_digest(definitions),
        "environment": _environment(),
        "command": [sys.executable, *sys.argv],
    }
    with tempfile.TemporaryDirectory(prefix="privacy-aware-scenarios-") as temp:
        work = Path(temp)
        base = _make_base(work / "base")
        results: list[dict[str, Any]] = []
        for definition in definitions:
            context = _clone(base, work / definition.scenario_id.lower())
            observed = definition.handler(context)
            item = {
                "scenario_id": definition.scenario_id,
                "name": definition.name,
                "threat_model": definition.threat_model,
                "preconditions": definition.preconditions,
                "input_artifacts": definition.input_artifacts,
                "expected_dimensions": definition.expected_dimensions,
                "expected_policy": definition.expected_policy,
                "expected_enforcement": definition.expected_enforcement,
                "actual": asdict(observed),
                "passed": _scenario_passed(definition, observed),
                "limitations": definition.limitations,
            }
            results.append(item)
        payload = {
            "suite": "PrivacyAware controlled assurance scenarios",
            "suite_version": "1.0",
            "executed_at": datetime.now(timezone.utc).isoformat(),
            "threat_model": (
                "Controlled local artifact, evidence, signature, trust, context, policy, metadata, "
                "and bundle manipulations against artificial data. Results do not establish "
                "security against attacks outside these explicit scenarios."
            ),
            "scenarios": results,
            "metrics": _summary(results),
            "provenance": provenance,
        }
        payload["provenance"]["raw_results_digest"] = _digest_json(results)
        payload["provenance"]["execution_counts"] = {
            "collected": len(results),
            "passed": sum(item["passed"] for item in results),
            "failed": sum(not item["passed"] for item in results),
            "skipped": 0,
        }
        write_json(output, payload)
        if readme is not None:
            text = readme.read_text(encoding="utf-8")
            start = text.index("<!-- generated-results:start -->")
            end = text.index("<!-- generated-results:end -->") + len(
                "<!-- generated-results:end -->"
            )
            readme.write_text(
                text[:start] + _readme_summary(payload) + text[end:],
                encoding="utf-8",
                newline="\n",
            )
        return payload


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "--output",
        type=Path,
        default=Path(__file__).parent / "results" / "latest.json",
    )
    parser.add_argument("--readme", type=Path)
    args = parser.parse_args()
    payload = run_all(args.output, readme=args.readme)
    print(json.dumps(payload["metrics"], indent=2))
    if payload["metrics"]["passed_count"] != payload["metrics"]["scenario_count"]:
        raise SystemExit(1)


if __name__ == "__main__":
    main()
