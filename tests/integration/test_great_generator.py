from __future__ import annotations

import json
import shutil
from datetime import datetime, timezone
from pathlib import Path

import pytest

from privacy_aware import evaluate_release, verify
from privacy_aware.errors import ValidationError
from privacy_aware.fingerprints import inspect_asset
from privacy_aware.integrations import great_generator as integration
from privacy_aware.integrations.great_generator import (
    EvidenceInput,
    GreatGeneratorPrivacyConfig,
    SigningConfig,
    generate_from_schema_with_passport,
    generate_relational_with_passport,
)
from privacy_aware.models import CheckStatus, PolicyStatus, TrustStore

NOW = datetime(2026, 12, 15, 12, tzinfo=timezone.utc)


def _config(output_dir: Path, **updates: object) -> GreatGeneratorPrivacyConfig:
    values: dict[str, object] = {
        "output_dir": output_dir,
        "dataset_name": "customers",
        "dataset_version": "2026.12.15",
        "purpose": "software_testing",
        "destination": "nonproduction",
        "issuer_id": "test-issuer",
        "consumer_class": "engineering",
        "source_data_classification": "restricted",
        "generated_at": NOW,
    }
    values.update(updates)
    return GreatGeneratorPrivacyConfig(**values)  # type: ignore[arg-type]


def _policy() -> dict[str, object]:
    return {
        "policy_version": "0.1",
        "policy_id": "nonproduction-release",
        "context": {
            "purpose": "software_testing",
            "destination": "nonproduction",
            "consumer_class": "engineering",
        },
        "integrity": {
            "require_valid_signature": True,
            "require_attestation_binding": True,
            "require_trusted_issuer": True,
            "require_authorized_issuer": True,
            "require_verified_asset": True,
            "require_current_evidence": True,
            "require_verified_evidence": True,
            "require_complete_evidence": True,
            "require_applicable_evidence": True,
            "require_current_revocation": True,
        },
        "evidence": {"required_categories": ["synthetic_data_provenance"]},
        "decision": {
            "on_missing_evidence": "deny",
            "on_unknown_applicability": "deny",
            "valid_for_seconds": 300,
        },
    }


def test_producer_configuration_rejects_unsafe_or_unsupported_claims(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="safe path component"):
        _config(tmp_path, dataset_name="../escape")
    with pytest.raises(ValueError, match="privacy_mechanism_status"):
        _config(tmp_path, privacy_mechanism_status="differential_privacy_proven")
    with pytest.raises(ValueError, match="requires empirical evidence"):
        _config(tmp_path, privacy_mechanism_status="empirically_evaluated")


def test_real_package_schema_workflow_produces_unsigned_passport(tmp_path: Path) -> None:
    import great_generator

    result = generate_from_schema_with_passport(
        "customer_id int, email string, balance double",
        rows=8,
        seed=42,
        privacy_config=_config(tmp_path / "unsigned"),
    )
    verification = verify(
        passport=result.passport_path,
        asset=result.dataset_path,
        now=NOW,
    )

    assert great_generator.__version__ == "0.1.8"
    assert len(result.data) == 8
    assert verification.asset_integrity.status == CheckStatus.VALID
    assert verification.evidence_integrity.status == CheckStatus.VALID
    assert verification.signature_validity.status == CheckStatus.MISSING
    assert result.passport.document.generation is not None
    assert result.passport.document.generation.generator.version == "0.1.8"
    assert result.passport.document.generation.private_data_use.training is False
    manifest = json.loads(result.generation_manifest_path.read_text(encoding="utf-8"))
    assert manifest["real_data_ingested"] is False
    assert manifest["parameters"]["privacy_mechanism_status"] == "not_evaluated"
    assert set(manifest["tables"]["sample"]) == {"row_count"}


def test_signed_producer_and_independent_consumer_release_passes(
    tmp_path: Path,
    keypair: tuple[Path, Path, str],
    trust_store: TrustStore,
) -> None:
    private, _, _ = keypair
    result = generate_from_schema_with_passport(
        {"customer_id": "int", "email": "string"},
        rows=10,
        seed=7,
        privacy_config=_config(
            tmp_path / "signed",
            signing=SigningConfig(private_key_path=private, issuer_id="test-issuer"),
        ),
    )
    current_store = trust_store.model_copy(
        update={"revocation_checked_at": NOW, "revocation_max_age_days": 1}
    )

    verification = verify(
        passport=result.passport_path,
        asset=result.dataset_path,
        trust_store=current_store,
        now=NOW,
    )
    decision = evaluate_release(
        passport=result.passport_path,
        policy=_policy(),
        purpose="software_testing",
        destination="nonproduction",
        consumer_class="engineering",
        verification=verification,
        now=NOW,
    )

    assert verification.signature_validity.status == CheckStatus.VALID
    assert verification.attestation_binding.status == CheckStatus.VALID
    assert verification.issuer_trust.status == CheckStatus.VALID
    assert verification.issuer_authorization.status == CheckStatus.VALID
    assert decision.status == PolicyStatus.PASS
    assert decision.binding_digest is not None
    assert decision.policy_digest == decision.request.policy_digest
    assert decision.asset_digest == decision.request.asset_digest
    decision.require_pass(now=NOW)


def test_modified_dataset_and_unauthorized_purpose_are_blocked(
    tmp_path: Path,
    keypair: tuple[Path, Path, str],
    trust_store: TrustStore,
) -> None:
    private, _, _ = keypair
    result = generate_from_schema_with_passport(
        "customer_id int, email string",
        rows=5,
        seed=11,
        privacy_config=_config(
            tmp_path / "blocked",
            signing=SigningConfig(private_key_path=private, issuer_id="test-issuer"),
        ),
    )
    current_store = trust_store.model_copy(
        update={"revocation_checked_at": NOW, "revocation_max_age_days": 1}
    )
    next(result.dataset_path.rglob("*.csv")).write_text(
        "customer_id,email\n999,changed@example.test\n", encoding="utf-8"
    )
    verification = verify(
        passport=result.passport_path,
        asset=result.dataset_path,
        trust_store=current_store,
        now=NOW,
    )
    tampered = evaluate_release(
        passport=result.passport_path,
        policy=_policy(),
        purpose="software_testing",
        destination="nonproduction",
        consumer_class="engineering",
        verification=verification,
        now=NOW,
    )
    wrong_purpose = evaluate_release(
        passport=result.passport_path,
        policy=_policy(),
        purpose="model_training",
        destination="nonproduction",
        consumer_class="engineering",
        verification=verification,
        now=NOW,
    )

    assert verification.asset_integrity.status == CheckStatus.INVALID
    assert verification.signature_validity.status == CheckStatus.VALID
    assert verification.assessment_applicability.status == CheckStatus.INVALID
    assert tampered.status == PolicyStatus.FAIL
    assert wrong_purpose.status == PolicyStatus.FAIL


def test_empirical_evidence_and_insufficient_evidence_are_explicit(
    tmp_path: Path,
    anonymeter_report: Path,
) -> None:
    result = generate_from_schema_with_passport(
        "customer_id int, email string",
        rows=5,
        seed=12,
        privacy_config=_config(
            tmp_path / "empirical",
            evidence=[EvidenceInput(anonymeter_report, "anonymeter")],
        ),
    )
    verification = verify(passport=result.passport_path, asset=result.dataset_path, now=NOW)
    missing_policy = {
        "policy_version": "0.1",
        "evidence": {"required_types": ["unsupported.required-evaluation"]},
        "decision": {"on_missing_evidence": "deny"},
    }
    decision = evaluate_release(
        passport=result.passport_path,
        policy=missing_policy,
        purpose="software_testing",
        destination="nonproduction",
        verification=verification,
        now=NOW,
    )

    assert len(result.passport.document.evidence) == 2
    assert verification.evidence_integrity.status == CheckStatus.VALID
    assert decision.status == PolicyStatus.FAIL


def test_preexisting_evidence_requires_explicit_overwrite(
    tmp_path: Path,
    anonymeter_report: Path,
) -> None:
    output = tmp_path / "preexisting-evidence"
    output.mkdir()
    shutil.copy2(anonymeter_report, output / anonymeter_report.name)

    with pytest.raises(ValidationError, match="Refusing to overwrite"):
        generate_from_schema_with_passport(
            "customer_id int, email string",
            rows=3,
            seed=13,
            privacy_config=_config(
                output,
                evidence=[EvidenceInput(anonymeter_report, "anonymeter")],
            ),
        )


def test_real_package_relational_workflow_passports_directory(tmp_path: Path) -> None:
    result = generate_relational_with_passport(
        {
            "customers": {
                "schema": "customer_id int primary key, name string",
                "rows": 4,
            },
            "orders": {
                "schema": (
                    "order_id int primary key, customer_id int references "
                    "customers.customer_id, amount double"
                ),
                "rows": 8,
            },
        },
        seed=21,
        privacy_config=_config(
            tmp_path / "relational",
            dataset_name="retail-relational",
        ),
    )
    verification = verify(passport=result.passport_path, asset=result.dataset_path, now=NOW)

    assert set(result.data) == {"customers", "orders"}
    assert set(result.data["orders"]["customer_id"]).issubset(
        set(result.data["customers"]["customer_id"])
    )
    assert verification.asset_integrity.status == CheckStatus.VALID
    assert verification.evidence_integrity.status == CheckStatus.VALID


def test_overwrite_replaces_complete_release_without_stale_files(tmp_path: Path) -> None:
    output = tmp_path / "overwrite"
    unrelated = output / "keep.txt"
    output.mkdir()
    unrelated.write_text("preserve me", encoding="utf-8")
    first = generate_relational_with_passport(
        {
            "customers": {"schema": "customer_id int primary key", "rows": 3},
            "orders": {"schema": "order_id int primary key", "rows": 4},
        },
        seed=31,
        privacy_config=_config(output, dataset_name="release"),
    )
    assert any(path.name == "orders.csv" for path in first.dataset_path.rglob("*.csv"))

    second = generate_relational_with_passport(
        {"customers": {"schema": "customer_id int primary key", "rows": 2}},
        seed=32,
        privacy_config=_config(output, dataset_name="release", overwrite=True),
    )

    assert unrelated.read_text(encoding="utf-8") == "preserve me"
    assert not any(path.name == "orders.csv" for path in second.dataset_path.rglob("*.csv"))
    assert verify(
        passport=second.passport_path, asset=second.dataset_path
    ).asset_integrity.status == (CheckStatus.VALID)


def test_failed_overwrite_preserves_previous_release(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    output = tmp_path / "failed-overwrite"
    first = generate_from_schema_with_passport(
        "customer_id int, email string",
        rows=4,
        seed=41,
        privacy_config=_config(output),
    )
    before_dataset = inspect_asset(first.dataset_path).fingerprints
    before_passport = first.passport_path.read_bytes()
    before_manifest = first.generation_manifest_path.read_bytes()

    def fail_export(*_: object, **__: object) -> Path:
        raise RuntimeError("controlled export failure")

    monkeypatch.setattr(integration, "_export_generated_data", fail_export)
    with pytest.raises(RuntimeError, match="controlled export failure"):
        generate_from_schema_with_passport(
            "customer_id int, email string",
            rows=4,
            seed=42,
            privacy_config=_config(output, overwrite=True),
        )

    assert inspect_asset(first.dataset_path).fingerprints == before_dataset
    assert first.passport_path.read_bytes() == before_passport
    assert first.generation_manifest_path.read_bytes() == before_manifest
    assert not list(output.parent.glob(".ps-*"))


def test_concurrent_destination_lock_fails_without_mutation(tmp_path: Path) -> None:
    output = tmp_path / "locked"
    output.mkdir()
    marker = output / "keep.txt"
    marker.write_text("unchanged", encoding="utf-8")
    lock = output / ".customers.privacy-aware.lock"
    lock.write_text("another process", encoding="ascii")

    with pytest.raises(ValidationError, match="already publishing"):
        generate_from_schema_with_passport(
            "customer_id int",
            rows=1,
            privacy_config=_config(output),
        )

    assert marker.read_text(encoding="utf-8") == "unchanged"
    assert lock.read_text(encoding="ascii") == "another process"
