from __future__ import annotations

import json
import shutil
from datetime import datetime, timedelta, timezone
from hashlib import sha256
from pathlib import Path

import pytest
from typer.testing import CliRunner

from examples.ci_gate.consume import consume
from examples.ci_gate.enroll import enroll
from examples.ci_gate.produce import produce
from privacy_aware import evaluate_release, verify
from privacy_aware.cli.app import app
from privacy_aware.errors import PolicyError
from privacy_aware.jsonutil import canonicalize, write_json
from privacy_aware.models import CheckStatus, PolicyDecision, PolicyStatus
from privacy_aware.passport import PrivacyPassport

runner = CliRunner()
POLICY = Path(__file__).parents[2] / "examples" / "ci_gate" / "nonproduction-release.yaml"


def _decision(path: Path) -> PolicyDecision:
    return PolicyDecision.model_validate(json.loads(path.read_text(encoding="utf-8")))


def _produce(output: Path) -> dict[str, str]:
    metadata = produce(output)
    trust_store = enroll(
        output / "producer-metadata.json",
        output / "consumer-trust-store.json",
        expected_issuer="ci-artificial-data-producer",
    )
    metadata["trust_store"] = str(trust_store)
    return metadata


def test_successful_release_is_bound_and_enforceable(tmp_path: Path) -> None:
    output = tmp_path / "success"
    metadata = _produce(output)

    status = consume(output / "producer-metadata.json", POLICY, output)
    decision = _decision(output / "decision.json")

    assert status == PolicyStatus.PASS
    assert decision.request_digest is not None
    assert decision.binding_digest is not None
    assert decision.expires_at is not None
    assert decision.request is not None
    assert decision.request.asset_digest == decision.asset_digest
    assert decision.request.evidence_manifest_digest == decision.evidence_manifest_digest
    assert decision.request.policy_digest == decision.policy_digest
    assert decision.request.trust_store_digest == decision.trust_store_digest
    decision.require_pass(now=decision.evaluated_at)
    tampered_decision = decision.model_copy(deep=True)
    tampered_decision.reasons = ["tampered stored decision"]
    with pytest.raises(PolicyError, match="binding digest"):
        tampered_decision.require_pass(now=decision.evaluated_at)
    assert Path(metadata["dataset"]).is_dir()
    enforced = runner.invoke(
        app,
        [
            "gate",
            "enforce",
            str(output / "decision.json"),
            "--passport",
            metadata["passport"],
            "--policy",
            str(POLICY),
            "--asset",
            metadata["dataset"],
            "--trust-store",
            metadata["trust_store"],
            "--purpose",
            "software_testing",
            "--destination",
            "nonproduction",
            "--consumer-class",
            "engineering",
        ],
    )
    assert enforced.exit_code == 0, enforced.output


def test_stored_only_decision_requires_explicit_authenticated_storage_trust(
    tmp_path: Path,
) -> None:
    output = tmp_path / "stored-only"
    _produce(output)
    assert consume(output / "producer-metadata.json", POLICY, output) == PolicyStatus.PASS
    forged = _decision(output / "decision.json")
    forged.reasons = ["attacker-recomputed self-consistent decision"]
    assert forged.request_digest is not None
    assert forged.expires_at is not None
    binding_value = {
        "request_digest": forged.request_digest,
        "passport_digest": forged.passport_digest,
        "policy_digest": forged.policy_digest,
        "asset_digest": forged.asset_digest,
        "evidence_manifest_digest": forged.evidence_manifest_digest,
        "trust_store_digest": forged.trust_store_digest,
        "evaluated_at": forged.evaluated_at.isoformat().replace("+00:00", "Z"),
        "expires_at": forged.expires_at.isoformat().replace("+00:00", "Z"),
        "status": forged.status.value,
        "reasons": forged.reasons,
        "rules": [item.model_dump(mode="json") for item in forged.rules],
    }
    forged.binding_digest = f"sha256:{sha256(canonicalize(binding_value)).hexdigest()}"
    forged.require_pass(now=forged.evaluated_at)
    write_json(output / "decision.json", forged.model_dump(mode="json"))

    denied = runner.invoke(
        app,
        ["gate", "enforce", str(output / "decision.json"), "--json"],
    )
    trusted = runner.invoke(
        app,
        [
            "gate",
            "enforce",
            str(output / "decision.json"),
            "--trust-decision-record",
            "--json",
        ],
    )

    assert denied.exit_code == 4
    assert "not authenticated" in denied.output
    assert trusted.exit_code == 0, trusted.output


def test_asset_tampering_blocks_release_and_toctou_recheck(tmp_path: Path) -> None:
    output = tmp_path / "tamper"
    metadata = _produce(output)
    assert consume(output / "producer-metadata.json", POLICY, output) == PolicyStatus.PASS
    approved = output / "approved-decision.json"
    shutil.copyfile(output / "decision.json", approved)
    dataset = Path(metadata["dataset"])
    next(dataset.rglob("*.csv")).write_text(
        "customer_id,email\n999,tampered@example.test\n", encoding="utf-8"
    )

    assert consume(output / "producer-metadata.json", POLICY, output) == PolicyStatus.FAIL
    verification = json.loads((output / "verification.json").read_text(encoding="utf-8"))
    assert verification["asset_integrity"]["status"] == CheckStatus.INVALID.value

    result = runner.invoke(
        app,
        [
            "gate",
            "enforce",
            str(approved),
            "--passport",
            metadata["passport"],
            "--policy",
            str(POLICY),
            "--asset",
            metadata["dataset"],
            "--trust-store",
            metadata["trust_store"],
            "--purpose",
            "software_testing",
            "--destination",
            "nonproduction",
            "--consumer-class",
            "engineering",
        ],
    )
    assert result.exit_code == 4


def test_verification_result_cannot_be_replayed_for_modified_passport(tmp_path: Path) -> None:
    output = tmp_path / "verification-replay"
    metadata = _produce(output)
    verification = verify(
        passport=metadata["passport"],
        asset=metadata["dataset"],
        trust_store=metadata["trust_store"],
    )
    passport = PrivacyPassport.load(metadata["passport"])
    passport.document.asset.name = "mutated-after-verification"
    passport.save(metadata["passport"])

    decision = evaluate_release(
        passport=metadata["passport"],
        policy=POLICY,
        purpose="software_testing",
        destination="nonproduction",
        consumer_class="engineering",
        verification=verification,
    )

    assert decision.status == PolicyStatus.FAIL
    assert any(
        rule.rule == "request.verification_binding" and rule.status == PolicyStatus.FAIL
        for rule in decision.rules
    )


def test_expired_evidence_blocks_release(tmp_path: Path) -> None:
    output = tmp_path / "expired"
    metadata = _produce(output)
    passport = PrivacyPassport.load(metadata["passport"])
    now = datetime.now(timezone.utc)
    passport.document.attestations.clear()
    passport.document.evidence[0].observed_at = now - timedelta(days=2)
    passport.document.evidence[0].expires_at = now - timedelta(days=1)
    passport.sign(
        private_key_path=output / ".ephemeral-keys" / "producer-private.pem",
        issuer_id="ci-artificial-data-producer",
    )
    passport.save(metadata["passport"])

    status = consume(output / "producer-metadata.json", POLICY, output)
    verification = json.loads((output / "verification.json").read_text(encoding="utf-8"))

    assert status == PolicyStatus.FAIL
    assert verification["evidence_freshness"]["status"] == CheckStatus.INVALID.value


def test_new_purpose_and_missing_evidence_are_blocked(tmp_path: Path) -> None:
    purpose_output = tmp_path / "purpose"
    _produce(purpose_output)
    purpose_status = consume(
        purpose_output / "producer-metadata.json",
        POLICY,
        purpose_output,
        purpose="model_training",
    )

    missing_output = tmp_path / "missing"
    metadata = _produce(missing_output)
    passport = PrivacyPassport.load(metadata["passport"])
    passport.document.attestations.clear()
    passport.document.evidence.clear()
    passport.sign(
        private_key_path=missing_output / ".ephemeral-keys" / "producer-private.pem",
        issuer_id="ci-artificial-data-producer",
    )
    passport.save(metadata["passport"])
    missing_status = consume(missing_output / "producer-metadata.json", POLICY, missing_output)

    assert purpose_status == PolicyStatus.FAIL
    assert missing_status == PolicyStatus.FAIL
    with pytest.raises(PolicyError):
        _decision(missing_output / "decision.json").require_pass()
