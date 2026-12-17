from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path

import pytest

from privacy_aware.errors import TrustEnrollmentError
from privacy_aware.jsonutil import load_json
from privacy_aware.signing import generate_keypair
from privacy_aware.trust import EnrollmentMode, enroll_issuer
from privacy_aware.verification import load_trust_store

NOW = datetime(2026, 12, 17, 12, 0, tzinfo=timezone.utc)


def _key(tmp_path: Path, name: str = "issuer") -> tuple[Path, str]:
    private = tmp_path / f"{name}.pem"
    public = tmp_path / f"{name}.pub.pem"
    return public, generate_keypair(private, public)


def _enroll(
    tmp_path: Path,
    public: Path,
    *,
    mode: EnrollmentMode,
    expected_key_id: str | None = None,
    acknowledge_tofu_risk: bool = False,
) -> object:
    return enroll_issuer(
        public_key_path=public,
        issuer_id="review-board",
        trust_store_path=tmp_path / "trust.json",
        audit_log_path=tmp_path / "trust.audit.json",
        mode=mode,
        actor="consumer-security@example.test",
        source="ticket SEC-104 with an out-of-band fingerprint",
        authorized_roles=["reviewer"],
        authorized_claim_types=["privacy_review"],
        authorized_scopes=["entire_artifact"],
        expected_key_id=expected_key_id,
        acknowledge_tofu_risk=acknowledge_tofu_risk,
        now=NOW,
    )


def test_explicit_enrollment_requires_matching_independent_key_id(tmp_path: Path) -> None:
    public, key_id = _key(tmp_path)

    with pytest.raises(TrustEnrollmentError, match="does not match"):
        _enroll(
            tmp_path,
            public,
            mode=EnrollmentMode.EXPLICIT,
            expected_key_id=f"sha256:{'f' * 64}",
        )

    assert not (tmp_path / "trust.json").exists()
    event = _enroll(
        tmp_path,
        public,
        mode=EnrollmentMode.EXPLICIT,
        expected_key_id=key_id,
    )
    assert event.identity_assurance == "CONSUMER_ASSERTED_OUT_OF_BAND"
    assert load_trust_store(tmp_path / "trust.json").issuers[0].keys[0].key_id == key_id


def test_tofu_requires_acknowledgment_and_records_limited_assurance(tmp_path: Path) -> None:
    public, _ = _key(tmp_path)

    with pytest.raises(TrustEnrollmentError, match="acknowledge"):
        _enroll(tmp_path, public, mode=EnrollmentMode.TOFU)

    event = _enroll(
        tmp_path,
        public,
        mode=EnrollmentMode.TOFU,
        acknowledge_tofu_risk=True,
    )
    assert event.identity_assurance == "UNVERIFIED_TOFU"


def test_continuity_is_audited_and_unexpected_key_change_fails_closed(tmp_path: Path) -> None:
    public, _ = _key(tmp_path)
    first = _enroll(
        tmp_path,
        public,
        mode=EnrollmentMode.TOFU,
        acknowledge_tofu_risk=True,
    )
    second = _enroll(
        tmp_path,
        public,
        mode=EnrollmentMode.TOFU,
        acknowledge_tofu_risk=True,
    )
    assert second.event_type == "KEY_CONTINUITY_CONFIRMED"
    assert second.previous_event_digest == first.event_digest

    replacement, _ = _key(tmp_path, "replacement")
    before = (tmp_path / "trust.json").read_bytes()
    with pytest.raises(TrustEnrollmentError, match="continuity check failed"):
        _enroll(
            tmp_path,
            replacement,
            mode=EnrollmentMode.TOFU,
            acknowledge_tofu_risk=True,
        )
    assert (tmp_path / "trust.json").read_bytes() == before
    assert len(load_json(tmp_path / "trust.audit.json")["events"]) == 2


def test_tampered_audit_log_blocks_enrollment(tmp_path: Path) -> None:
    public, _ = _key(tmp_path)
    _enroll(
        tmp_path,
        public,
        mode=EnrollmentMode.TOFU,
        acknowledge_tofu_risk=True,
    )
    path = tmp_path / "trust.audit.json"
    value = load_json(path)
    value["events"][0]["actor"] = "tampered"
    path.write_text(json.dumps(value), encoding="utf-8")

    with pytest.raises(TrustEnrollmentError, match="digest is invalid"):
        _enroll(
            tmp_path,
            public,
            mode=EnrollmentMode.TOFU,
            acknowledge_tofu_risk=True,
        )


def test_enrollment_modes_reject_ambiguous_inputs(tmp_path: Path) -> None:
    public, key_id = _key(tmp_path)
    with pytest.raises(TrustEnrollmentError, match="requires --expected-key-id"):
        _enroll(tmp_path, public, mode=EnrollmentMode.EXPLICIT)
    with pytest.raises(TrustEnrollmentError, match="does not accept --expected-key-id"):
        _enroll(
            tmp_path,
            public,
            mode=EnrollmentMode.TOFU,
            expected_key_id=key_id,
            acknowledge_tofu_risk=True,
        )

    with pytest.raises(TrustEnrollmentError, match="different paths"):
        enroll_issuer(
            public_key_path=public,
            issuer_id="review-board",
            trust_store_path=tmp_path / "same.json",
            audit_log_path=tmp_path / "same.json",
            mode=EnrollmentMode.TOFU,
            actor="consumer-security@example.test",
            source="invalid same-path configuration",
            authorized_roles=["reviewer"],
            authorized_claim_types=["privacy_review"],
            authorized_scopes=["entire_artifact"],
            acknowledge_tofu_risk=True,
            now=NOW,
        )


def test_existing_enrollment_cannot_broaden_authorization(tmp_path: Path) -> None:
    public, _ = _key(tmp_path)
    _enroll(
        tmp_path,
        public,
        mode=EnrollmentMode.TOFU,
        acknowledge_tofu_risk=True,
    )
    with pytest.raises(TrustEnrollmentError, match="cannot change existing issuer authorization"):
        enroll_issuer(
            public_key_path=public,
            issuer_id="review-board",
            trust_store_path=tmp_path / "trust.json",
            audit_log_path=tmp_path / "trust.audit.json",
            mode=EnrollmentMode.TOFU,
            actor="consumer-security@example.test",
            source="attempted scope change",
            authorized_roles=["reviewer", "producer"],
            authorized_claim_types=["privacy_review"],
            authorized_scopes=["entire_artifact"],
            acknowledge_tofu_risk=True,
            now=NOW,
        )
