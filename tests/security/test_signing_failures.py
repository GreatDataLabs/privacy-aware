from __future__ import annotations

import base64
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from privacy_aware import PrivacyPassport
from privacy_aware.errors import SigningError
from privacy_aware.models import TrustedIssuer, TrustedKey, TrustStore
from privacy_aware.signing import generate_keypair, verify_attestation


def test_key_generation_refuses_overwrite(tmp_path: Path) -> None:
    private = tmp_path / "private.pem"
    public = tmp_path / "public.pem"
    generate_keypair(private, public)
    with pytest.raises(SigningError, match="overwrite"):
        generate_keypair(private, public)


def test_invalid_private_key_is_rejected(passport: PrivacyPassport, tmp_path: Path) -> None:
    path = tmp_path / "not-a-key.pem"
    path.write_text("not a key", encoding="utf-8")
    with pytest.raises(SigningError, match="load private key"):
        passport.sign(private_key_path=path, issuer_id="issuer")


def test_malformed_signature_is_rejected(
    passport: PrivacyPassport, keypair: tuple[Path, Path, str]
) -> None:
    private, _, _ = keypair
    passport.sign(private_key_path=private, issuer_id="test-issuer")
    attestation = passport.document.attestations[0]
    attestation.envelope["signatures"][0]["sig"] = "***"
    result = verify_attestation(attestation, passport.document)
    assert not result.signature_valid
    assert any("base64" in detail for detail in result.details)


def test_wrong_signature_bytes_are_rejected(
    passport: PrivacyPassport, keypair: tuple[Path, Path, str]
) -> None:
    private, _, _ = keypair
    passport.sign(private_key_path=private, issuer_id="test-issuer")
    attestation = passport.document.attestations[0]
    attestation.envelope["signatures"][0]["sig"] = base64.b64encode(b"0" * 64).decode()
    result = verify_attestation(attestation, passport.document)
    assert not result.signature_valid


def test_expired_attestation_and_revoked_trust_are_separate(
    passport: PrivacyPassport,
    keypair: tuple[Path, Path, str],
) -> None:
    private, public, key_id = keypair
    issued = datetime(2026, 1, 1, tzinfo=timezone.utc)
    from privacy_aware.signing import sign_document

    attestation = sign_document(
        passport.document,
        private_key_path=private,
        issuer_id="test-issuer",
        issued_at=issued,
        expires_at=issued + timedelta(days=1),
    )
    store = TrustStore(
        issuers=[
            TrustedIssuer(
                issuer_id="test-issuer",
                keys=[
                    TrustedKey(
                        key_id=key_id,
                        public_key_pem=public.read_text(encoding="ascii"),
                        revoked=True,
                    )
                ],
            )
        ]
    )
    result = verify_attestation(
        attestation,
        passport.document,
        trust_store=store,
        now=issued + timedelta(days=2),
    )
    assert result.signature_valid
    assert result.binding_valid
    assert not result.trusted
    assert result.revoked
    assert not result.fresh


def test_unsigned_attestation_timestamp_metadata_cannot_override_predicate(
    passport: PrivacyPassport, keypair: tuple[Path, Path, str]
) -> None:
    private, _, _ = keypair
    passport.sign(private_key_path=private, issuer_id="test-issuer")
    attestation = passport.document.attestations[0]
    attestation.issued_at += timedelta(days=1)
    result = verify_attestation(attestation, passport.document)
    assert result.signature_valid
    assert not result.binding_valid
    assert any("issue time" in detail for detail in result.details)
