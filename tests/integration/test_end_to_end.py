from __future__ import annotations

from pathlib import Path

from privacy_aware import PrivacyPassport, verify
from privacy_aware.models import CheckStatus, TrustStore


def test_sign_save_load_and_verify(
    passport: PrivacyPassport,
    dataset_path: Path,
    keypair: tuple[Path, Path, str],
    trust_store: TrustStore,
    tmp_path: Path,
) -> None:
    private, _, _ = keypair
    passport.sign(private_key_path=private, issuer_id="test-issuer")
    path = tmp_path / "passport.json"
    passport.save(path)

    result = verify(passport=path, dataset=dataset_path, trust_store=trust_store)
    assert result.spec_validity.status == CheckStatus.VALID
    assert result.asset_integrity.status == CheckStatus.VALID
    assert result.evidence_integrity.status == CheckStatus.VALID
    assert result.signature_validity.status == CheckStatus.VALID
    assert result.issuer_trust.status == CheckStatus.VALID
    assert result.evidence_freshness.status == CheckStatus.VALID


def test_dataset_substitution_is_detected(
    passport: PrivacyPassport, dataset_path: Path, tmp_path: Path
) -> None:
    path = tmp_path / "passport.json"
    passport.save(path)
    dataset_path.write_text("id,group,value\n1,A,999\n", encoding="utf-8")
    result = verify(passport=path, dataset=dataset_path)
    assert result.asset_integrity.status == CheckStatus.INVALID


def test_passport_tampering_invalidates_binding(
    passport: PrivacyPassport,
    keypair: tuple[Path, Path, str],
    tmp_path: Path,
) -> None:
    private, _, _ = keypair
    passport.sign(private_key_path=private, issuer_id="test-issuer")
    passport.document.asset.name = "tampered-name"
    path = tmp_path / "tampered.json"
    passport.save(path)
    result = verify(passport=path)
    assert result.signature_validity.status == CheckStatus.INVALID


def test_valid_signature_does_not_imply_trust(
    passport: PrivacyPassport,
    keypair: tuple[Path, Path, str],
    tmp_path: Path,
) -> None:
    private, _, _ = keypair
    passport.sign(private_key_path=private, issuer_id="test-issuer")
    path = tmp_path / "passport.json"
    passport.save(path)
    result = verify(passport=path, trust_store=TrustStore())
    assert result.signature_validity.status == CheckStatus.VALID
    assert result.issuer_trust.status == CheckStatus.INVALID


def test_invalid_passport_returns_dimensioned_failure(tmp_path: Path) -> None:
    path = tmp_path / "invalid.json"
    path.write_text('{"spec_version":"9"}', encoding="utf-8")
    result = verify(passport=path)
    assert result.spec_validity.status == CheckStatus.INVALID
    assert result.asset_integrity.status == CheckStatus.NOT_CHECKED
