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


def test_asset_change_does_not_suppress_unchanged_signature(
    passport: PrivacyPassport,
    dataset_path: Path,
    keypair: tuple[Path, Path, str],
    tmp_path: Path,
) -> None:
    private, _, _ = keypair
    passport.sign(private_key_path=private, issuer_id="test-issuer")
    path = tmp_path / "passport.json"
    passport.save(path)
    dataset_path.write_text("id,group,value\n1,A,999\n", encoding="utf-8")

    result = verify(passport=path, dataset=dataset_path)

    assert result.asset_integrity.status == CheckStatus.INVALID
    assert result.asset_integrity.reason_codes == ["ASSET_DIGEST_MISMATCH"]
    assert result.signature_validity.status == CheckStatus.VALID
    assert result.attestation_binding.status == CheckStatus.VALID
    assert result.assessment_applicability.status == CheckStatus.INVALID
    assert "SIGNED_ASSERTION_ASSET_MISMATCH" in result.assessment_applicability.reason_codes


def test_passport_tampering_preserves_signature_authenticity_but_invalidates_binding(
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
    assert result.signature_validity.status == CheckStatus.VALID
    assert result.attestation_binding.status == CheckStatus.INVALID
    assert result.attestation_binding.reason_codes == ["ATTESTATION_BINDING_INVALID"]


def test_signature_removal_is_reported_as_missing(
    passport: PrivacyPassport,
    keypair: tuple[Path, Path, str],
) -> None:
    private, _, _ = keypair
    passport.sign(private_key_path=private, issuer_id="test-issuer")
    passport.document.attestations.clear()

    result = verify(passport=passport)

    assert result.signature_validity.status == CheckStatus.MISSING
    assert result.signature_validity.reason_codes == ["SIGNATURE_MISSING"]
    assert result.attestation_binding.status == CheckStatus.MISSING


def test_signature_corruption_is_independent_from_asset_check(
    passport: PrivacyPassport,
    dataset_path: Path,
    keypair: tuple[Path, Path, str],
) -> None:
    private, _, _ = keypair
    passport.sign(private_key_path=private, issuer_id="test-issuer")
    signatures = passport.document.attestations[0].envelope["signatures"]
    signatures[0]["sig"] = "AAAA"

    result = verify(passport=passport, dataset=dataset_path)

    assert result.asset_integrity.status == CheckStatus.VALID
    assert result.signature_validity.status == CheckStatus.INVALID
    assert result.attestation_binding.status == CheckStatus.NOT_CHECKED


def test_evidence_manifest_substitution_does_not_change_signature_result(
    passport: PrivacyPassport,
    dataset_path: Path,
    anonymeter_report: Path,
    keypair: tuple[Path, Path, str],
    tmp_path: Path,
) -> None:
    private, _, _ = keypair
    passport.sign(private_key_path=private, issuer_id="test-issuer")
    path = tmp_path / "passport.json"
    passport.save(path)
    anonymeter_report.write_text('{"substituted":true}', encoding="utf-8")

    result = verify(passport=path, dataset=dataset_path)

    assert result.evidence_integrity.status == CheckStatus.INVALID
    assert result.signature_validity.status == CheckStatus.VALID
    assert result.attestation_binding.status == CheckStatus.VALID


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
