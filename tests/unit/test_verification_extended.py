from __future__ import annotations

from datetime import datetime, timedelta, timezone
from pathlib import Path

from privacy_aware import PrivacyPassport, verify
from privacy_aware.models import CheckStatus, EvidenceStatus, RevocationStatus


def test_missing_evidence_file_is_indeterminate(passport: PrivacyPassport, tmp_path: Path) -> None:
    path = tmp_path / "passport.json"
    passport.save(path)
    (tmp_path / "anonymeter.json").unlink()
    result = verify(passport=path)
    assert result.evidence_integrity.status == CheckStatus.INDETERMINATE


def test_changed_evidence_file_is_invalid(passport: PrivacyPassport, tmp_path: Path) -> None:
    path = tmp_path / "passport.json"
    passport.save(path)
    (tmp_path / "anonymeter.json").write_text("changed", encoding="utf-8")
    result = verify(passport=path)
    assert result.evidence_integrity.status == CheckStatus.INVALID


def test_expiry_and_revocation_are_invalid(passport: PrivacyPassport) -> None:
    now = datetime(2026, 12, 14, tzinfo=timezone.utc)
    passport.document.governance.expires_at = now - timedelta(days=1)
    passport.document.governance.revocation.status = RevocationStatus.REVOKED
    passport.document.evidence[0].status = EvidenceStatus.EVIDENCE_REVOKED
    result = verify(passport=passport.document, now=now)
    assert result.evidence_completeness.status == CheckStatus.INVALID
    assert result.evidence_freshness.status == CheckStatus.INVALID


def test_inconclusive_evidence_is_indeterminate(passport: PrivacyPassport) -> None:
    passport.document.evidence[0].status = EvidenceStatus.INCONCLUSIVE
    result = verify(passport=passport.document)
    assert result.evidence_completeness.status == CheckStatus.INDETERMINATE


def test_no_evidence_is_missing(dataset_path: Path) -> None:
    passport = PrivacyPassport.create(
        dataset=dataset_path,
        dataset_name="none",
        dataset_version="1",
        generator="test",
        generation_method="unknown",
    )
    result = verify(passport=passport.document)
    assert result.evidence_integrity.status == CheckStatus.MISSING
    assert result.evidence_completeness.status == CheckStatus.MISSING
    assert result.evidence_freshness.status == CheckStatus.MISSING
