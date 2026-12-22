from __future__ import annotations

import json
import subprocess
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import pytest

from privacy_aware import PrivacyPassport
from privacy_aware.assurance import build_assurance_context, evaluate_opa
from privacy_aware.errors import ValidationError
from privacy_aware.models import CheckResult, CheckStatus, PolicyStatus, ReleaseRequest
from privacy_aware.verification import verify

NOW = datetime(2026, 12, 17, 15, 0, tzinfo=timezone.utc)


def _context(passport: PrivacyPassport) -> Any:
    verification = verify(passport=passport.document, now=NOW)
    request = ReleaseRequest(
        asset_id=passport.document.asset.id,
        asset_version=passport.document.asset.version,
        purpose="research",
        destination="controlled-lab",
    )
    return build_assurance_context(
        passport=passport,
        request=request,
        verification=verification,
        now=NOW,
    )


def test_context_normalizes_dimensions_and_exact_bindings(passport: PrivacyPassport) -> None:
    context = _context(passport)

    assert context.context_version == "0.1"
    assert context.context_digest.startswith("sha256:")
    assert context.request.passport_digest is not None
    assert context.request.asset_digest is not None
    assert context.request.evidence_manifest_digest is not None
    assert "issuer_authorization" in context.verification_dimensions


def test_context_rejects_inconsistent_request_digest(passport: PrivacyPassport) -> None:
    verification = verify(passport=passport.document, now=NOW)
    request = ReleaseRequest(
        asset_id=passport.document.asset.id,
        asset_version=passport.document.asset.version,
        purpose="research",
        destination="controlled-lab",
        passport_digest=f"sha256:{'f' * 64}",
    )
    with pytest.raises(ValidationError, match="passport_digest is inconsistent"):
        build_assurance_context(
            passport=passport,
            request=request,
            verification=verification,
            now=NOW,
        )


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        (True, PolicyStatus.PASS),
        (False, PolicyStatus.FAIL),
        ({"allow": False, "reasons": ["trust is not valid"]}, PolicyStatus.FAIL),
    ],
)
def test_opa_boolean_and_structured_results(
    passport: PrivacyPassport,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    value: object,
    expected: PolicyStatus,
) -> None:
    policy = tmp_path / "release.rego"
    policy.write_text("package privacyaware\n", encoding="utf-8")
    payload = {"result": [{"expressions": [{"value": value}]}]}

    def completed(*args: object, **kwargs: object) -> subprocess.CompletedProcess[bytes]:
        return subprocess.CompletedProcess(
            args=[], returncode=0, stdout=json.dumps(payload).encode()
        )

    monkeypatch.setattr(subprocess, "run", completed)
    decision = evaluate_opa(context=_context(passport), policy_path=policy, now=NOW)
    assert decision.status == expected


def test_opa_undefined_and_malformed_are_distinct(
    passport: PrivacyPassport,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    policy = tmp_path / "release.rego"
    policy.write_text("package privacyaware\n", encoding="utf-8")

    def undefined(*args: object, **kwargs: object) -> subprocess.CompletedProcess[bytes]:
        return subprocess.CompletedProcess(args=[], returncode=0, stdout=b'{"result": []}')

    monkeypatch.setattr(subprocess, "run", undefined)
    assert (
        evaluate_opa(context=_context(passport), policy_path=policy, now=NOW).status
        == PolicyStatus.INDETERMINATE
    )

    def malformed(*args: object, **kwargs: object) -> subprocess.CompletedProcess[bytes]:
        return subprocess.CompletedProcess(args=[], returncode=0, stdout=b"not-json")

    monkeypatch.setattr(subprocess, "run", malformed)
    assert (
        evaluate_opa(context=_context(passport), policy_path=policy, now=NOW).status
        == PolicyStatus.ERROR
    )


def test_opa_unavailable_is_error(passport: PrivacyPassport, tmp_path: Path) -> None:
    policy = tmp_path / "release.rego"
    policy.write_text("package privacyaware\n", encoding="utf-8")
    decision = evaluate_opa(
        context=_context(passport),
        policy_path=policy,
        executable="definitely-not-an-opa-executable",
        now=NOW,
    )
    assert decision.status == PolicyStatus.ERROR
    assert "unavailable" in decision.reasons[0]


def test_opa_cannot_override_invalid_mandatory_verification(
    passport: PrivacyPassport,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    policy = tmp_path / "allow-all.rego"
    policy.write_text('package privacyaware\nrelease := {"allow": true}\n', encoding="utf-8")
    context = _context(passport)
    dimensions = dict(context.verification_dimensions)
    dimensions["evidence_substantiation"] = CheckResult(
        status=CheckStatus.INVALID,
        summary="Controlled invalid evidence",
        reason_codes=["MISSING_ASSESSMENT_MEASUREMENTS"],
    )
    context = context.model_copy(update={"verification_dimensions": dimensions})

    def should_not_run(*args: object, **kwargs: object) -> subprocess.CompletedProcess[bytes]:
        raise AssertionError("OPA must not run after mandatory verification fails")

    monkeypatch.setattr(subprocess, "run", should_not_run)
    decision = evaluate_opa(context=context, policy_path=policy, now=NOW)

    assert decision.status == PolicyStatus.FAIL
    assert "evidence_substantiation" in decision.reasons[0]


def test_opa_process_failure_and_unsupported_value_are_errors(
    passport: PrivacyPassport,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    policy = tmp_path / "release.rego"
    policy.write_text("package privacyaware\n", encoding="utf-8")

    def failed(*args: object, **kwargs: object) -> subprocess.CompletedProcess[bytes]:
        return subprocess.CompletedProcess(args=[], returncode=2, stdout=b"", stderr=b"rego error")

    monkeypatch.setattr(subprocess, "run", failed)
    failed_decision = evaluate_opa(context=_context(passport), policy_path=policy, now=NOW)
    assert failed_decision.status == PolicyStatus.ERROR
    assert "rego error" in failed_decision.reasons[0]

    payload = {"result": [{"expressions": [{"value": "allow"}]}]}

    def unsupported(*args: object, **kwargs: object) -> subprocess.CompletedProcess[bytes]:
        return subprocess.CompletedProcess(
            args=[], returncode=0, stdout=json.dumps(payload).encode(), stderr=b""
        )

    monkeypatch.setattr(subprocess, "run", unsupported)
    unsupported_decision = evaluate_opa(context=_context(passport), policy_path=policy, now=NOW)
    assert unsupported_decision.status == PolicyStatus.ERROR
    assert "must return" in unsupported_decision.reasons[0]


def test_opa_timeout_is_error(
    passport: PrivacyPassport,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    policy = tmp_path / "release.rego"
    policy.write_text("package privacyaware\n", encoding="utf-8")

    def timeout(*args: object, **kwargs: object) -> subprocess.CompletedProcess[bytes]:
        raise subprocess.TimeoutExpired(cmd="opa", timeout=10)

    monkeypatch.setattr(subprocess, "run", timeout)
    decision = evaluate_opa(context=_context(passport), policy_path=policy, now=NOW)
    assert decision.status == PolicyStatus.ERROR
    assert "timeout" in decision.reasons[0]
