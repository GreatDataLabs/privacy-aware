from __future__ import annotations

from pathlib import Path

from privacy_aware import PrivacyPassport
from privacy_aware.models import PolicyDecision, PolicyStatus
from privacy_aware.reports import render_html, render_markdown
from privacy_aware.verification import verify


def test_markdown_report_states_boundaries(passport: PrivacyPassport) -> None:
    report = render_markdown(passport.document)
    assert "not a certification" in report
    assert "PASS means verified, applicable evidence" in report
    assert "Artifact integrity does not establish anonymity" in report
    assert "\N{EM DASH}" not in report


def test_html_report_escapes_untrusted_text(passport: PrivacyPassport) -> None:
    passport.document.asset.name = "<script>alert(1)</script>"
    report = render_html(passport.document)
    assert "<script>" not in report
    assert "&lt;script&gt;" in report
    assert "PASS means verified, applicable evidence" in report
    assert "\N{EM DASH}" not in report


def test_export_report(passport: PrivacyPassport, tmp_path: Path) -> None:
    output = tmp_path / "report.html"
    passport.export_report(output, format="html")
    assert output.read_text(encoding="utf-8").startswith("<!doctype html>")


def test_reports_include_verification_and_policy(passport: PrivacyPassport) -> None:
    verification = verify(passport=passport.document)
    decision = PolicyDecision(
        status=PolicyStatus.INDETERMINATE,
        policy_version="0.1",
        reasons=["review required"],
        rules=[],
    )
    markdown = render_markdown(
        passport.document,
        verification=verification,
        decision=decision,
    )
    html = render_html(
        passport.document,
        verification=verification,
        decision=decision,
    )
    assert "## Verification" in markdown
    assert "Evidence substantiation" in markdown
    assert "Policy decision" in markdown
    assert "Policy decision: INDETERMINATE" in html
