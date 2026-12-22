"""Dependency-free Markdown and HTML report export."""

from __future__ import annotations

import html
from pathlib import Path

from .errors import ValidationError
from .models import PassportDocument, PolicyDecision, VerificationResult


def _status_table(verification: VerificationResult | None) -> list[tuple[str, str, str]]:
    if verification is None:
        return []
    fields = [
        ("Specification", verification.spec_validity),
        ("Asset integrity", verification.asset_integrity),
        ("Evidence artifact", verification.evidence_integrity),
        ("Signature", verification.signature_validity),
        ("Attestation binding", verification.attestation_binding),
        ("Issuer identity", verification.issuer_identity),
        ("Issuer trust", verification.issuer_trust),
        ("Issuer authorization", verification.issuer_authorization),
        ("Revocation", verification.revocation_status),
        ("Evidence completeness", verification.evidence_completeness),
        ("Evidence substantiation", verification.evidence_substantiation),
        ("Evidence freshness", verification.evidence_freshness),
        ("Assessment applicability", verification.assessment_applicability),
        ("Claim consistency", verification.claim_consistency),
        ("Scientific review", verification.scientific_review_status),
    ]
    return [(label, result.status.value, result.summary) for label, result in fields]


def render_markdown(
    document: PassportDocument,
    *,
    verification: VerificationResult | None = None,
    decision: PolicyDecision | None = None,
) -> str:
    lines = [
        f"# Privacy report: {document.asset.name}",
        "",
        "> This report communicates evidence. It is not a certification of anonymity, legal",
        "> compliance, or mathematical correctness.",
        "> PASS means verified, applicable evidence satisfied the defined consumer policy for",
        "> this asset and release context. It is not a universal privacy or safety claim.",
        "",
        "## Asset and release context",
        "",
        f"- Passport: `{document.id}`",
        f"- Asset: `{document.asset.id}`",
        f"- Version: `{document.asset.version}`",
        f"- Type: `{document.asset.asset_type.value}`",
        f"- Format: `{document.asset.artifact_format}`",
        f"- Purpose: {document.context.purpose}",
        f"- Destination: {document.context.destination}",
        "",
        "## Evidence",
        "",
    ]
    if document.generation is not None:
        lines[12:12] = [
            f"- Generation method: `{document.generation.method.value}`",
            f"- Generator: `{document.generation.generator.name} {document.generation.generator.version}`",
        ]
    if not document.evidence:
        lines.append("No privacy evidence has been attached.")
    for item in document.evidence:
        lines.extend(
            [
                f"### {item.type}",
                "",
                f"- Kind: `{item.kind.value}`",
                f"- Category: `{item.category.value}`",
                f"- Status: `{item.status.value}`",
                f"- Evaluator: `{item.evaluator.name} {item.evaluator.version}`",
                f"- Scope: {item.scope}",
                f"- Observed: `{item.observed_at.isoformat()}`",
                "- Limitations:",
            ]
        )
        lines.extend(f"  - {limitation}" for limitation in item.limitations)
        lines.append("")
    status_rows = _status_table(verification)
    if status_rows:
        lines.extend(
            [
                "## Verification",
                "",
                "| Dimension | Status | Explanation |",
                "|---|---|---|",
            ]
        )
        lines.extend(
            f"| {label} | `{status}` | {summary} |" for label, status, summary in status_rows
        )
        lines.append("")
    if decision is not None:
        lines.extend(["## Policy decision", "", f"Overall: **{decision.status.value}**", ""])
        lines.extend(
            f"- `{item.rule}`: **{item.status.value}** - {item.message}"
            + (f" (reason codes: `{', '.join(item.reason_codes)}`)" if item.reason_codes else "")
            for item in decision.rules
        )
        lines.append("")
    lines.extend(
        [
            "## Interpretation boundaries",
            "",
            "- A valid signature authenticates signed bytes and a key; it does not prove every assertion.",
            "- Artifact integrity does not establish anonymity.",
            "- Empirical findings apply only to their declared threat model and configuration.",
            "- Consumer policy acceptance is contextual and is not a regulatory certification.",
            "",
        ]
    )
    return "\n".join(lines)


def render_html(
    document: PassportDocument,
    *,
    verification: VerificationResult | None = None,
    decision: PolicyDecision | None = None,
) -> str:
    rows = "".join(
        f"<tr><th>{html.escape(label)}</th><td>{html.escape(status)}</td>"
        f"<td>{html.escape(summary)}</td></tr>"
        for label, status, summary in _status_table(verification)
    )
    evidence = "".join(
        "<section><h3>"
        + html.escape(item.type)
        + "</h3><dl><dt>Kind</dt><dd>"
        + html.escape(item.kind.value)
        + "</dd><dt>Status</dt><dd>"
        + html.escape(item.status.value)
        + "</dd><dt>Scope</dt><dd>"
        + html.escape(item.scope)
        + "</dd></dl><h4>Limitations</h4><ul>"
        + "".join(f"<li>{html.escape(value)}</li>" for value in item.limitations)
        + "</ul></section>"
        for item in document.evidence
    )
    policy = ""
    if decision is not None:
        policy = (
            f"<h2>Policy decision: {html.escape(decision.status.value)}</h2><ul>"
            + "".join(
                f"<li><code>{html.escape(item.rule)}</code>: "
                f"<strong>{html.escape(item.status.value)}</strong> - {html.escape(item.message)}"
                + (
                    " (reason codes: <code>"
                    + html.escape(", ".join(item.reason_codes))
                    + "</code>)"
                    if item.reason_codes
                    else ""
                )
                + "</li>"
                for item in decision.rules
            )
            + "</ul>"
        )
    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width">
<title>Privacy report: {html.escape(document.asset.name)}</title>
<style>body{{font:16px/1.5 system-ui;max-width:960px;margin:2rem auto;padding:0 1rem;color:#17212b}}
table{{border-collapse:collapse;width:100%}}th,td{{border:1px solid #c9d1d9;padding:.5rem;text-align:left}}
.warning{{border-left:4px solid #b45309;background:#fff7ed;padding:1rem}}code{{overflow-wrap:anywhere}}</style></head>
<body><h1>Privacy report: {html.escape(document.asset.name)}</h1>
<p class="warning">This report communicates evidence. It is not a certification of anonymity,
legal compliance, or mathematical correctness. PASS means verified, applicable evidence satisfied
the defined consumer policy for this asset and release context; it is not a universal privacy or
safety claim.</p>
<h2>Asset and release context</h2><dl><dt>Passport</dt><dd><code>{html.escape(document.id)}</code></dd>
<dt>Asset version</dt><dd>{html.escape(document.asset.version)}</dd>
<dt>Asset type</dt><dd>{html.escape(document.asset.asset_type.value)}</dd>
<dt>Purpose</dt><dd>{html.escape(document.context.purpose)}</dd>
<dt>Destination</dt><dd>{html.escape(document.context.destination)}</dd></dl>
<h2>Evidence</h2>{evidence or "<p>No privacy evidence has been attached.</p>"}
{("<h2>Verification</h2><table><thead><tr><th>Dimension</th><th>Status</th><th>Explanation</th></tr></thead><tbody>" + rows + "</tbody></table>") if rows else ""}
{policy}<h2>Interpretation boundaries</h2><ul>
<li>A valid signature authenticates signed bytes and a key; it does not prove every assertion.</li>
<li>Artifact integrity does not establish anonymity.</li>
<li>Empirical findings apply only to their declared threat model and configuration.</li>
<li>Consumer policy acceptance is contextual, not a regulatory certification.</li></ul></body></html>"""


def export_report(
    document: PassportDocument,
    path: str | Path,
    *,
    format: str = "markdown",
    verification: VerificationResult | None = None,
    decision: PolicyDecision | None = None,
) -> None:
    selected = format.lower()
    if selected in {"markdown", "md"}:
        content = render_markdown(document, verification=verification, decision=decision)
    elif selected == "html":
        content = render_html(document, verification=verification, decision=decision)
    else:
        raise ValidationError("Report format must be markdown, md, or html")
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(content, encoding="utf-8", newline="\n")
