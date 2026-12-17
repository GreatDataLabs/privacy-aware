from __future__ import annotations

import json
from pathlib import Path

from typer.testing import CliRunner

from privacy_aware.cli.app import app

runner = CliRunner()


def test_cli_end_to_end(dataset_path: Path, anonymeter_report: Path, tmp_path: Path) -> None:
    passport_path = tmp_path / "passport.json"
    result = runner.invoke(
        app,
        [
            "init",
            "--dataset",
            str(dataset_path),
            "--dataset-name",
            "cli-dataset",
            "--generator",
            "cli-generator",
            "--generation-method",
            "schema_only",
            "--issuer-id",
            "cli-issuer",
            "--output",
            str(passport_path),
            "--json",
        ],
    )
    assert result.exit_code == 0, result.output
    assert json.loads(result.stdout)["status"] == "created"

    result = runner.invoke(app, ["validate", str(passport_path), "--json"])
    assert result.exit_code == 0, result.output
    result = runner.invoke(app, ["fingerprint", str(dataset_path), "--json"])
    assert result.exit_code == 0, result.output
    assert json.loads(result.stdout)["record_count"] == 2

    result = runner.invoke(
        app,
        [
            "evidence",
            "import",
            "--passport",
            str(passport_path),
            "--report",
            str(anonymeter_report),
            "--adapter",
            "anonymeter",
            "--json",
        ],
    )
    assert result.exit_code == 0, result.output

    private = tmp_path / "issuer.pem"
    public = tmp_path / "issuer.pub.pem"
    result = runner.invoke(
        app,
        [
            "key",
            "generate",
            "--private-key",
            str(private),
            "--public-key",
            str(public),
            "--json",
        ],
    )
    assert result.exit_code == 0, result.output
    result = runner.invoke(app, ["key", "identify", str(public), "--json"])
    assert result.exit_code == 0, result.output
    assert json.loads(result.stdout)["key_id"].startswith("sha256:")

    result = runner.invoke(
        app,
        [
            "passport",
            "sign",
            "--passport",
            str(passport_path),
            "--key",
            str(private),
            "--issuer-id",
            "cli-issuer",
            "--json",
        ],
    )
    assert result.exit_code == 0, result.output

    result = runner.invoke(
        app,
        [
            "verify",
            "--passport",
            str(passport_path),
            "--dataset",
            str(dataset_path),
            "--json",
        ],
    )
    assert result.exit_code == 0, result.output
    assert json.loads(result.stdout)["signature_validity"]["status"] == "VALID"

    policy_path = tmp_path / "policy.yaml"
    policy_path.write_text(
        """policy_version: "0.1"
integrity:
  require_valid_signature: true
  require_artifact_match: true
evidence:
  required_types: [anonymeter.singling_out]
""",
        encoding="utf-8",
    )
    result = runner.invoke(
        app,
        [
            "policy",
            "check",
            "--passport",
            str(passport_path),
            "--policy",
            str(policy_path),
            "--dataset",
            str(dataset_path),
            "--json",
        ],
    )
    assert result.exit_code == 0, result.output
    assert json.loads(result.stdout)["status"] == "PASS"

    report = tmp_path / "report.html"
    result = runner.invoke(
        app,
        [
            "report",
            "generate",
            "--passport",
            str(passport_path),
            "--output",
            str(report),
            "--format",
            "html",
        ],
    )
    assert result.exit_code == 0, result.output
    assert report.is_file()

    bundle = tmp_path / "dataset.ppass"
    result = runner.invoke(
        app,
        [
            "bundle",
            "create",
            "--passport",
            str(passport_path),
            "--evidence",
            str(anonymeter_report),
            "--output",
            str(bundle),
            "--json",
        ],
    )
    assert result.exit_code == 0, result.output
    result = runner.invoke(app, ["bundle", "verify", str(bundle), "--json"])
    assert result.exit_code == 0, result.output


def test_cli_version_and_fail_closed_policy(passport: object, tmp_path: Path) -> None:
    result = runner.invoke(app, ["--version"])
    assert result.exit_code == 0
    assert "0.1.0" in result.stdout

    passport_path = tmp_path / "passport.json"
    passport.save(passport_path)  # type: ignore[attr-defined]
    policy_path = tmp_path / "policy.json"
    policy_path.write_text(
        json.dumps({"policy_version": "0.1", "differential_privacy": {"required": True}}),
        encoding="utf-8",
    )
    result = runner.invoke(
        app,
        [
            "policy",
            "check",
            "--passport",
            str(passport_path),
            "--policy",
            str(policy_path),
            "--json",
        ],
    )
    assert result.exit_code == 4
    assert json.loads(result.stdout)["status"] == "INDETERMINATE"


def test_cli_reports_invalid_generation_method(dataset_path: Path, tmp_path: Path) -> None:
    result = runner.invoke(
        app,
        [
            "init",
            "--dataset",
            str(dataset_path),
            "--dataset-name",
            "bad",
            "--generation-method",
            "not-a-method",
            "--output",
            str(tmp_path / "unused.json"),
        ],
    )
    assert result.exit_code == 2
    assert "error:" in result.stderr


def test_enterprise_cli_surface(dataset_path: Path, tmp_path: Path) -> None:
    asset_path = tmp_path / "asset.json"
    passport_path = tmp_path / "passport.json"
    policy_path = tmp_path / "policy.json"
    policy_path.write_text(
        json.dumps(
            {
                "policy_version": "0.1",
                "policy_id": "internal-evaluation",
                "context": {
                    "purpose": "model evaluation",
                    "destination": "internal sandbox",
                },
            }
        ),
        encoding="utf-8",
    )
    registered = runner.invoke(
        app,
        [
            "asset",
            "register",
            "--file",
            str(dataset_path),
            "--name",
            "customer-analytics",
            "--version",
            "2026-12-15",
            "--type",
            "sensitive_production_dataset",
            "--output",
            str(asset_path),
            "--json",
        ],
    )
    assert registered.exit_code == 0, registered.output
    created = runner.invoke(
        app,
        [
            "passport",
            "create",
            "--asset",
            str(asset_path),
            "--purpose",
            "model evaluation",
            "--destination",
            "internal sandbox",
            "--output",
            str(passport_path),
            "--json",
        ],
    )
    assert created.exit_code == 0, created.output
    inspected = runner.invoke(app, ["passport", "inspect", str(passport_path)])
    assert inspected.exit_code == 0, inspected.output
    assert json.loads(inspected.stdout)["asset"]["name"] == "customer-analytics"
    validated = runner.invoke(app, ["policy", "validate", str(policy_path), "--json"])
    assert validated.exit_code == 0, validated.output
    decision = runner.invoke(
        app,
        [
            "gate",
            "evaluate",
            "--passport",
            str(passport_path),
            "--policy",
            str(policy_path),
            "--purpose",
            "model evaluation",
            "--destination",
            "internal sandbox",
            "--json",
        ],
    )
    assert decision.exit_code == 0, decision.output
    assert json.loads(decision.stdout)["status"] == "PASS"
    doctor = runner.invoke(app, ["doctor", "--json"])
    assert doctor.exit_code == 0, doctor.output
    assert "presidio" in json.loads(doctor.stdout)["built_in_adapters"]

    context_path = tmp_path / "assurance-context.json"
    context = runner.invoke(
        app,
        [
            "policy",
            "context",
            "--passport",
            str(passport_path),
            "--purpose",
            "model evaluation",
            "--destination",
            "internal sandbox",
            "--output",
            str(context_path),
            "--json",
        ],
    )
    assert context.exit_code == 0, context.output
    assert json.loads(context_path.read_text(encoding="utf-8"))["context_version"] == "0.1"


def test_consumer_trust_enrollment_cli(tmp_path: Path) -> None:
    private = tmp_path / "issuer.pem"
    public = tmp_path / "issuer.pub.pem"
    generated = runner.invoke(
        app,
        [
            "key",
            "generate",
            "--private-key",
            str(private),
            "--public-key",
            str(public),
            "--json",
        ],
    )
    assert generated.exit_code == 0, generated.output
    key_id = json.loads(generated.stdout)["key_id"]
    trust_store = tmp_path / "trust.json"
    audit_log = tmp_path / "trust.audit.json"
    enrolled = runner.invoke(
        app,
        [
            "trust",
            "enroll",
            "--public-key",
            str(public),
            "--issuer-id",
            "enterprise-review-board",
            "--trust-store",
            str(trust_store),
            "--audit-log",
            str(audit_log),
            "--mode",
            "explicit",
            "--actor",
            "consumer-security@example.test",
            "--source",
            "approved change SEC-104",
            "--authorized-role",
            "reviewer",
            "--authorized-claim-type",
            "privacy_review",
            "--authorized-scope",
            "entire_artifact",
            "--expected-key-id",
            key_id,
            "--json",
        ],
    )
    assert enrolled.exit_code == 0, enrolled.output
    assert json.loads(enrolled.stdout)["identity_assurance"] == "CONSUMER_ASSERTED_OUT_OF_BAND"
    assert trust_store.is_file()
    assert audit_log.is_file()
