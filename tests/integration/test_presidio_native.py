from __future__ import annotations

import json
from pathlib import Path

import pytest
from typer.testing import CliRunner

from privacy_aware.adapters.presidio import PresidioAdapter, run_presidio_scan
from privacy_aware.cli.app import app
from privacy_aware.errors import EvidenceError

runner = CliRunner()


def test_native_presidio_boundary_emits_aggregate_importable_evidence(tmp_path: Path) -> None:
    pytest.importorskip(
        "presidio_analyzer",
        reason="optional boundary is executed in CI's native-evidence job",
    )
    dataset = tmp_path / "public-artificial-customers.csv"
    dataset.write_text(
        "customer_id,contact,region\n"
        "1,alice@example.com,north\n"
        "2,+1-202-555-0198,south\n"
        "3,no-contact,east\n",
        encoding="utf-8",
    )
    report = run_presidio_scan(
        dataset=dataset,
        output=tmp_path / "presidio-evidence.json",
        scope="public artificial enterprise customer dataset; all fields",
    )
    text = report.read_text(encoding="utf-8")
    raw = json.loads(text)
    normalized = PresidioAdapter().import_file(report)

    assert raw["presidio_version"] == "2.2.366"
    assert raw["records_scanned"] == 3
    assert raw["entity_counts"]["EMAIL_ADDRESS"] == 1
    assert raw["entity_counts"]["PHONE_NUMBER"] >= 1
    assert normalized.type == "presidio.entity-detection-summary"
    assert "alice@example.com" not in text
    assert "202-555" not in text
    assert "contact" not in text


def test_native_presidio_contract_rejects_unsafe_inputs(tmp_path: Path) -> None:
    output = tmp_path / "report.json"
    output.write_text("{}", encoding="utf-8")
    csv_path = tmp_path / "input.csv"
    csv_path.write_text("id\n1\n", encoding="utf-8")

    with pytest.raises(EvidenceError, match="readable CSV"):
        run_presidio_scan(
            dataset=tmp_path / "missing.csv", output=tmp_path / "new.json", scope="all"
        )
    with pytest.raises(EvidenceError, match="Refusing to overwrite"):
        run_presidio_scan(dataset=csv_path, output=output, scope="all")
    with pytest.raises(EvidenceError, match="scope"):
        run_presidio_scan(dataset=csv_path, output=tmp_path / "new.json", scope="")
    with pytest.raises(EvidenceError, match="score_threshold"):
        run_presidio_scan(
            dataset=csv_path,
            output=tmp_path / "new.json",
            scope="all",
            score_threshold=2,
        )


def test_native_presidio_cli_executes_actual_boundary(tmp_path: Path) -> None:
    pytest.importorskip(
        "presidio_analyzer",
        reason="optional boundary is executed in CI's native-evidence job",
    )
    dataset = tmp_path / "customers.csv"
    output = tmp_path / "summary.json"
    dataset.write_text("id,email\n1,alice@example.com\n", encoding="utf-8")

    result = runner.invoke(
        app,
        [
            "evidence",
            "presidio-scan",
            "--dataset",
            str(dataset),
            "--scope",
            "controlled CLI fixture",
            "--output",
            str(output),
            "--json",
        ],
    )

    assert result.exit_code == 0, result.output
    assert output.is_file()
