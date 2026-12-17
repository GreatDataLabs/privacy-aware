from __future__ import annotations

import json
from pathlib import Path

import pytest

from privacy_aware.adapters.anonymeter import AnonymeterAdapter, run_singling_out_evaluation
from privacy_aware.errors import EvidenceError


def test_native_anonymeter_boundary_emits_aggregate_importable_evidence(
    tmp_path: Path,
) -> None:
    pytest.importorskip(
        "anonymeter",
        reason="optional boundary is executed in CI's Python 3.12 native-evidence job",
    )
    pd = pytest.importorskip("pandas")
    original = pd.DataFrame(
        {
            "customer_age": list(range(20, 60)),
            "region": ["north", "south", "east", "west"] * 10,
            "account_band": ["low", "medium", "high", "medium"] * 10,
        }
    )
    synthetic = original.sample(frac=1, random_state=7).reset_index(drop=True)
    control = original.sample(frac=1, random_state=11).reset_index(drop=True)
    paths = [tmp_path / name for name in ("original.csv", "synthetic.csv", "control.csv")]
    for frame, path in zip((original, synthetic, control), paths, strict=True):
        frame.to_csv(path, index=False)

    report = run_singling_out_evaluation(
        original=paths[0],
        synthetic=paths[1],
        control=paths[2],
        output=tmp_path / "anonymeter-evidence.json",
        scope="artificial enterprise customer table; all columns",
        n_attacks=5,
        n_cols=2,
        mode="univariate",
        seed=17,
        max_attempts=100,
    )
    raw = json.loads(report.read_text(encoding="utf-8"))
    normalized = AnonymeterAdapter().import_file(report)

    assert raw["anonymeter_version"] == "1.1.0"
    assert 0 <= raw["risk"]["value"] <= 1
    assert raw["native_result"]["successful_main_attacks"] >= 0
    assert normalized.type == "anonymeter.singling_out"
    assert "customer_age" not in report.read_text(encoding="utf-8")
    assert "north" not in report.read_text(encoding="utf-8")


def test_native_anonymeter_boundary_refuses_report_overwrite(tmp_path: Path) -> None:
    output = tmp_path / "evidence.json"
    output.write_text("{}", encoding="utf-8")

    with pytest.raises(EvidenceError, match="Refusing to overwrite"):
        run_singling_out_evaluation(
            original=tmp_path / "missing-original.csv",
            synthetic=tmp_path / "missing-synthetic.csv",
            control=tmp_path / "missing-control.csv",
            output=output,
            scope="controlled fixture",
        )


def test_native_anonymeter_contract_rejects_invalid_configuration(tmp_path: Path) -> None:
    inputs = {
        "original": tmp_path / "original.csv",
        "synthetic": tmp_path / "synthetic.csv",
        "control": tmp_path / "control.csv",
        "output": tmp_path / "evidence.json",
        "scope": "controlled fixture",
    }

    with pytest.raises(EvidenceError, match="must be positive"):
        run_singling_out_evaluation(**inputs, n_attacks=0)
    with pytest.raises(EvidenceError, match="mode"):
        run_singling_out_evaluation(**inputs, mode="unsupported")
    with pytest.raises(EvidenceError, match="confidence_level"):
        run_singling_out_evaluation(**inputs, confidence_level=1.0)
