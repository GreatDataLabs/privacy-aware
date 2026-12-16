from __future__ import annotations

from pathlib import Path

from benchmarks.assurance_scenarios.runner import run_all


def test_controlled_assurance_suite_matches_documented_expectations(tmp_path: Path) -> None:
    payload = run_all(tmp_path / "results.json")
    metrics = payload["metrics"]

    assert metrics["scenario_count"] == 21
    assert metrics["controlled_threat_count"] == 20
    assert metrics["valid_control_count"] == 1
    assert metrics["passed_count"] == metrics["scenario_count"]
    assert metrics["controlled_threat_detection_rate"] == 1.0
    assert metrics["false_acceptance_rate"] == 0.0
    assert metrics["false_rejection_rate"] == 0.0
    assert metrics["verification_dimension_correctness"] == 1.0
