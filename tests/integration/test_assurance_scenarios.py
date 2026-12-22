from __future__ import annotations

from pathlib import Path

from benchmarks.assurance_scenarios.runner import run_all


def test_controlled_assurance_suite_matches_documented_expectations(tmp_path: Path) -> None:
    payload = run_all(tmp_path / "results.json")
    metrics = payload["metrics"]

    assert metrics["scenario_count"] == 38
    assert metrics["controlled_threat_count"] == 35
    assert metrics["valid_control_count"] == 3
    assert metrics["passed_count"] == metrics["scenario_count"]
    assert metrics["controlled_threat_detection_rate"] == 1.0
    assert metrics["false_acceptance_rate"] == 0.0
    assert metrics["false_rejection_rate"] == 0.0
    assert metrics["verification_dimension_correctness"] == 1.0
    provenance = payload["provenance"]
    assert len(provenance["source"]["commit"]) == 40
    assert provenance["source"]["source_state_digest"].startswith("sha256:")
    assert provenance["suite_definition_digest"].startswith("sha256:")
    assert provenance["raw_results_digest"].startswith("sha256:")
    assert provenance["environment"]["great_generator_version"] == "0.1.8"
    assert provenance["execution_counts"] == {
        "collected": 38,
        "passed": 38,
        "failed": 0,
        "skipped": 0,
    }
