from __future__ import annotations

from pathlib import Path

from benchmarks.performance.runner import run_benchmarks


def test_cpu_performance_workloads_are_reproducible_and_bounded(tmp_path: Path) -> None:
    payload = run_benchmarks(
        tmp_path / "performance.json",
        rows=1_000,
        directory_files=20,
        repetitions=1,
    )

    assert payload["parameters"] == {
        "rows": 1_000,
        "directory_files": 20,
        "repetitions": 1,
    }
    for result in payload["workloads"].values():
        assert 0 <= result["median_seconds"] < 10
        assert 0 < result["peak_traced_memory_bytes"] < 256 * 1024 * 1024
