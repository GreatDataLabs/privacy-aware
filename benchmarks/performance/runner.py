"""Run deterministic CPU-only PrivacyAware performance workloads."""

from __future__ import annotations

import argparse
import json
import platform
import statistics
import tempfile
import time
import tracemalloc
from collections.abc import Callable
from pathlib import Path
from typing import Any

from privacy_aware import evaluate_policy, verify
from privacy_aware.asset import PrivacyAsset
from privacy_aware.fingerprints import inspect_asset
from privacy_aware.jsonutil import write_json
from privacy_aware.passport import PrivacyPassport


def _measure(operation: Callable[[], object], repetitions: int) -> dict[str, Any]:
    operation()
    samples: list[float] = []
    peak_bytes = 0
    for _ in range(repetitions):
        tracemalloc.start()
        started = time.perf_counter()
        operation()
        samples.append(time.perf_counter() - started)
        _, peak = tracemalloc.get_traced_memory()
        tracemalloc.stop()
        peak_bytes = max(peak_bytes, peak)
    return {
        "repetitions": repetitions,
        "median_seconds": statistics.median(samples),
        "min_seconds": min(samples),
        "max_seconds": max(samples),
        "peak_traced_memory_bytes": peak_bytes,
    }


def run_benchmarks(
    output: Path,
    *,
    rows: int = 10_000,
    directory_files: int = 100,
    repetitions: int = 3,
) -> dict[str, Any]:
    if rows < 1 or directory_files < 1 or repetitions < 1:
        raise ValueError("rows, directory_files, and repetitions must be positive")
    with tempfile.TemporaryDirectory(prefix="privacy-aware-performance-") as temporary:
        root = Path(temporary)
        dataset = root / "customers.csv"
        dataset.write_text(
            "customer_id,segment,balance\n"
            + "".join(f"{index},segment-{index % 8},{index % 1000}.00\n" for index in range(rows)),
            encoding="utf-8",
        )
        directory = root / "relational"
        directory.mkdir()
        for index in range(directory_files):
            (directory / f"part-{index:05d}.csv").write_text(
                f"id,value\n{index},controlled\n", encoding="utf-8"
            )

        registration = PrivacyAsset.from_file(
            dataset,
            name="performance-customers",
            version="1",
        )
        passport = PrivacyPassport.create(
            asset=registration,
            purpose="performance_testing",
            destination="local",
            issuer_id="benchmark",
        )
        passport_path = root / "passport.json"
        passport.save(passport_path)
        policy = {
            "policy_version": "0.1",
            "context": {"purpose": "performance_testing", "destination": "local"},
            "integrity": {"require_verified_asset": True},
            "decision": {"on_missing_evidence": "deny"},
        }

        def verification_and_policy() -> object:
            result = verify(passport=passport_path, asset=dataset)
            return evaluate_policy(passport=passport_path, policy=policy, verification=result)

        payload = {
            "suite": "PrivacyAware CPU performance workloads",
            "suite_version": "1.0",
            "environment": {
                "python": platform.python_version(),
                "implementation": platform.python_implementation(),
                "platform": platform.platform(),
            },
            "parameters": {
                "rows": rows,
                "directory_files": directory_files,
                "repetitions": repetitions,
            },
            "artifact_sizes": {
                "dataset_bytes": dataset.stat().st_size,
                "directory_bytes": sum(path.stat().st_size for path in directory.iterdir()),
                "passport_bytes": passport_path.stat().st_size,
            },
            "workloads": {
                "file_fingerprint": _measure(lambda: inspect_asset(dataset), repetitions),
                "directory_fingerprint": _measure(lambda: inspect_asset(directory), repetitions),
                "verify_and_policy": _measure(verification_and_policy, repetitions),
            },
            "interpretation": (
                "Local wall-clock and Python-traced memory measurements; not a cross-host SLA or "
                "scientific privacy result. Run on the target deployment hardware before sizing."
            ),
        }
        write_json(output, payload)
        return payload


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--rows", type=int, default=10_000)
    parser.add_argument("--directory-files", type=int, default=100)
    parser.add_argument("--repetitions", type=int, default=3)
    args = parser.parse_args()
    payload = run_benchmarks(
        args.output,
        rows=args.rows,
        directory_files=args.directory_files,
        repetitions=args.repetitions,
    )
    print(json.dumps(payload["workloads"], indent=2))


if __name__ == "__main__":
    main()
