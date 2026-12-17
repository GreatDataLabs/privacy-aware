"""Independently verify producer artifacts and write a bound release decision."""

from __future__ import annotations

import argparse
from pathlib import Path

from privacy_aware import evaluate_release, verify
from privacy_aware.jsonutil import load_json, write_json
from privacy_aware.models import PolicyStatus


def consume(
    metadata_path: Path,
    policy_path: Path,
    output_dir: Path,
    *,
    trust_store_path: Path | None = None,
    purpose: str = "software_testing",
    destination: str = "nonproduction",
    consumer_class: str = "engineering",
) -> PolicyStatus:
    metadata = load_json(metadata_path)
    if not isinstance(metadata, dict):
        raise ValueError("Producer metadata must be a JSON object")
    consumer_trust = trust_store_path or output_dir / "consumer-trust-store.json"
    if not consumer_trust.is_file():
        raise ValueError("Consumer trust store is missing; run the explicit enrollment step")
    verification = verify(
        asset=str(metadata["dataset"]),
        passport=str(metadata["passport"]),
        trust_store=consumer_trust,
    )
    decision = evaluate_release(
        passport=str(metadata["passport"]),
        policy=policy_path,
        purpose=purpose,
        destination=destination,
        consumer_class=consumer_class,
        verification=verification,
    )
    output_dir.mkdir(parents=True, exist_ok=True)
    write_json(output_dir / "verification.json", verification.model_dump(mode="json"))
    write_json(output_dir / "decision.json", decision.model_dump(mode="json"))
    return decision.status


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--metadata", type=Path, required=True)
    parser.add_argument("--policy", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--trust-store", type=Path)
    parser.add_argument("--purpose", default="software_testing")
    parser.add_argument("--destination", default="nonproduction")
    parser.add_argument("--consumer-class", default="engineering")
    args = parser.parse_args()
    status = consume(
        args.metadata,
        args.policy,
        args.output,
        trust_store_path=args.trust_store,
        purpose=args.purpose,
        destination=args.destination,
        consumer_class=args.consumer_class,
    )
    if status != PolicyStatus.PASS:
        raise SystemExit(4)


if __name__ == "__main__":
    main()
