"""Fail-closed PrivacyAware consumer task for a Databricks Python job."""

from __future__ import annotations

import argparse
import json
from collections.abc import Sequence
from pathlib import Path

from privacy_aware import evaluate_release, verify
from privacy_aware.errors import PolicyError
from privacy_aware.models import PolicyDecision, PolicyStatus


def run_release_gate(
    *,
    passport: str | Path,
    asset: str | Path,
    policy: str | Path,
    trust_store: str | Path | None,
    purpose: str,
    destination: str,
    consumer_class: str | None = None,
) -> PolicyDecision:
    """Re-verify current inputs and return only an applicable context-bound decision."""

    verification = verify(
        passport=passport,
        asset=asset,
        trust_store=trust_store,
    )
    decision = evaluate_release(
        passport=passport,
        policy=policy,
        purpose=purpose,
        destination=destination,
        consumer_class=consumer_class,
        verification=verification,
    )
    if decision.status != PolicyStatus.PASS:
        raise PolicyError(
            f"Databricks release task blocked with {decision.status.value}: "
            + "; ".join(decision.reasons)
        )
    return decision


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Verify and enforce a PrivacyAware release from a Databricks job task."
    )
    parser.add_argument("--passport", required=True, type=Path)
    parser.add_argument("--asset", required=True, type=Path)
    parser.add_argument("--policy", required=True, type=Path)
    parser.add_argument("--trust-store", type=Path)
    parser.add_argument("--purpose", required=True)
    parser.add_argument("--destination", required=True)
    parser.add_argument("--consumer-class")
    args = parser.parse_args(argv)

    decision = run_release_gate(
        passport=args.passport,
        asset=args.asset,
        policy=args.policy,
        trust_store=args.trust_store,
        purpose=args.purpose,
        destination=args.destination,
        consumer_class=args.consumer_class,
    )
    print(json.dumps(decision.model_dump(mode="json"), indent=2, default=str))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
