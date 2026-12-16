"""Produce artificial data, evidence, passport, and ephemeral signing material."""

from __future__ import annotations

import argparse
import os
from datetime import datetime, timezone
from pathlib import Path

from privacy_aware.integrations.great_generator import (
    GreatGeneratorPrivacyConfig,
    SigningConfig,
    generate_from_schema_with_passport,
)
from privacy_aware.jsonutil import write_json
from privacy_aware.models import TrustedIssuer, TrustedKey, TrustStore
from privacy_aware.signing import generate_keypair


def produce(output_dir: Path) -> dict[str, str]:
    output_dir.mkdir(parents=True, exist_ok=True)
    key_dir = output_dir / ".ephemeral-keys"
    key_dir.mkdir(exist_ok=False)
    private_key = key_dir / "producer-private.pem"
    public_key = key_dir / "producer-public.pem"
    key_id = generate_keypair(private_key, public_key)
    now = datetime.now(timezone.utc)

    result = generate_from_schema_with_passport(
        "customer_id int, email string, account_balance double, segment string",
        rows=100,
        seed=20261215,
        privacy_config=GreatGeneratorPrivacyConfig(
            output_dir=output_dir,
            dataset_name="artificial-customers",
            dataset_version=f"ci-{os.environ.get('GITHUB_SHA', 'local')}",
            purpose="software_testing",
            destination="nonproduction",
            issuer_id="ci-artificial-data-producer",
            consumer_class="engineering",
            source_data_classification="restricted",
            generated_at=now,
            signing=SigningConfig(
                private_key_path=private_key,
                issuer_id="ci-artificial-data-producer",
                issuer_role="producer",
            ),
        ),
    )
    trust_store = TrustStore(
        revocation_checked_at=now,
        revocation_max_age_days=1,
        issuers=[
            TrustedIssuer(
                issuer_id="ci-artificial-data-producer",
                keys=[
                    TrustedKey(
                        key_id=key_id,
                        public_key_pem=public_key.read_text(encoding="ascii"),
                    )
                ],
                authorized_roles=["producer"],
                authorized_claim_types=["*"],
                authorized_scopes=["entire_artifact"],
            )
        ],
    )
    trust_store_path = output_dir / "consumer-trust-store.json"
    write_json(trust_store_path, trust_store.model_dump(mode="json"))
    metadata = {
        "dataset": str(result.dataset_path),
        "passport": str(result.passport_path),
        "generation_manifest": str(result.generation_manifest_path),
        "trust_store": str(trust_store_path),
    }
    write_json(output_dir / "producer-metadata.json", metadata)
    return metadata


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    produce(args.output)


if __name__ == "__main__":
    main()
