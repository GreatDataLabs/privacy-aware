"""Runnable Great-Generator producer-to-consumer assurance demonstration."""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path
from tempfile import TemporaryDirectory

from privacy_aware import evaluate_release, verify
from privacy_aware.integrations.great_generator import (
    GreatGeneratorPrivacyConfig,
    SigningConfig,
    generate_from_schema_with_passport,
)
from privacy_aware.jsonutil import write_json
from privacy_aware.models import TrustedIssuer, TrustedKey, TrustStore
from privacy_aware.signing import generate_keypair


def main() -> None:
    with TemporaryDirectory(prefix="privacy-aware-demo-") as temporary:
        root = Path(temporary)
        private_key = root / "producer-private.pem"
        public_key = root / "producer-public.pem"
        key_id = generate_keypair(private_key, public_key)
        now = datetime.now(timezone.utc)
        result = generate_from_schema_with_passport(
            "customer_id int, email string, balance double",
            rows=25,
            seed=42,
            privacy_config=GreatGeneratorPrivacyConfig(
                output_dir=root / "release",
                dataset_name="artificial-customers",
                dataset_version="demo-1",
                purpose="software_testing",
                destination="nonproduction",
                consumer_class="engineering",
                issuer_id="demo-producer",
                source_data_classification="restricted",
                generated_at=now,
                signing=SigningConfig(
                    private_key_path=private_key,
                    issuer_id="demo-producer",
                ),
            ),
        )
        trust = TrustStore(
            revocation_checked_at=now,
            revocation_max_age_days=1,
            issuers=[
                TrustedIssuer(
                    issuer_id="demo-producer",
                    keys=[
                        TrustedKey(
                            key_id=key_id,
                            public_key_pem=public_key.read_text(encoding="ascii"),
                        )
                    ],
                )
            ],
        )
        trust_path = root / "trust-store.json"
        write_json(trust_path, trust.model_dump(mode="json"))
        policy = Path(__file__).parent / "ci_gate" / "nonproduction-release.yaml"

        verification = verify(
            passport=result.passport_path,
            asset=result.dataset_path,
            trust_store=trust_path,
        )
        allowed = evaluate_release(
            passport=result.passport_path,
            policy=policy,
            purpose="software_testing",
            destination="nonproduction",
            consumer_class="engineering",
            verification=verification,
        )
        allowed.require_pass()
        print(f"valid release: {allowed.status.value}")

        next(result.dataset_path.rglob("*.csv")).write_text(
            "customer_id,email,balance\n999,tampered@example.test,0\n",
            encoding="utf-8",
        )
        tampered_verification = verify(
            passport=result.passport_path,
            asset=result.dataset_path,
            trust_store=trust_path,
        )
        blocked = evaluate_release(
            passport=result.passport_path,
            policy=policy,
            purpose="software_testing",
            destination="nonproduction",
            consumer_class="engineering",
            verification=tampered_verification,
        )
        print(f"tampered asset: {tampered_verification.asset_integrity.status.value}")
        print(f"tampered release: {blocked.status.value}")


if __name__ == "__main__":
    main()
