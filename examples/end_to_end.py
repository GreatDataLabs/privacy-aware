"""Runnable producer-to-consumer example using only artificial data."""

from __future__ import annotations

import tempfile
from datetime import datetime, timezone
from pathlib import Path

from privacy_aware import PrivacyAsset, PrivacyPassport, evaluate_release, verify
from privacy_aware.jsonutil import write_json
from privacy_aware.signing import generate_keypair


def main() -> None:
    here = Path(__file__).resolve().parent
    with tempfile.TemporaryDirectory(prefix="privacy-aware-example-") as directory:
        work = Path(directory)
        private_key = work / "issuer-key.pem"
        public_key = work / "issuer-public.pem"
        key_id = generate_keypair(private_key, public_key)

        asset = PrivacyAsset.from_file(
            here / "artificial-customers.csv",
            name="artificial-customers",
            version="1.0.0",
            asset_type="synthetic_dataset",
        )
        passport = PrivacyPassport.create(
            asset=asset,
            purpose="model evaluation",
            destination="internal sandbox",
            generator="example-schema-generator",
            generation_method="schema_only",
            issuer_id="example-producer",
        )
        passport.add_evidence(here / "anonymeter-singling-out.json", adapter="anonymeter")
        passport.sign(private_key_path=private_key, issuer_id="example-producer")
        passport_path = work / "artificial-customers.passport.json"
        passport.save(passport_path)

        trust_store = work / "trusted-issuers.json"
        write_json(
            trust_store,
            {
                "trust_store_version": "0.1",
                "revocation_checked_at": datetime.now(timezone.utc).isoformat(),
                "revocation_max_age_days": 7,
                "issuers": [
                    {
                        "issuer_id": "example-producer",
                        "keys": [
                            {
                                "key_id": key_id,
                                "public_key_pem": public_key.read_text(encoding="ascii"),
                                "valid_from": None,
                                "valid_until": None,
                                "revoked": False,
                            }
                        ],
                        "authorized_roles": ["producer"],
                        "authorized_claim_types": ["*"],
                        "authorized_scopes": ["*"],
                    }
                ],
            },
        )

        verification = verify(
            asset=here / "artificial-customers.csv",
            passport=passport_path,
            trust_store=trust_store,
        )
        decision = evaluate_release(
            passport=passport_path,
            verification=verification,
            policy=here / "research-release-policy.yaml",
            purpose="model evaluation",
            destination="internal sandbox",
        )
        print(f"asset={verification.asset_integrity.status.value}")
        print(f"signature={verification.signature_validity.status.value}")
        print(f"trust={verification.issuer_trust.status.value}")
        print(f"policy={decision.status.value}")


if __name__ == "__main__":
    main()
