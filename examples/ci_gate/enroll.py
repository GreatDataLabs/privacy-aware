"""Consumer-controlled trust enrollment for the artificial CI producer."""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
from pathlib import Path

from privacy_aware.jsonutil import load_json, write_json
from privacy_aware.models import TrustedIssuer, TrustedKey, TrustStore
from privacy_aware.signing import key_id_for, load_public_key_pem


def enroll(metadata_path: Path, output: Path, *, expected_issuer: str) -> Path:
    metadata = load_json(metadata_path)
    if not isinstance(metadata, dict):
        raise ValueError("Producer metadata must be a JSON object")
    if metadata.get("issuer_id") != expected_issuer:
        raise ValueError("Producer issuer does not match the consumer's expected issuer")
    public_key_path = Path(str(metadata["public_key"]))
    public_key_pem = public_key_path.read_text(encoding="ascii")
    observed_key_id = key_id_for(load_public_key_pem(public_key_pem))
    if metadata.get("key_id") != observed_key_id:
        raise ValueError("Producer key identifier does not match the supplied public key")
    now = datetime.now(timezone.utc)
    trust_store = TrustStore(
        revocation_checked_at=now,
        revocation_max_age_days=1,
        issuers=[
            TrustedIssuer(
                issuer_id=expected_issuer,
                keys=[TrustedKey(key_id=observed_key_id, public_key_pem=public_key_pem)],
                authorized_roles=["producer"],
                authorized_claim_types=["*"],
                authorized_scopes=["entire_artifact"],
            )
        ],
    )
    write_json(output, trust_store.model_dump(mode="json"))
    return output


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--metadata", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--expected-issuer", required=True)
    args = parser.parse_args()
    enroll(args.metadata, args.output, expected_issuer=args.expected_issuer)


if __name__ == "__main__":
    main()
