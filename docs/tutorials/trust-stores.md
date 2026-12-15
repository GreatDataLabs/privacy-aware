# Offline trust stores

A trust store is controlled by the dataset consumer. Trust is not established by embedding a
public key in a passport; the embedded key permits cryptographic verification only. The consumer
must independently obtain and pin the issuer/key association.

```json
{
  "trust_store_version": "0.1",
  "revocation_checked_at": "2026-12-15T12:00:00Z",
  "revocation_max_age_days": 7,
  "issuers": [
    {
      "issuer_id": "example-evaluator",
      "keys": [
        {
          "key_id": "sha256:<64 lowercase hex characters>",
          "public_key_pem": "-----BEGIN PUBLIC KEY-----\n...\n-----END PUBLIC KEY-----\n",
          "valid_from": "2026-01-01T00:00:00Z",
          "valid_until": "2027-01-01T00:00:00Z",
          "revoked": false
        }
      ],
      "authorized_roles": ["producer", "independent_assessor"],
      "authorized_claim_types": ["disclosure-risk-reviewed"],
      "authorized_scopes": ["entire_artifact"]
    }
  ]
}
```

Use `privacy-aware key identify issuer-public.pem` to compute the key ID. A revoked key never
establishes trust. Trust and authorization are separate: a recognized key can still be unauthorized
for an attested role, claim type, or scope. The verifier checks the attestation issue time against
the key validity window and reports stale revocation metadata as indeterminate. It does not fetch
revocation or transparency data from a network.
