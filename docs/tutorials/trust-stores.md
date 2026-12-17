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

## Explicit enrollment

Explicit enrollment requires the key ID obtained through an independent authenticated channel. The
public-key file alone is not sufficient because a substituted file would otherwise define its own
expected identity.

```console
privacy-aware trust enroll \
  --public-key issuer-public.pem \
  --issuer-id enterprise-review-board \
  --trust-store consumer-trust.json \
  --audit-log consumer-trust.audit.json \
  --mode explicit \
  --expected-key-id sha256:<64-lowercase-hex-characters> \
  --actor consumer-security@example.com \
  --source "approved change SEC-104" \
  --authorized-role reviewer \
  --authorized-claim-type privacy_review \
  --authorized-scope entire_artifact
```

Every authorization list is required. Enrollment cannot silently broaden an existing issuer's
roles, claim types, or scopes. An observed key already assigned to another issuer is rejected.

## Trust on first use

TOFU is optional and must be acknowledged explicitly:

```console
privacy-aware trust enroll \
  --public-key issuer-public.pem \
  --issuer-id pilot-producer \
  --trust-store consumer-trust.json \
  --audit-log consumer-trust.audit.json \
  --mode tofu \
  --acknowledge-tofu-risk \
  --actor pilot-operator@example.com \
  --source "first controlled pilot exchange" \
  --authorized-role producer \
  --authorized-claim-type '*' \
  --authorized-scope entire_artifact
```

The audit event records `UNVERIFIED_TOFU`. Later observations must use the exact same key and
authorization. An unexpected key change fails without changing the trust store. Continuity proves
only that the same key was observed; it does not prove the legal identity or authority of its
controller. Rotation, revocation, and authorization changes remain reviewed trust-policy changes.

The audit sidecar has a validated hash chain, but it is not signed. An attacker who can rewrite the
whole file can recompute it. Protect the trust store and audit sidecar with consumer-owned access
controls and authenticated audit storage.
