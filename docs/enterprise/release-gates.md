# Enterprise privacy release gate

The implemented reference workflow controls one artificial production-to-nonproduction release. A
producer creates data/evidence/passport/signature; a separate consumer verifies those artifacts and
applies its own policy; CI performs the actual enforcement.

The executable workflow is `.github/workflows/privacy-release-gate.yml`. It requires no enterprise
credentials and has three jobs:

1. `failure-modes` executes success, asset-tampering, evidence-expiry, new-purpose, and
   missing-evidence cases;
2. `privacy-gate` produces artificial Great-Generator data and a consumer decision; and
3. `protected-release` runs only after both jobs pass and rechecks current inputs immediately before
   copying the artifact.

## Bound decision

Every evaluated decision records and hashes:

- the exact canonical passport content;
- asset ID, version, and exact artifact/directory digest;
- purpose, destination, consumer ID/class;
- policy ID, schema version, and canonical policy digest;
- canonical evidence-manifest digest;
- consumer trust-store digest, when supplied;
- evaluation timestamp and explicit expiration; and
- a canonical request digest plus full decision binding digest.

Changing the passport, asset, evidence, context, policy, or trust configuration changes the request
digest. A supplied verification result must also bind the exact current passport; verification from
another or subsequently modified passport is rejected.
`privacy-aware gate enforce` rejects non-PASS, expired, or incompletely bound decisions. When current
inputs are supplied, it re-verifies and requires the current request digest to match the stored one,
closing the demonstrated time-of-check/time-of-use gap.

```bash
privacy-aware gate enforce gate-artifacts/decision.json \
  --passport gate-artifacts/artificial-customers.privacy-passport.json \
  --policy examples/ci_gate/nonproduction-release.yaml \
  --asset gate-artifacts/artificial-customers \
  --trust-store gate-artifacts/consumer-trust-store.json \
  --purpose software_testing \
  --destination nonproduction \
  --consumer-class engineering
```

The example policy requires valid asset and evidence digests, signature authenticity, current
attestation binding, trusted and authorized issuer, complete/current/applicable evidence, current
revocation data, a matching release context, and provenance evidence. `FAIL`, `INDETERMINATE`, and
`ERROR` all prevent the protected job.

## Reproduce locally

```bash
python -m pip install -e ".[great-generator]"
python examples/ci_gate/produce.py --output gate-artifacts
python examples/ci_gate/enroll.py \
  --metadata gate-artifacts/producer-metadata.json \
  --output gate-artifacts/consumer-trust-store.json \
  --expected-issuer ci-artificial-data-producer
python examples/ci_gate/consume.py \
  --metadata gate-artifacts/producer-metadata.json \
  --policy examples/ci_gate/nonproduction-release.yaml \
  --output gate-artifacts
privacy-aware gate enforce gate-artifacts/decision.json \
  --passport gate-artifacts/artificial-customers.privacy-passport.json \
  --asset gate-artifacts/artificial-customers \
  --policy examples/ci_gate/nonproduction-release.yaml \
  --trust-store gate-artifacts/consumer-trust-store.json \
  --purpose software_testing --destination nonproduction \
  --consumer-class engineering --json
```

The producer creates an ephemeral test key under the output directory. The separate enrollment step
constructs the consumer-owned trust policy after checking the expected issuer and public-key ID.
This is test key enrollment, not production identity proof. The GitHub Actions artifact upload
excludes the private key. Production adopters must use an authenticated out-of-band enrollment
process, their own secret manager, immutable dataset locations, protected policies/trust stores,
short decision validity, and platform-native deployment controls.

PrivacyAware emits an assurance decision; it does not grant catalog access, publish a table, or
replace CI/CD authorization. The binding digest is an audit/comparison checksum rather than a signed
authorization token. Treat decision files as untrusted unless the enforcement point protects them or
performs the full current-input recheck shown above. The protected step is the enforcement
demonstration.
