# Existing-dataset onboarding

PrivacyAware does not require a synthetic-data generator. An existing file or directory can be
onboarded by fingerprinting the exact artifact, creating a context-bound passport, attaching real
evidence, and letting a separate consumer verify it.

The commands below use the repository's public artificial customer CSV. Replace it with an immutable
snapshot in production; do not point a decision at a mutable catalog alias.

```bash
privacy-aware asset register \
  --file examples/artificial-customers.csv \
  --name artificial-customers \
  --version 2026-12-16 \
  --type structured_dataset \
  --output onboarding/asset.json

privacy-aware passport create \
  --asset onboarding/asset.json \
  --purpose software_testing \
  --destination nonproduction \
  --issuer-id enterprise-data-owner \
  --consumer-class engineering \
  --output onboarding/passport.json
```

Attach evidence only when its tool was actually executed for this dataset version. The optional
native Presidio command scans the existing CSV with built-in recognizers and writes aggregate-only
classification evidence:

```bash
python -m pip install "privacy-aware[presidio]"
privacy-aware evidence presidio-scan \
  --dataset examples/artificial-customers.csv \
  --scope "artificial customer release; all columns" \
  --output onboarding/presidio.json

privacy-aware evidence import \
  --passport onboarding/passport.json \
  --report onboarding/presidio.json \
  --adapter presidio
```

The asset owner signs with its managed key. The consumer must independently enroll the corresponding
public key and authorizations in its own trust store; a producer-supplied trust store is not a trust
decision.

```bash
privacy-aware passport sign \
  --passport onboarding/passport.json \
  --key producer-private.pem \
  --issuer-id enterprise-data-owner

privacy-aware gate evaluate \
  --passport onboarding/passport.json \
  --asset examples/artificial-customers.csv \
  --trust-store consumer-owned-trust-store.json \
  --policy examples/ci_gate/nonproduction-release.yaml \
  --purpose software_testing \
  --destination nonproduction \
  --consumer-class engineering \
  --json
```

Directory assets use the same commands. Their manifest binds every relative path, size, and SHA-256
digest; addition, deletion, rename, replacement, and symlink entries therefore change or invalidate
the verification result.
