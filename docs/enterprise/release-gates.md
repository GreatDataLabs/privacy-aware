# Enterprise release gates

A gate answers one narrow question: whether a named asset version may be released for a declared
purpose, destination, and consumer under one policy at one time. It does not certify the asset for
all uses.

## Producer workflow

```bash
privacy-aware asset register \
  --file examples/artificial-customers.csv \
  --name customer-analytics \
  --version 2026-12-15 \
  --type synthetic_dataset \
  --output asset.json

privacy-aware passport create \
  --asset asset.json \
  --purpose "model evaluation" \
  --destination "internal sandbox" \
  --consumer-class data-scientist \
  --issuer-id example-producer \
  --output passport.json

privacy-aware evidence import \
  --passport passport.json \
  --report examples/anonymeter-singling-out.json \
  --adapter anonymeter
```

Sign only after the evidence and claims are final. Adding or changing signed content invalidates the
old binding.

## Consumer policy

The example policy requires the same context, an exact fingerprint, disclosure-risk evidence, an
explicit empirical threat model, and no conflicting evidence. A production policy may also require
a valid signature, trusted and authorized issuer, current revocation source, or human review.

```bash
privacy-aware policy validate examples/research-release-policy.yaml
privacy-aware gate evaluate \
  --passport passport.json \
  --policy examples/research-release-policy.yaml \
  --purpose "model evaluation" \
  --destination "internal sandbox" \
  --asset examples/artificial-customers.csv \
  --json
```

The decision contains the normalized request and its SHA-256 digest. Archive the passport, policy,
trust store, verification result, decision, and evaluation time if the organization needs historical
reproduction.

## Enforcement integration

The CLI exits zero only for `PASS`. A CI or workflow stage can therefore block promotion:

```bash
privacy-aware gate evaluate ... --json > privacy-decision.json
```

Shell redirection is illustrative; use the host CI system's normal artifact and secret handling.
PrivacyAware makes the decision but does not itself grant catalog access, publish a table, or deploy
an AI pipeline.

## Negative scenarios

| Scenario | Expected result |
|---|---|
| Artifact bytes change | Asset integrity `INVALID`; gate fails when integrity is required |
| Evaluation approval reused for training | Request context rule `FAIL` |
| Required evidence absent | `INDETERMINATE` or `FAIL` according to policy behavior |
| Evidence marked conflicting/revoked/expired | Verification and configured policy fail |
| Correct signature from an unauthorized producer role | Trust may be `VALID`; authorization is `INVALID` |
| Revocation source is stale | Revocation is `INDETERMINATE`; fail-closed policy must deny |
| Evidence is withheld | Verifier reports unknown applicability; it never assumes the missing fields are safe |

## Operational cautions

- Protect policies and trust stores as security-sensitive configuration.
- Keep signing keys outside the passport and build logs.
- Do not put raw records, detected text, credentials, or sensitive catalog tags into evidence.
- Re-evaluate after transformation unless a claim-specific preservation rule has been justified.
- Route `INDETERMINATE` to human review; never silently coerce it to `PASS`.
