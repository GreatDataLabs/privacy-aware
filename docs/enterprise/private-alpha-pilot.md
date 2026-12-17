# Private-alpha pilot guide

This guide is for an invited enterprise pilot using artificial, public, or formally approved test
data. PrivacyAware 0.1 alpha is evidence and release-control infrastructure. It is not a privacy
certification, legal determination, identity authority, or guarantee that an asset is safe.

## Pilot owners

Assign named owners before exchanging an artifact:

| Responsibility | Suggested owner |
|---|---|
| Asset version and producer evidence | Data product owner |
| Issuer enrollment and authorization | Consumer security or key management |
| Privacy policy and evidence sufficiency | Privacy engineering |
| Release enforcement and retained logs | Platform engineering |
| Final risk acceptance | Accountable governance owner |

The producer must not supply the consumer's trust policy. The consumer independently pins keys,
roles, claim types, scopes, revocation freshness, and release policy.

## Minimum pilot path

1. Install the exact candidate in an isolated Python 3.10 through 3.13 environment and run
   `privacy-aware doctor`.
2. Register an existing local asset with `privacy-aware asset register`, or import an exported Delta
   descriptor with `privacy-aware asset import-databricks`.
3. Create a context-bound passport, attach privacy-safe evidence, and sign it with a managed
   Ed25519 key. Do not put raw sensitive rows, detected values, access tokens, or private keys in the
   passport or evidence report.
4. Enroll the issuer from the consumer environment. Prefer explicit out-of-band key verification.
   If the pilot deliberately uses TOFU, record that limitation and require exact key continuity.
5. Run `privacy-aware verify` and retain every dimension, reason code, input digest, and timestamp.
6. Evaluate a native policy with `privacy-aware gate evaluate`. Optionally export the versioned
   assurance context and evaluate the included Rego contract with an independently installed OPA.
7. Immediately before release, use `privacy-aware gate enforce` with all current inputs. Stored-only
   decisions require externally authenticated storage and an explicit trust assertion.

## Evidence to retain

Retain the exact candidate commit and package hash, dependency/SBOM results, asset and evidence
digests, issuer enrollment event, trust policy, release policy, verification result, decision,
enforcement result, CI run, exceptions, and named approver. Keep secrets and sensitive data in their
system of record, not in repository artifacts.

## Fail-closed conditions

Do not release when any required dimension is invalid, missing, indeterminate, not checked, or in
error. Also stop for an unexpected signer key, stale revocation metadata, changed asset or evidence,
expired decision, context mismatch, unavailable OPA when OPA is mandatory, or an unqueried platform
snapshot when live platform integrity is mandatory.

## Pilot exit criteria

A pilot is complete only when another team can reproduce the decision from retained safe artifacts,
all exceptions have accountable owners and expiry dates, and limitations are reflected in claims and
policy. Production or public-release promotion additionally requires independent privacy-science,
application-security, cryptographic, and adopter reviews; professional identity clearance; the
documented coverage gate; and resolution or removal of audit-vulnerable optional dependencies.
