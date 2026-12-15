# Troubleshooting

## Asset fingerprint is invalid

Confirm the verifier received the exact assessed bytes or directory. Re-encoding CSV/JSON,
repartitioning, or rewriting Parquet changes the exact representation and requires a new binding.

## Signature is valid but trust is unchecked

Supply a consumer trust store. The public key embedded in the attestation is intentionally not a
trust anchor.

## Trust is valid but authorization is invalid

Check the trust entry's `authorized_roles`, `authorized_claim_types`, and `authorized_scopes` against
the signed predicate. Do not broaden them merely to make the gate pass.

## Revocation is indeterminate

Set `revocation_checked_at` and `revocation_max_age_days` only after refreshing the source used by
your organization. PrivacyAware does not fetch revocation data.

## Evidence artifact is unavailable

Relative evidence references resolve beside the saved passport. Copy the bound report there or
package it in a `.ppass` bundle; absolute paths and traversal are rejected.

## Parquet inspection is unavailable

Install the optional dependency with `python -m pip install "privacy-aware[parquet]"`.

## A release gate returns `INDETERMINATE`

Inspect rule-level messages. Common causes are missing verification input, missing evidence,
unreviewed evidence, stale revocation metadata, withheld fields, or unknown applicability.
