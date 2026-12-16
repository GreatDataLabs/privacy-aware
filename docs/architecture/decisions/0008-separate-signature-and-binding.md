# ADR 0008: Separate signature authenticity from attestation applicability

- Status: accepted
- Date: 2026-12-15

## Context

The original verifier reported one `signature_validity` status only when a DSSE signature was both
cryptographically valid and bound to the current passport. That conflated two questions and made it
hard to explain an authentic signature over content that no longer applied to the supplied asset.

## Decision

`signature_validity` answers only whether an embedded key authenticates a DSSE payload.
`attestation_binding` answers whether that authentic payload names the current passport digest,
subjects, issuer metadata, role, claim types, scope, and time fields. `asset_integrity` independently
compares the supplied artifact to the passport. `assessment_applicability` becomes invalid when an
otherwise signed assertion is presented with a mismatched asset or current-content binding.

Consumer trust and authorization continue to require both a valid signature and valid binding.
Stable reason codes identify digest mismatch, signature failure, binding failure, and applicability
failure without deriving one status from another.

## Consequences

A changed local asset can produce `asset_integrity=INVALID`, `signature_validity=VALID`,
`attestation_binding=VALID`, and `assessment_applicability=INVALID`. Changing signed passport content
can produce `signature_validity=VALID` and `attestation_binding=INVALID`. Corrupting signature bytes
produces `signature_validity=INVALID` and leaves binding not checked. Policies can require each
dimension independently.
