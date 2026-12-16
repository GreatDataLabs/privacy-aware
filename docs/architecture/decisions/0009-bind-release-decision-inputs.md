# ADR 0009: Bind release decisions to assurance inputs

- Status: accepted
- Date: 2026-12-15

## Decision

A release request records the exact canonical passport digest, asset identity/version/digest, use
context, policy ID/digest, evidence manifest digest, and consumer trust-store digest. A supplied
verification result must identify that same passport digest, ID, asset version, context, and evidence
manifest. A decision records the normalized request digest, evaluation time, expiration, and a
binding digest over those values.

Stored decision enforcement requires `PASS`, complete bindings, and an unexpired evaluation. The CI
integration re-verifies current inputs immediately before release and requires the new request digest
to equal the stored request digest.

## Consequences

Passport, artifact, evidence, policy, trust, or context changes require reevaluation. This prevents a
valid verification result from being replayed against a modified passport. The binding digest is an
audit and comparison identifier, not a standalone signed authorization token. The surrounding CI or
platform remains responsible for protecting decision records and enforcing the release.
