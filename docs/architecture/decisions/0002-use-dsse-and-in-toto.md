# ADR 0002: Use DSSE and in-toto statements

- Status: accepted
- Date: 2026-12-14

## Decision

Sign a versioned Open Privacy Evidence predicate in an in-toto Statement v1 carried by a DSSE envelope. Use
Ed25519 initially, RFC 8785 for passport/predicate digests, and the DSSE PAE algorithm for the
signed bytes. Use a local JSON trust store for MVP offline verification.

## Consequences

PrivacyAware reuses established envelope semantics and can add Sigstore verification later.
The local trust model does not provide transparency logs, public identity federation, or trusted
timestamps. Key rotation and revocation remain consumer configuration responsibilities.
