# ADR 0007: Trust is not issuer authorization

Status: accepted for specification 0.1.

## Decision

Verify signature validity, issuer trust, and issuer authorization as separate dimensions. A trust
entry may constrain issuer roles, claim types, and scopes. The embedded key alone is never trusted.

## Rationale

A known producer may be allowed to attest provenance but not independent review. A technically valid
signature from that producer must not be treated as authorized for every privacy claim.

## Consequences

Trust stores need lifecycle ownership and revocation freshness. Offline verification remains
possible, but it cannot establish a universal legal identity or authority.
