# ADR 0001: Separate evidence dimensions

- Status: accepted
- Date: 2026-12-14

## Decision

Formal privacy claims, empirical attack results, diagnostic observations, governance
declarations, integrity results, signature validity, issuer trust, freshness, and policy
acceptance are separate typed dimensions. No aggregate “privacy score” exists in the core.

## Consequences

Consumers receive more verbose results, but cannot accidentally treat a valid signature or a
high similarity score as an anonymity finding. Missing evidence is explicit and policy rules
must state how it is handled.
