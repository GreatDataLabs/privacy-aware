# ADR 0004: Fail closed for mandatory release rules

- Status: accepted
- Date: 2026-12-14

## Decision

Policy evaluation returns `PASS`, `FAIL`, `INDETERMINATE`, or `ERROR`. A violated rule is
`FAIL`; missing information needed by a mandatory rule is `INDETERMINATE`; malformed policy or
runtime failure is `ERROR`. CLI release gates return non-zero for every result except `PASS`.

## Consequences

Absence is never success. Humans can distinguish rejected evidence from unavailable evidence
and operational errors while CI remains fail-closed.
