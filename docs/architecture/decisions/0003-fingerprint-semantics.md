# ADR 0003: Start with exact and manifest fingerprints

- Status: accepted
- Date: 2026-12-14

## Decision

MVP fingerprints are SHA-256 over exact file bytes or an RFC-8785-canonical directory manifest
containing normalized relative paths, sizes, and exact file digests. Schema fingerprints are
separate when available. Logical dataset fingerprints are not implemented.

## Consequences

Any byte-level serialization change is detected, even if table values remain logically equal.
The API states this limitation. A future logical algorithm requires its own versioned
canonicalization profile and must never replace exact artifact integrity.
