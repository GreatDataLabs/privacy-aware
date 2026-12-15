# ADR 0006: Separate asset, context, claims, and evidence

Status: accepted for specification 0.1.

## Decision

Represent immutable asset identity, processing context, privacy claims, and supporting evidence as
separate typed objects. Bind every claim to an asset ID/version and evidence IDs. Bind a release
decision to a normalized request digest.

## Rationale

The same bytes may be acceptable for one purpose and unacceptable for another. Evidence can support
a scoped claim without supporting every possible conclusion. Combining these objects would invite
approval reuse and make applicability ambiguous.

## Consequences

Producers must supply more explicit metadata. Consumers can diagnose context mismatch independently
from asset tampering or missing evidence. Transformation-aware inheritance remains a later research
problem rather than an implicit assumption.
