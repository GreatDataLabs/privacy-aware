# Evidence adapter development

Adapters translate existing tool output into Open Privacy Evidence records. They must not strengthen,
reinterpret, or silently fill scientific claims.

## Contract

The current plugin entry point is `privacy_aware.evidence_adapters`. An adapter exposes a `name` and
`import_file(path) -> EvidenceRecord`. Internally, implementations should keep collection,
normalization, and validation conceptually separate so remote collection can later require explicit
authorization.

Every adapter should preserve:

- evaluator name and version;
- observed time and exact assessment scope;
- configuration needed for interpretation;
- threat model and adversary assumptions for empirical evidence;
- sample sizes, baselines, controls, and uncertainty where applicable;
- explicit limitations and unsupported conclusions;
- a digest of the source evidence artifact;
- evidence category, state, and visibility.

## Safety requirements

- Parse data; never execute report content.
- Reject duplicate JSON keys through the core loader.
- Do not fetch remote references automatically.
- Do not copy raw production rows, secrets, credentials, or identifying examples.
- Use `INCONCLUSIVE`, `UNSUPPORTED`, or `UNKNOWN_APPLICABILITY` instead of inventing a result.
- Keep optional SDKs out of the lightweight core dependency set.

See the Generic, Anonymeter, and Presidio implementations in `src/privacy_aware/adapters/` and add
positive, negative, semantic, and sensitive-data regression tests for every new adapter.
