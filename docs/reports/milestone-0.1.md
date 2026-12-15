# Milestone report: PrivacyAware Phase 1–2 alpha

Date: 2026-12-15. Version: `0.1.0a1`.

## Scope completed

This milestone implements the Open Privacy Evidence Specification 0.1 reference models, local asset
registration, context and claims, evidence adapters, PrivacyPassport, DSSE/Ed25519 signatures, local
trust and issuer authorization, dimensioned verification, deterministic policies, a release gate,
reports, and defensive `.ppass` bundles.

The core is enterprise-data and AI oriented. Synthetic data remains an implemented use case but is
not the exclusive model.

## Implemented adapters

- Generic normalized JSON evidence.
- Anonymeter singling-out, linkability, or inference export.
- Aggregate Microsoft Presidio Analyzer summary with sensitive-field and configuration allowlists.

No Databricks, Great-Generator, OpenDP, SmartNoise, Snowflake, Purview, DataHub, or OpenMetadata
adapter is claimed in this milestone.

## Review pass 1 — Technical architecture

The review retained a modular monolith, language-independent JSON Schemas, strict Pydantic models,
offline core, plugin entry point, and decision/enforcement separation. Asset identity, processing
context, claims, and evidence were separated and version-bound. No microservices or central service
were introduced.

## Review pass 2 — Privacy science

Evidence categories and states remain independent. Classification and access evidence cannot become
anonymity or DP claims. Empirical evidence requires threat model and adversary assumptions. Formal
DP metadata remains documentation rather than proof. The review fixed an unsafe interpretation in
which the string “not independently reviewed” could have been counted as review; accepted review
states are now conservative. Unknown claim applicability conditions produce `INDETERMINATE`.

## Review pass 3 — Security

The review covered substitution, tampering, issuer trust/authority, replay, stale revocation,
conflicts, metadata leakage, unsafe parsing/plugins, archives, and policy bypass. It added binding
checks between signed predicate timestamps and wrapper timestamps and made revoked signing keys
explicit in the revocation dimension. Presidio configuration was narrowed to aggregate allowlisted
fields. Remaining risks are documented in the threat model.

## Review pass 4 — Enterprise adoption

The CLI now exposes `asset register`, `passport create/inspect/sign`, `verify`, `policy validate`,
`gate evaluate`, `report generate`, and `doctor`. A complete artificial producer-to-consumer example
passes locally. The project still lacks authenticated platform connectors, notebooks, pilot results,
and operational trust-store tooling.

## Review pass 5 — Research and differentiation

The research baseline maps NIST, attestation, provenance, policy, lineage, vocabulary, privacy-tool,
and platform prior art. The supportable differentiation is the narrow composition of portable,
version- and context-bound privacy evidence with explicit anti-false-assurance semantics. No novelty,
market-demand, certification, standards recognition, or NIST endorsement is claimed.

## Executed validation

Commands were run in this workspace on Python 3.13.13:

| Check | Result |
|---|---|
| `ruff check src tests examples` | passed |
| `ruff format` followed by clean source formatting | passed |
| `mypy src` strict mode | passed; 22 source files |
| `pytest --cov=privacy_aware` | passed; 101 tests |
| Branch-aware coverage gate | passed; 85.79% |
| `mkdocs build --strict` | passed |
| `python -m build` | built wheel and source distribution |
| `twine check` | both distributions passed |
| Clean wheel installation | passed in a disposable Python 3.13 virtual environment |
| Installed CLI/schema smoke test | version, `doctor`, and valid conformance fixture passed |
| `python examples/end_to_end.py` | asset/signature/trust/policy all `VALID`/`PASS` |

These are implementation checks, not privacy-science validation or production readiness evidence.

## Artifacts

- `dist/privacy_aware-0.1.0a1-py3-none-any.whl`
- `dist/privacy_aware-0.1.0a1.tar.gz`
- bundled schemas and conformance fixtures
- MkDocs configuration and locally built documentation site

The older generated legacy distributions were removed before building these artifacts. The
disposable clean-install environment was also removed after the smoke test.

## Known limitations and release assessment

The alpha is suitable for evaluation and local integration experiments. It is not production-ready:
no independent scientific/security review, enterprise pilot, remote revocation, platform adapter,
complete benchmark suite, published package, public repository migration, or hosted documentation
exists. Identity availability and trademark clearance remain unresolved.

The next recommended milestone is Phase 3: one tested immutable lakehouse snapshot adapter, a
validated Great-Generator export, CI/CD gate tutorial, reproducible benchmark suite, clean install
matrix, SBOM validation, and independent review before a release candidate.
