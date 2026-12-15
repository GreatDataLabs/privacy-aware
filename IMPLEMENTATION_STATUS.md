# Implementation status

Updated: 2026-12-15. Version: `0.1.0a1`.

## Milestone scope

This checkout implements Phase 1, Phase 2, and a minimal local enterprise release gate. It is an
alpha reference implementation, not a production certification platform. Phase 3+ capabilities are
recorded as planned and are not represented as complete.

## Implemented

- Open Privacy Evidence Specification 0.1 JSON Schemas for asset, passport, evidence, attestation,
  and policy documents.
- Asset registration for CSV, JSON, JSONL, Parquet (optional `pyarrow`), files, directories, and
  externally declared immutable snapshot identifiers.
- Exact byte, directory manifest, and schema fingerprints with explicit semantics.
- Processing context, 16 primary evidence categories plus `other`, 12 evidence states, explicit
  claims, evidence visibility, limitations, expiry, and revocation.
- Python SDK and `privacy-aware` CLI.
- Generic JSON, Anonymeter export, and privacy-safe Presidio summary adapters.
- Ed25519 DSSE/in-toto attestations, local trust stores, issuer role/claim/scope authorization, and
  trust-store revocation freshness.
- Dimensioned offline verification for structure, asset/evidence integrity, signature, identity,
  trust, authorization, freshness, completeness, applicability, claim consistency, revocation, and
  scientific review state.
- Deterministic privacy policy and release request binding with `PASS`, `FAIL`, `INDETERMINATE`, and
  `ERROR`.
- Markdown/HTML reports and defensively verified `.ppass` bundles.
- Positive/negative conformance, functional, integration, and adversarial tests.

## Partially implemented

- Public/restricted/withheld evidence is modeled; profile-specific bundle redaction and selective
  disclosure are not implemented.
- Platform snapshot identifiers are modeled; the verifier does not query remote platforms.
- Formal differential privacy claims are represented; no mechanism execution, accounting, or proof
  verification is performed.
- Claims have applicability conditions; transformation-aware lineage and inheritance are not
  implemented.
- `.ppass` bundles support passport/evidence/report entries; separate attestation, policy, and
  lineage directories are future profiles.

## Not implemented

- Databricks, Great-Generator, OpenDP, SmartNoise, Snowflake, Purview, DataHub, or OpenMetadata
  adapters.
- Continuous monitoring, event-driven reassessment, privacy impact graphs, or privacy budget
  accounting.
- Central registry, service API, web UI, SSO/RBAC, enterprise control plane, or MCP server.
- Sigstore identity/transparency, remote revocation, selective-disclosure cryptography, or zero-
  knowledge proofs.
- Published PyPI package, public GitHub migration, GitHub Wiki, hosted documentation, or release.
- Full reproducible performance/accuracy benchmark suite. Only release checks and functional tests
  are currently recorded.

## Verification evidence

The latest local release checks are recorded in
[`docs/reports/milestone-0.1.md`](docs/reports/milestone-0.1.md). Do not copy the numbers into release
notes without rerunning them in the release commit.

## External blockers

- The intended `GreatDataLabs/privacy-aware` repository was not present in the public lookup made on
  2026-12-15. A repository rename or creation is required before push; no push was made.
- PyPI, domain, and trademark availability have not received legal/administrative clearance.
- Authenticated platform accounts are required to validate future Databricks and governance-system
  adapters.
- Independent privacy-science and security review has not occurred.

## Next actionable milestone

Phase 3 should implement and test one immutable lakehouse snapshot adapter (Databricks), validate a
Great-Generator provenance export, build a reproducible artificial-data benchmark, add a complete
CI release-gate example, and obtain independent review of the evidence semantics before an RC.
