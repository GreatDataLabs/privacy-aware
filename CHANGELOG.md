# Changelog

## Unreleased - initial-release stabilization

- Add explicit and acknowledged-TOFU consumer trust enrollment with continuity and audit records.
- Add a normalized assurance context, optional OPA executable contract, and example Rego policy.
- Add an offline Databricks Delta snapshot descriptor and experimental CSV/Parquet logical digest.
- Add a private-alpha pilot guide and remove em dashes from authored and generated reports.
- Stage and rollback Great-Generator outputs so failed or concurrent overwrites preserve the prior
  release and unrelated files; single-table output is now treated as a directory asset.
- Require current-input re-verification for decision enforcement unless protected authenticated
  storage is explicitly asserted.
- Add a real optional Anonymeter singling-out execution boundary with aggregate-only output and a
  Python 3.12 actual-dependency CI job.
- Split producer key publication from consumer-controlled trust enrollment.
- Add commit/source/environment-bound adversarial evidence, directory mutation scenarios, and a
  reproducible CPU performance harness.
- Add existing-dataset onboarding, NIST traceability, naming-risk, release-checklist, SBOM,
  provenance, and TestPyPI rehearsal documentation.

No public package publication is part of this unreleased work.

All notable changes use this file. The project follows Semantic Versioning after the 0.x
experimental series.

## [Unreleased]

### Added

- Open Privacy Evidence Specification 0.1 research baseline, JSON Schemas, ADRs, and threat model.
- Typed Python SDK and CLI for passport creation, evidence import, validation, and reports.
- Exact file and directory-manifest SHA-256 fingerprinting with optional schema fingerprints.
- Ed25519 DSSE signing, in-toto statements, local trust stores, and offline verification.
- Deterministic privacy-as-code evaluation and safe portable `.ppass` bundles.
- Generic and Anonymeter JSON-export evidence adapters.
