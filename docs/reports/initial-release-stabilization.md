# Initial-release stabilization report

Date: 2026-12-16. Starting commit: `874c14e5502f8d3758c13c5cbb519c62c892d866`.
Working tree: intentionally dirty and unpushed. Decision: **READY_FOR_PRIVATE_ALPHA**.

This is a maintainer engineering report, not independent validation, legal advice, privacy
certification, or permission to publish.

## Input reconciliation

The repository, request attachment, current status/docs/workflows/tests, and installed
Great-Generator 0.1.8 package were inspected. The attachment directory contained only the request
text. No separate original review, `REVIEW-followup.md`, original issue-creation script, or supplied
`fix-great-generator-integration.patch` was present. The current repository already contained the
equivalent Great-Generator API correction, which was validated against the published package. The
missing external materials cannot be claimed as reviewed or applied.

## Clean baseline

An isolated CPython 3.13.13 environment installed the declared dev/docs/parquet extras and published
Great-Generator 0.1.8. Before changes:

- 118 tests passed; no test skips; branch-aware coverage was 86.47%;
- Ruff, format, strict Mypy, and strict MkDocs passed;
- the actual Great-Generator demo and all 21 then-defined assurance scenarios passed;
- the environment's initial pip 26.0.1 was audit-failing and was upgraded to 26.3.1, after which the
  core dependency audit reported no known vulnerabilities.

## Implemented stabilization

- Great-Generator output is generated and finalized in a same-volume sibling staging directory,
  protected by a per-dataset publication lock, then published with backup/rollback replacement.
  Refusal, explicit overwrite, stale-file removal, unrelated-file preservation, export failure, and
  concurrent-lock cases are tested. Published 0.1.8 single-table output is a directory asset.
- Directory manifests bind sorted relative paths, sizes, and digests. Tests/scenarios cover
  addition, deletion, rename, replacement, partial relational output, stable order, and symlink
  rejection (host symlink creation was unavailable locally; Linux CI retains the test).
- Stored decisions are denied by default because their binding digest is unkeyed. Enforcement now
  requires a full current-input recheck or an explicit `--trust-decision-record` assertion for
  externally authenticated storage. A test shows an attacker can recompute the checksum yet cannot
  pass default stored-only enforcement.
- Producer key publication and consumer trust enrollment are separate executable steps. The
  consumer owns issuer role/scope authorization and revocation freshness.
- A real optional Microsoft Presidio 2.2.366 boundary executes built-in email/phone recognizers and
  emits aggregate counts only. The combined Python 3.13 dependency set has a clean audit. The native
  Anonymeter 1.1.0 path runs on Python 3.12, but its forced PyArrow 21 dependency is audit-failing;
  it is excluded from release evidence until upstream compatibility permits a fixed PyArrow.
- The controlled suite now executes 24 adversarial scenarios plus one valid control. All 25 matched
  expected dimensions and enforcement, with zero false acceptance/rejection in these fixtures.
- Assurance results now record commit, dirty status, source-state and definition digests,
  environment/dependency digest, command, raw-result digest, and execution counts.
- A deterministic CPU benchmark records parameters, artifact sizes, min/median/max latency, traced
  peak memory, and environment. The checked host results are not an SLA.
- Existing-dataset onboarding, current NIST traceability, consumer-controlled trust, preliminary
  naming risk, release checklist, TestPyPI rehearsal, SBOM/provenance workflow, and dry-run issue
  creation are documented.

## Final local validation

- CPython 3.13 final suite: 133 passed, two explicit skips (native Anonymeter is isolated on Python
  3.12; Windows symlink privilege unavailable); 86.17% branch-aware coverage.
- CPython 3.12 plus Anonymeter: 126 passed, one host symlink skip; 85.81% coverage before Presidio.
- Native Presidio 2.2.366 boundary: passed on CPython 3.13; source values and column names absent.
- Core plus Presidio dependency audit: no known vulnerabilities. Anonymeter/PyArrow 21 audit:
  `PYSEC-2026-113`, fixed only in PyArrow 23.0.1, which Anonymeter 1.1.0 does not allow.
- A pre-final wheel and sdist build passed Twine checks. Its clean install reported version
  `0.1.0a1`, loaded packaged schemas, and passed the real Great-Generator success/tamper demo. The
  post-Presidio/report rebuild could not fetch Hatchling because the local approval service reached
  its usage limit; the final candidate artifact must therefore be rebuilt and smoke-tested in CI.
- Strict docs, Ruff, format, and Mypy passed after the final source/report edits.

## Six internal review passes

1. **Functional correctness:** Reviewed generation, publication, directory binding, onboarding,
   CLI enforcement, examples, and package smoke behavior. Fixed destructive overwrite and flat-file
   assumptions. No known correctness blocker for a scoped private alpha.
2. **Security and cryptography:** Reviewed fail-closed dimensions, unkeyed decision checksums,
   trust enrollment, rollback, locks, path safety, bundles, dependency audits, and TOCTOU. Public
   release remains blocked by coverage depth and lack of independent application-security review.
3. **Privacy science and claims:** Reviewed adapter outputs, threat-model/uncertainty fields, NIST
   mappings, non-certification language, and empirical limitations. Presidio performs classification, not
   anonymity evidence. Independent privacy-science review is missing; Anonymeter native dependencies
   are audit-blocked.
4. **Enterprise adoption:** Reviewed existing-dataset and Great-Generator paths, producer/consumer
   separation, CI artifact retention, and operational ownership. Private pilot documentation is
   usable; authenticated enterprise trust bootstrap and representative performance budgets remain.
5. **Documentation and API:** Reviewed README, CLI, tutorials, integration docs, workflow paths,
   terminology, and claim consistency. Fixed nonexistent flat CSV paths and unsafe stored-only
   examples. Missing external review inputs are disclosed rather than reconstructed.
6. **Packaging and release:** Reviewed build metadata, wheel/sdist, schemas/licenses/typing marker,
   clean install, audit, SBOM/provenance workflow, publishing controls, TestPyPI steps, and identity
   risk. No package was pushed or published. Final artifact rebuild and hosted validation of this
   dirty tree are outstanding.

## Release decision

**READY_FOR_PRIVATE_ALPHA** for controlled, invited evaluation using artificial/public data and no
production assurances. **Not ready for initial public release.** Required promotion gates:

1. complete independent privacy-science, application-security/cryptographic, and enterprise-adopter
   reviews against a stable commit;
2. complete professional name/trademark/package/domain clearance;
3. reach and retain the requested 95% trust-critical branch coverage with rollback/parser/path cases;
4. resolve or remove the audit-failing Anonymeter native dependency path;
5. recover/reconcile the named external review and patch materials or formally waive them with an
   accountable owner;
6. commit, push, and obtain green hosted CI/release-gate evidence for the exact candidate; and
7. rebuild and smoke-test the final wheel/sdist, then have a second maintainer approve the release
   checklist and artifact digests.

Databricks, OPA, and evidence lineage were not started because the mandatory earlier gates are not
complete.
