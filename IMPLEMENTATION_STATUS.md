# Implementation status

Updated: 2026-12-22. Package version: `0.1.0a1`. This unpushed evidence-assurance candidate is
based on `350737d`; current release decision:
**READY_FOR_PRIVATE_ALPHA**, not public release.

PrivacyAware is an alpha reference implementation, not a certification platform. The Open Privacy
Evidence Specification 0.1 is a proposed draft, not a recognized standard.

## P0 adoption foundation - implemented and locally executed

- Added multidimensional substantive evidence requirements across category/type, method, accepted
  status, measurements, threat model, scope, exact asset binding, freshness, explicit support links,
  evaluator authentication, authorization, and independence. Category/type presence checks remain
  available and are explicitly weaker.
- Added semantic evidence substantiation as an independent verification dimension. Status changes
  cannot make a producer declaration qualify as empirical evidence, and unrelated records cannot be
  combined unless the qualifying record explicitly links them.
- Bound evaluator identity to trusted evidence-scoped attestations. Independent review requires an
  authorized reviewer role and a reviewer distinct from the producer; the implementation does not
  claim to reproduce scientific results or formal proofs.
- Defined contextual PASS semantics and stable reason codes for insufficient, unsupported, missing,
  inapplicable, expired, conflicting, unauthorized, and unestablished evidence conditions.
- Prevented an external OPA result from overriding any invalid mandatory verification dimension.

- Reproduced the reviewed baseline on Python 3.13.13: 101 tests passed, 85.79% branch-aware
  coverage, clean Ruff/format/strict Mypy, strict docs build, distributions, and dependency audit.
- Separated cryptographic signature validity from attestation binding/applicability. A changed local
  asset no longer suppresses an authentic unchanged signature; the assertion becomes inapplicable
  through a separate dimension and stable reason code.
- Added independent regression cases for asset/evidence changes, signature removal/corruption,
  manifest substitution, untrusted signers, and trusted-but-unauthorized issuers.
- Implemented optional Great-Generator 0.1.8 schema and relational producer workflows with exact
  artifact/schema/configuration binding, privacy-safe generation manifests, explicit private-data
  usage, producer assumptions/limitations, optional empirical evidence, and explicit signing.
- Implemented consumer-side verification and context-bound policy evaluation across the real
  installed Great-Generator package boundary.
- Supports both Great-Generator 0.1.8 export surfaces observed in practice: PyPI's `export_data` and
  the inspected repository's additive `export_dataset` API.
- Executed 35 controlled adversarial scenarios plus three valid controls. All 38 matched documented
  expectations in the checked result artifact; those fixture results are not a general guarantee.
- Added a working GitHub Actions production-to-nonproduction privacy gate with separate failure-mode,
  decision, and protected-release jobs plus an immediate pre-release TOCTOU recheck.
- Bound decisions to the exact passport, asset, evidence, policy, trust, release context, timestamp,
  and expiry; verification results cannot be replayed against a modified passport, and stored
  enforcement fails closed for non-PASS, expired, or incomplete bindings.
- Simplified the README around the runnable adoption workflow and actual integrations.

## Release-readiness extensions implemented and locally executed

- Added explicit consumer enrollment that requires an independently supplied key ID, plus optional
  acknowledged TOFU. Enrollment requires explicit authorization lists, records a hash-chained audit
  sidecar, confirms continuity, and rejects unexpected keys or silent authority changes.
- Added a versioned normalized assurance context and optional local OPA executable boundary. OPA
  unavailable, timeout, malformed, undefined, deny, and allow outcomes remain distinct; no runtime
  is downloaded or emulated.
- Added an offline Databricks Unity Catalog/Delta snapshot descriptor contract. It binds table,
  workspace, metastore, and Delta-version identity without claiming a live credentialed query.
- Added an experimental typed logical-content fingerprint for CSV and Parquet. It is independent of
  physical/schema identity, ignores row order, preserves duplicate multiplicity, and fails closed on
  ambiguous types or configured resource limits.
- Added a concise private-alpha pilot guide, expanded trust operations, removed em dashes from
  authored material and generated reports, and retained explicit non-certification boundaries.

## Existing core retained

- Versioned JSON Schemas for assets, passports, evidence, attestations, and policy.
- Exact file, directory-manifest, and schema fingerprints.
- Typed context, evidence categories/states, explicit claims, visibility, expiry, and revocation.
- Generic JSON, Anonymeter-export, and privacy-safe aggregate Presidio adapters.
- Ed25519 DSSE/in-toto attestations, consumer trust stores, scope/role/claim authorization, and
  revocation freshness.
- Markdown/HTML reports and defensively parsed `.ppass` bundles.

## Partial or external

- The Great-Generator companion API is implemented here. The upstream repository did not expose
  PrivacyAware hooks at inspected commit `1d4ef6f`; a checked patch is prepared but was not applied,
  pushed, or published. Cross-repository CI remains an upstream action.
- Public/restricted/withheld evidence is modeled; bundle-profile redaction and selective disclosure
  are not implemented.
- Formal differential-privacy claims are representable; mechanism execution, accounting, and proof
  verification are not performed.
- Platform snapshot identifiers are modeled; no remote platform is queried by the core verifier.

## Not implemented or not externally validated

- Genuine Databricks credential/runtime validation.
- A live OPA runtime/endpoint deployment and parity study against enterprise policies.
- Typed Privacy Evidence Lineage, transformation-preservation rules, targeted claim invalidation, or
  downstream impact analysis.
- Continuous monitoring, event-driven reassessment, remote revocation, or a central registry.
- Web UI, service API, SSO/RBAC, control plane, or MCP server.
- Sigstore identity/transparency, selective-disclosure cryptography, or zero-knowledge proofs.
- Production PyPI publication or an applied Great-Generator upstream change.

These are separate milestones with their own acceptance criteria; they are not represented as tested
or production-ready.

## Known limitations and blockers

- Consumer trust configuration remains local; PrivacyAware is not a global identity authority.
- Revocation confidence is limited to the declared freshness of the supplied trust store.
- Representation-specific digests do not prove logical equivalence across file formats.
- Evidence metadata can itself be sensitive and requires an organizational publication profile.
- The controlled adversarial suite covers only its enumerated local fixtures.
- Decision binding digests are unsigned audit/comparison checksums; untrusted stored decisions need
  protected storage or the demonstrated current-input recheck.
- The requested `privacy-aware-REVIEW-3.md` artifact was not present in the repository or supplied
  attachments, so its provenance and findings could not be independently reconciled.
- PrivacyAware name, PyPI, domains, and trademarks require formal clearance.
- Independent external privacy-science, cryptographic, enterprise, and adoption reviews remain to be
  obtained; the six review passes in the implementation report are maintainer self-reviews.
- Current overall branch-aware coverage is 85.20%. Trust-critical module coverage remains below the
  requested 95% public-release target: signing 78%, bundles 82%, verification 89%, policy 91%, and
  Great-Generator publication 75% in the local Python 3.13 run.
- Anonymeter 1.1.0 forces audit-vulnerable PyArrow 21; native Anonymeter execution is not release
  evidence. Native Presidio 2.2.366 is the audited actual-tool boundary.
- The named external follow-up review and supplied integration patch were not present as separate
  files in the provided attachment, so their provenance could not be independently validated.
- Hosted CI run `49975304488` passed the prior Python 3.10-3.13 test matrix, package build/install,
  dependency audit, native Presidio and Anonymeter boundaries, and commit-bound assurance jobs.

See the factual [P0 implementation report](docs/reports/phase-2-p0.md),
[initial-release stabilization report](docs/reports/initial-release-stabilization.md),
[current release-readiness report](docs/reports/release-readiness-2026-12-17.md),
[evidence-assurance public-alpha review](docs/reports/evidence-assurance-public-alpha-readiness-2026-12-22.md),
[adversarial results](benchmarks/assurance_scenarios/results/latest.json), and
[prioritized backlog](ISSUES.md).
