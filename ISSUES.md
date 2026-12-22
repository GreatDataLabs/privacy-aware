# Consolidated release backlog

This file is the source backlog. It does not imply that hosted GitHub issues exist. Priority labels
are `priority:p0` through `priority:p3`; work-area labels are `area:security`, `area:science`,
`area:adoption`, `area:release`, and `area:interop`.

## Initial public release blockers

### IR-01 - Independent assurance reviews

- Priority/milestone: `priority:p0`, `initial-public-release`
- Labels: `area:security`, `area:science`, `area:adoption`
- Dependencies: stable release candidate commit and retained CI evidence
- Acceptance criteria:
  - independent privacy-science, application-security/cryptographic, and enterprise-adopter reviews;
  - reviewer identity, scope, commit, methods, findings, and dispositions are public;
  - no unresolved critical/high finding and every limitation is reflected in claims/docs.
- Current status: the requested third independent review artifact was not present. Maintainer tests
  and self-review do not replace independent privacy-science, security, and adopter reviews.

### IR-02 - Professional identity and trademark clearance

- Priority/milestone: `priority:p0`, `initial-public-release`
- Labels: `area:release`
- Dependencies: intended jurisdictions and goods/services selected
- Acceptance criteria:
  - counsel-reviewed federal/common-law/international clearance for exact and similar marks;
  - approved distribution/import/domain names recorded and reserved;
  - collision decision and fallback rename plan approved by a named maintainer.
- Current status: the exact PyPI distribution query returned no matching release on 2026-12-22,
  but no professional trademark, similar-mark, domain, or package-name clearance is complete.

### IR-03 - Raise trust-critical branch coverage to 95%

- Priority/milestone: `priority:p0`, `initial-public-release`
- Labels: `area:security`, `area:release`
- Dependencies: stable public API surface
- Acceptance criteria:
  - at least 95% branch coverage for signing, verification, policy, bundle parsing, decision
    enforcement, and Great-Generator publication paths;
  - rollback failure injection, malformed/oversized inputs, and cross-platform path cases included;
  - no test-only bypasses in production code and coverage artifact retained by CI.
- Current status: the local branch-aware run is 85.20% overall; signing is 78%, bundles 82%,
  verification 89%, policy 91%, and Great-Generator publication 75%. The 95% target remains open.

### IR-04 - Resolve or scope Anonymeter Python 3.13 incompatibility

- Priority/milestone: `priority:p1`, `initial-public-release`
- Labels: `area:science`, `area:interop`, `area:release`
- Dependencies: upstream Anonymeter/NumPy support or supported-version policy decision
- Acceptance criteria:
  - actual dependency install and native boundary pass on every advertised native-adapter Python;
  - otherwise package metadata and docs state the narrower supported range without ambiguity;
  - no silent CI skip; the import-only boundary remains tested separately.
- Current status: portable export import remains tested on Python 3.13 and the native Anonymeter job
  is isolated to Python 3.12. Its dependency constraint remains unsuitable as public release
  assurance until the native dependency audit condition is resolved.

## Private-alpha hardening

### PA-01 - Consumer trust bootstrap profiles

- Priority/milestone: `priority:p1`, `private-alpha`
- Labels: `area:security`, `area:adoption`
- Dependencies: pilot identity provider/key-management choice
- Acceptance criteria: authenticated enrollment, rotation, revocation, audit ownership, and negative
  substitution/replay cases for at least one pilot environment.
- Current status: explicit key-ID enrollment, acknowledged TOFU, continuity checks, substitution
  rejection, authority-change rejection, and hash-chain validation are implemented. Enterprise
  identity proof, managed rotation/revocation, authenticated audit storage, and a pilot remain open.

### PA-02 - Evidence publication/redaction profile

- Priority/milestone: `priority:p1`, `private-alpha`
- Labels: `area:security`, `area:adoption`
- Dependencies: pilot metadata classification
- Acceptance criteria: public/restricted/withheld bundle behavior, deterministic redaction manifest,
  and tests proving raw records/detected values are absent.

### PA-03 - Representative performance budgets

- Priority/milestone: `priority:p1`, `private-alpha`
- Labels: `area:adoption`, `area:release`
- Dependencies: pilot workload sizes and hardware class
- Acceptance criteria: reviewed latency/memory/artifact-size budgets, three-run evidence, regression
  thresholds, and documented scaling limits for large directory assets.

## Later interoperability (blocked on mandatory release gates)

### IN-01 - Genuine Databricks immutable-snapshot adapter

- Priority/milestone: `priority:p2`, `enterprise-interop`
- Labels: `area:interop`
- Dependencies: IR-01 through IR-04 and authorized test workspace
- Acceptance criteria: immutable Delta/table identity, privacy-safe tags, permission/error tests,
  mocked SDK contracts, and a clearly labeled live credential run.
- Current status: strict offline descriptor import and version-binding tests are implemented. No SDK,
  credential, permission, or live workspace execution is claimed.

### IN-02 - OPA/Rego policy interoperability

- Priority/milestone: `priority:p2`, `enterprise-interop`
- Labels: `area:interop`, `area:security`
- Dependencies: stable normalized assurance input and IR-01 through IR-04
- Acceptance criteria: local executable/endpoint adapters, four-outcome contract, stable reason codes,
  timeout/malformed-response tests, and fail-closed behavior.
- Current status: versioned context export and the local executable boundary are implemented with
  allow, deny, undefined, unavailable, timeout, malformed, and process-failure tests. Endpoint and
  live policy parity work remain open.

### IN-03 - Typed Privacy Evidence Lineage prototype

- Priority/milestone: `priority:p2`, `enterprise-interop`
- Labels: `area:science`, `area:interop`
- Dependencies: independent science review and adopter transformation inventory
- Acceptance criteria: typed graph, conservative projection/filter/join rules,
  `PRESERVED`/`INVALIDATED`/`UNKNOWN`, counterexamples, and downstream impact analysis.

## Continuous assurance

### CA-01 - Evidence lifecycle and reassessment events

- Priority/milestone: `priority:p3`, `continuous-assurance`
- Labels: `area:security`, `area:interop`
- Dependencies: stable evidence lineage and retention policy
- Acceptance criteria: bounded triggers for evidence expiry/revocation/policy/trust changes,
  incremental impact analysis, historical decisions, and sensitive-metadata retention controls.
