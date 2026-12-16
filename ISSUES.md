# Prioritized implementation backlog

This is a repository-local backlog, not a mirror of hosted GitHub issues. Completed items name the
evidence that closed them; open items must not be described as shipped.

## P0 — adoption and trust validation

- [x] Reproduce reviewed commit baseline on the current commit.
- [x] Resolve the reported `asset_integrity=INVALID`, `signature_validity=MISSING` ambiguity. The
  reviewed outcome came from an unsigned substitution fixture; a genuinely signed unchanged
  passport retains a valid signature when only the local asset changes.
- [x] Separate signature authenticity from current-passport binding and signed-assertion
  applicability; add stable reason codes and regression cases.
- [x] Exercise Great-Generator 0.1.8 schema and relational APIs through an optional producer bridge.
- [x] Deliver a separate consumer, fail-closed CI gate, TOCTOU recheck, and required failure modes.
- [x] Execute the controlled adversarial suite with a valid control and generated JSON results.
- [x] Redesign the README around executable adoption value and actual integrations.
- [ ] Apply and validate the prepared producer-hook patch in Great-Generator after explicit upstream
  authorization and an installable PrivacyAware release are available. External action; not needed
  for the working companion API.
- [ ] Obtain independent external privacy-science, application-security, and enterprise-adopter
  review. Maintainer self-review is documented but is not a substitute.

## P1 — enterprise interoperability (start only after P0 review acceptance)

1. Genuine Databricks integration: immutable Delta version/table identity, privacy-safe tags,
   permission/error handling, local fixtures, mocked SDK contract tests, and a clearly labeled live
   credential test.
2. OPA/Rego interoperability: normalized assurance input, four-outcome response contract, local
   executable/endpoint adapters, stable reason codes, and fail-closed error tests.
3. Privacy Evidence Lineage prototype: typed graph, conservative projection/filter/join rules,
   `PRESERVED`/`INVALIDATED`/`UNKNOWN` outcomes, and counterexamples.
4. Claim-specific invalidation and downstream impact analysis over the typed graph.
5. Select one additional native adapter from verified adopter demand; do not add a logo-only
   integration.
6. Publish independently reproducible enterprise examples and conduct focused prior-art research.

## P2 — scientific and release maturity

- Raise trust-critical branch coverage toward 95% without test-only abstractions.
- Add latency, memory, artifact-size, and larger relational workload benchmarks.
- Extend the NIST traceability matrix with implementation/test evidence and explicit non-coverage.
- Prepare independent scientific review materials and a public review log.
- Validate clean installs across Python 3.10–3.13, SBOM/provenance artifacts, and Trusted Publishing.
- Complete package-name, domain, and trademark clearance; do not publish to production PyPI without
  authorization.
- Define pilot success measures: integration time, reproducibility, false acceptance/rejection,
  unknown handling, and operator comprehension.

## P3 — continuous assurance

- Evidence lifecycle events and bounded reassessment triggers.
- Incremental policy/trust/evidence change impact analysis.
- Historical decision tracking with retention and sensitive-metadata controls.
- Additional enterprise platforms only after demonstrated demand.
