# Research gaps and falsifiable questions

## Highest-priority gaps

1. **Evidence applicability after transformation.** Which claims survive projection, aggregation,
   joins, sampling, tokenization, model training, or format conversion? Default: reassess unless a
   claim-specific rule is independently justified.
2. **Issuer identity and authorization.** Local trust stores work offline, but federation,
   organizational identity, compromise recovery, and transparency need evaluated profiles.
3. **Revocation distribution.** Freshness is modeled; no interoperable privacy-evidence revocation
   service is implemented.
4. **Selective disclosure.** Public and restricted evidence states exist, but cryptographic selective
   disclosure is not implemented. Metadata leakage remains possible.
5. **Platform snapshots.** Delta, Iceberg, Hudi, Snowflake, Fabric, and object-store bindings need
   authenticated tests against actual version semantics and retention behavior.
6. **Cross-tool semantics.** Comparable names do not guarantee comparable threat models, metrics, or
   assurance strength.
7. **False assurance.** Controlled tests must prioritize false acceptance of insufficient evidence,
   not only schema correctness or code coverage.

## Research hypotheses

- H1: Independent consumers can reproduce contextual decisions from archived inputs.
- H2: Typed dependencies identify a smaller reassessment set than “reassess everything” without
  increasing false acceptance in controlled transformations.
- H3: Explicit `INDETERMINATE` outcomes reduce silent approval when applicability is unknown.
- H4: A portable evidence profile improves interoperability without erasing tool-specific semantics.

Each hypothesis needs baselines, controlled scenarios, raw results, and independent review.

## Standards and science work

- Validate taxonomy and claim fields with privacy engineers, statisticians, disclosure reviewers,
  data stewards, and standards practitioners.
- Compare the proposed lineage method with privacy provenance, assurance cases, information-flow
  control, policy propagation, and data-contract literature.
- Test formal DP claim capture against multiple reviewed accountants without creating a new one.
- Define confidence and uncertainty conventions only where supported by the source methodology.
- Propose an external in-toto predicate only after interoperability experience.

## Product validation

- Conduct discovery interviews without leading respondents toward the proposed solution.
- Pilot one real toolchain and one independent consumer per target sector.
- Measure preparation effort, reproduction effort, false acceptance, unnecessary reassessment, and
  audit reconstruction rather than GitHub stars or unverified savings.
- Perform name, PyPI, domain, and trademark clearance before public launch.
