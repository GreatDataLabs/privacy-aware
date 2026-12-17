# Problem validation

Status: Phase 0 research baseline, updated 2026-12-15.

## Research question

Can a consumer determine whether one immutable data or AI asset version may be used for a declared
purpose, destination, and consumer, using evidence that remains inspectable outside the tools that
created it?

The research supports a narrower conclusion than “privacy governance is unsolved.” Privacy
classification, PET execution, disclosure-risk evaluation, catalog governance, access enforcement,
and policy engines are established categories. The defensible gap for PrivacyAware is the portable
binding and evaluation layer between those systems.

## Evidence for the problem

- NIST Privacy Framework 1.1 organizes privacy risk management as outcomes rather than a single
  certification. Its Identify-P, Govern-P, Control-P, Communicate-P, and Protect-P functions require
  organizations to connect data processing, governance, controls, and communication. That creates a
  traceability problem when evidence originates in separate systems.
- NIST SP 800-226 treats evaluation of differential privacy guarantees as a multi-part technical
  exercise. Recording only epsilon and delta is insufficient; the privacy unit, neighboring
  relation, contribution bounds, mechanism, accounting, implementation, and deployment assumptions
  matter.
- NIST SP 800-188 frames de-identification as a managed process involving intended use, risk,
  techniques, release model, and re-identification risk, rather than a permanent property inferred from a
  label.
- in-toto, Sigstore, OpenLineage, OPA, W3C PROV, and Croissant demonstrate that portable
  attestations, lineage, policy decisions, provenance, and dataset metadata are useful independent
  abstractions. None should be reimplemented wholesale, but their separation highlights why a PDF
  privacy report alone cannot serve as a machine-verifiable release decision.
- Presidio outputs detections tied to recognizers, thresholds, language, and analyzed scope.
  Anonymeter outputs attack-based empirical estimates tied to a threat model and control setup.
  These outputs answer different questions and must not be collapsed into a universal score.

This evidence validates an engineering problem, not proven market demand. Enterprise interviews and
pilots are still required.

## Capability-by-capability assessment

| Capability | Existing approaches | Proposed differentiation | Feasibility and value | Risk or barrier |
|---|---|---|---|---|
| Asset binding | Catalog IDs, table versions, object versions, file hashes | One model for exact bytes, manifests, schema, and external immutable snapshots | High locally; prevents straightforward substitution | Mutable tables and snapshot retention require platform adapters |
| Evidence normalization | Tool-specific JSON, tickets, reports | Typed categories, states, scope, assumptions, limitations, and source digest | High for explicit exports; reduces manual reconstruction | Weak upstream exports cannot be made scientifically stronger by normalization |
| Portable claims | PDFs, catalog assertions, attestations | Claims bound to asset version, context, issuer, and evidence IDs | High; enables consumer-side inspection | Issuer identity and authority remain local trust decisions |
| Independent verification | Native product UI, signatures | Offline, dimensioned integrity/trust/applicability result | High for local artifacts | Cannot independently reproduce every underlying scientific analysis |
| Release policy | OPA and platform-specific rules | Privacy-specific deterministic schema with explicit indeterminate state | High for initial gates | Organizations may prefer compiling to their existing OPA controls |
| Continuous assurance | Catalog events and workflow automation | Planned evidence invalidation and affected-use analysis | Research phase only | False assurance from invalid inheritance rules is the dominant scientific risk |

## Measurable pilot hypotheses

The project should test rather than assume these hypotheses:

1. An independent consumer can reproduce an allow/deny/indeterminate result from a passport,
   artifact, trust store, policy, and evaluation time.
2. Asset substitution and context reuse are detected automatically in controlled scenarios.
3. Preparing a normalized adapter export requires less repeated interpretation than manually
   reconstructing the same fields for each consumer.
4. A dimensioned result reduces false equivalence between classification, empirical evaluation,
   formal claims, and independent review.
5. Evidence freshness and revocation checks identify stale approvals earlier than a static report.

No time or cost savings are claimed until a controlled baseline is measured.

## MVP acceptance boundary

Phase 1–2 is useful when a developer can register an asset, import actual tool output, create and
sign a passport, independently verify it, evaluate a contextual policy, and produce an auditable
decision. Privacy lineage, enterprise catalogs, continuous monitoring, and central control planes
remain later phases.

## Sources

See [references.md](references.md), especially NIST Privacy Framework 1.1, NIST SP 800-188,
NIST SP 800-226, Presidio, Anonymeter, in-toto, OPA, OpenLineage, and W3C PROV.
