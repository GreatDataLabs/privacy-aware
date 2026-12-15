# Standards and interoperability mapping

This is an engineering mapping, not a declaration of conformance to every referenced standard.

| PrivacyAware concept | External work | Mapping decision |
|---|---|---|
| Signed passport statement | DSSE and in-toto Attestation Framework | Canonical passport digest and asset fingerprints are bound in an in-toto Statement carried by DSSE |
| Asset provenance | W3C PROV | Asset as entity, transformations as activities, issuers/evaluators as agents; automated export is future work |
| Run and dataset lineage | OpenLineage | Reuse dataset identifiers and custom facets for evidence references; do not duplicate job/run collection |
| Dataset metadata | MLCommons Croissant | Map asset resources, format, license/usage metadata where applicable; privacy evidence remains an extension |
| Privacy vocabulary | W3C Data Privacy Vocabulary | Map purpose, processing, data category, technical measure, risk, and policy references; legal semantics require review |
| Policy decision | Open Policy Agent | Preserve decision/enforcement separation; future adapter may emit an input/result contract for OPA |
| Observability | OpenTelemetry | Follow vendor-neutral, namespaced semantic conventions for future monitor events; no telemetry exporter is shipped |
| Supply-chain identity | Sigstore | Future optional identity/transparency verification; current core uses explicit local trust stores |
| Privacy risk management | NIST Privacy Framework 1.1 | Trace outcomes and objectives without claiming certification |
| De-identification | NIST SP 800-188 | Record release context, technique evidence, risk, limitations, and review state |
| Differential privacy | NIST SP 800-226 | Capture formal claim and implementation/accounting context as distinct evidence |
| AI risk management | NIST AI RMF and GenAI Profile | Privacy evidence may feed AI governance; it does not replace full AI risk management |

## Compatibility rules

- Specification minor versions may add optional fields or enum values when consumers can safely
  treat unknown values as unsupported or indeterminate.
- Breaking field or semantic changes require a major specification version.
- Extensions use reverse-DNS namespaces and cannot override normative fields.
- External identifiers remain references; importing them does not transfer the external system's
  trust or authorization semantics.
- JSON Schema validation establishes syntax and structural constraints only.
