# Competitive landscape

Status: documentary comparison, not a product certification or exhaustive vendor evaluation.

PrivacyAware should integrate with established tools instead of claiming to replace them.

| Category and examples | Established capability | PrivacyAware relationship | Verified limitation of this comparison |
|---|---|---|---|
| Detection and classification: Microsoft Presidio, catalog scanners | Find or classify sensitive entities using configured recognizers and policies | Import aggregate scope, configuration, counts, and limitations as classification evidence | Detection quality and platform coverage were not benchmarked here |
| Empirical privacy evaluation: Anonymeter, TAPAS | Execute specific privacy attacks or risk evaluations | Preserve the threat model, controls, sample sizes, uncertainty, and native artifact digest | A normalized record does not validate the scientific implementation |
| De-identification: ARX and statistical disclosure-control tools | Transform data and assess selected risk models | Record technique, scope, assumptions, and evaluation evidence | No ARX adapter is implemented |
| Differential privacy: OpenDP, SmartNoise, Opacus | Implement reviewed mechanisms, accountants, and/or training workflows | Document formal claims and supporting implementation evidence without inventing an accountant | No native accountant execution is implemented |
| Synthetic data: SDV/SDMetrics and generators | Generate and evaluate synthetic data | Treat provenance and empirical evidence as separate categories | Great-Generator integration is planned, not shipped |
| Data quality: Great Expectations, Soda | Define executable assertions and validation results | Architectural inspiration for explicit, reproducible checks | Privacy evidence semantics are different from data-quality expectations |
| Lineage and metadata: OpenLineage, DataHub, OpenMetadata, Croissant, W3C PROV | Describe jobs, datasets, events, metadata, and provenance | Map identifiers and future lineage facets instead of creating a catalog | Automated lineage mapping is not implemented |
| Attestations: in-toto, DSSE, Sigstore | Bind statements to subjects and signing identities | Use DSSE and an in-toto Statement profile; keep consumer authorization explicit | Sigstore keyless identity and transparency-log verification are not implemented |
| Policy: Open Policy Agent | Separate policy decision from application enforcement | Offer a minimal privacy-specific policy schema and future compilation/integration path | PrivacyAware does not replace a general authorization engine |
| Enterprise privacy/governance: BigID, OneTrust, Securiti, Immuta, Privacera | Broad discovery, governance, privacy operations, or data-access capabilities | Consume approved evidence and policy references across platform boundaries | Feature sets and editions change; no claim of missing vendor capability is made |
| Catalog/lakehouse: Databricks Unity Catalog, Purview, Snowflake, Collibra, Alation | Catalog assets, tags, lineage, governance, and controls | Bind passports to immutable platform versions and import governed metadata | These adapters require authenticated platform validation and are not implemented |

## Differentiation that is supportable today

The current implementation combines exact local asset binding, typed evidence, contextual claims,
offline cryptographic verification, local issuer authorization, and deterministic release policy in
one small package. Each constituent idea has prior art. The contribution is the narrow composition
and its explicit anti-false-assurance semantics; it does not claim that privacy assurance or attestation
was invented here.

## Build-versus-integrate decisions

- Use Presidio as the detector; import only an aggregate summary.
- Use Anonymeter as an empirical evaluator; do not translate its risk into anonymity.
- Use established DP libraries for future mechanism/accounting evidence.
- Use DSSE and in-toto statement shapes for signed bindings.
- Map to OpenLineage/W3C PROV/Croissant rather than creating a general lineage vocabulary.
- Permit OPA or platform enforcement to consume the machine decision; PrivacyAware itself is the
  decision component, not a universal enforcement point.

## Validation still needed

Authenticated evaluation of current commercial editions, interviews with privacy review teams,
cross-platform pilots, and interoperability tests are required before making adoption or competitive
claims.
