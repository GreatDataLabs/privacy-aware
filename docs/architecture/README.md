# Architecture

PrivacyAware is a modular monolith: one specification, one lightweight Python package, and one CLI.
No microservice or central SaaS is required for the core workflow.

![PrivacyAware v0.1 conceptual release architecture](../assets/architecture/privacy-aware-release-architecture-v0.1.png)

The release view shows the producer, exchange, consumer, and enforcement trust boundaries. It is a
conceptual map, not a certification or a claim that every labeled future integration is complete.
The [implementation status](https://github.com/GreatDataLabs/privacy-aware/blob/main/IMPLEMENTATION_STATUS.md)
is authoritative.

## Core dataflow

```mermaid
flowchart LR
  A[Immutable data or AI asset] --> F[PrivacyAsset fingerprint / snapshot binding]
  X[External privacy and governance tools] --> N[Evidence adapters]
  N --> E[Typed PrivacyEvidence]
  F --> P[PrivacyPassport]
  E --> P
  C[Claims + processing context] --> P
  P --> S[DSSE / in-toto attestation]
  S --> V[PrivacyVerify]
  A --> V
  T[Consumer trust + authorization store] --> V
  V --> R[Dimensioned verification result]
  Q[Consumer release request + policy] --> G[PrivacyGate]
  R --> G
  G --> D[PASS / FAIL / INDETERMINATE / ERROR]
  D --> W[Existing CI, catalog, lakehouse, or AI workflow]
```

## Modules

| Logical module | Current implementation |
|---|---|
| PrivacyPassport | Asset/context/claim/evidence/governance document and `.ppass` bundle |
| PrivacyEvidence | Generic, Anonymeter, and Presidio adapters plus plugin discovery |
| PrivacyVerify | Schema, integrity, signature, identity, trust, authorization, freshness, revocation, applicability, consistency, and review checks |
| PrivacyPolicy | Draft 2020-12-validated deterministic rules |
| PrivacyGate | Context-bound release request and decision digest |
| PrivacyReport | Markdown and HTML output with interpretation boundaries |
| PrivacyLineage, Monitor, Budget, Impact, Connect | Planned; no production implementation claim |

## Ecosystem view

![PrivacyAware ecosystem overview, with proposed and experimental capabilities marked by asterisks](../assets/architecture/privacy-aware-ecosystem-overview.png)

Items marked with an asterisk are proposed, experimental, or future capabilities. In particular,
the repository does not currently ship a REST service, MCP server, Databricks/Snowflake/Fabric
connector, OPA runtime, OpenDP mechanism runner, privacy-lineage engine, or continuous monitoring
service. The diagram is useful for direction and system boundaries; it must be read with the status
page and roadmap.

## Trust boundaries

Passports, assets, evidence reports, signatures, extension fields, and report text are untrusted.
Consumer policies and trust stores are administrative security inputs. Signing keys remain out of
band. The core performs no network calls, remote reference retrieval, plugin installation, or
telemetry.

## Design rules

1. Asset integrity does not establish privacy.
2. A signature authenticates bytes and key control, not scientific truth.
3. Trust does not imply authorization for every role, claim, or scope.
4. Classification, access control, empirical evaluation, formal claims, and review remain distinct.
5. Missing, withheld, unsupported, or unknown evidence cannot become a silent pass.
6. Policy is deterministic and separate from external enforcement.
7. Transformations require reassessment unless a claim-specific rule is justified.

Decision records begin with [evidence-dimension separation](decisions/0001-separate-evidence-dimensions.md); security analysis is in
[`../security/threat-model.md`](../security/threat-model.md).
