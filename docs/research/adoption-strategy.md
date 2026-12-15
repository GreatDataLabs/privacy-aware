# Adoption strategy

## Initial wedge

Start with local release gates where the producer and consumer already use a detector or empirical
privacy tool but lack a portable, version-bound handoff. The project should prove usefulness in one
workflow before expanding into a registry or control plane.

## Adoption sequence

1. Make installation, asset registration, verification, and policy evaluation reproducible in five
   minutes using artificial data.
2. Stabilize the Open Privacy Evidence Specification through conformance fixtures and independent
   adapter implementations.
3. Validate the Presidio and Anonymeter exports with their maintainers or experienced users.
4. Implement a Databricks snapshot/tag adapter and Great-Generator integration only against tested
   APIs.
5. Run narrowly scoped financial-services, healthcare/research, public-sector, and AI-data pilots.
6. Integrate decisions into existing CI, OPA, catalog, or workflow enforcement rather than asking
   organizations to replace them.

## Developer experience principles

- Lightweight offline core; heavyweight platforms remain optional extras.
- No production data upload or central service required.
- Every result explains why it is valid, invalid, missing, unchecked, or indeterminate.
- Stable JSON, Python, and CLI contracts with documented deprecation.
- Adapter templates that require scope, versions, limitations, and source artifact binding.
- Public negative fixtures for tampering, stale evidence, context mismatch, unauthorized signers,
  and conflicting evidence.

## Community strategy

Target privacy engineering, data engineering, lakehouse, synthetic-data, disclosure-control,
healthcare research, financial-services data, public-sector sharing, and trustworthy-AI communities.
Contribute focused integration proposals and mappings upstream; do not mass-market or spam issue
trackers. Encourage independent verifiers and adapters rather than making the specification depend
on Great Data Labs services.

## Measures

- Independent adapter or verifier implementations.
- External contributors and maintained downstream dependencies.
- Reproduced conformance and benchmark results.
- Pilot evidence showing reduced reconstruction work without higher false acceptance.
- Independent privacy-science and security review findings resolved.

Downloads, stars, endorsements, and citations must not be purchased, manipulated, or presented as
evidence of technical correctness.

## Adoption barriers

Metadata sensitivity, trust-store operations, unclear ownership of privacy evidence, changing
platform APIs, policy disagreement between producers and consumers, and fear that a passport implies
certification are material barriers. Documentation and product behavior must keep the assurance
boundary explicit.
