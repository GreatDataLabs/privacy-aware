# PrivacyAware roadmap

The roadmap separates shipped code from hypotheses. Each phase must remain independently useful.

## Phase 0 - Research and validation

- [x] Problem, prior-art, competitive, standards, NIST, use-case, gap, and adoption baselines.
- [x] Initial threat model and architecture decisions.
- [x] Pilot hypotheses and conservative differentiation statement.
- [ ] Enterprise interviews and independent privacy-science review.

## Phase 1 - Open specification and reference verifier

- [x] Asset identity and processing context.
- [x] Evidence taxonomy, states, visibility, explicit claims, and JSON Schemas.
- [x] Local file/directory fingerprints and external immutable snapshot IDs.
- [x] Dimensioned reference verifier and conformance fixtures.

## Phase 2 - Core assurance SDK

- [x] Python SDK and CLI.
- [x] Evidence normalization and source artifact binding.
- [x] DSSE/Ed25519 signatures, trusted issuers, authorization, and revocation freshness.
- [x] Deterministic contextual policy, local release gate, reports, and `.ppass` bundle.
- [x] Generic, Anonymeter, and aggregate Presidio adapters.

## Phase 3 - First enterprise adoption release

- [x] Offline Databricks Unity Catalog/Delta immutable snapshot descriptor contract.
- [ ] Genuine credentialed Databricks snapshot validation.
- [x] Validated Great-Generator 0.1.8 companion integration and upstream handoff patch.
- [x] CI/CD release-gate workflow and reproducible artificial-data demonstration.
- [x] Controlled adversarial assurance suite with generated machine-readable results.
- [x] Reproducible local latency, memory, artifact-size, and controlled decision-accuracy benchmarks.
- [ ] Clean-environment installation matrix, SBOM, RC, and independent review.

## Phase 3.1 - Enterprise interoperability

- [ ] Genuine Databricks execution with immutable Delta/Unity Catalog identity.
- [x] OPA/Rego normalized assurance-context and local executable decision contract.
- [ ] OPA endpoint deployment and enterprise policy parity validation.
- [ ] One additional native evidence adapter selected from demonstrated adopter demand.

## Phase 4 - Privacy evidence lineage

- [x] Experimental typed CSV/Parquet logical-content fingerprint prototype.
- [ ] Typed dependency graph and transformation evidence.
- [ ] Claim-specific preservation, invalidation, and reassessment rules.
- [ ] Downstream impact analysis with controlled scientific counterexamples.

## Phase 5 - Continuous assurance

- [ ] Lifecycle events, expiry/revocation propagation, and policy-change reassessment.
- [ ] Incremental impact analysis and workflow connectors.

## Phase 6 - AI and advanced PET assurance

- [ ] AI training, evaluation, RAG, embedding, and additional PET evidence profiles.
- [ ] Supported privacy-budget accounting using reviewed implementations.
- [ ] Optional read-only agent/MCP interfaces after deterministic controls mature.

## Phase 7 - Enterprise platform evaluation

Evaluate, rather than presume, the need for an evidence registry, approval workflows, deployment control
plane, SSO/RBAC, and cross-organization trust. The open specification and offline verifier must not
depend on a proprietary service.
