# NIST traceability and limitations

PrivacyAware is not NIST-approved and this matrix is not a compliance assessment. It records design
traceability to public NIST guidance rechecked on 2026-12-16. NIST finalized Privacy Framework 1.1
on 2026-12-08; AI RMF 1.0 remains the final framework while NIST develops a revision.

| NIST source | Relevant concept | Implementation and executable evidence | Explicit non-coverage |
|---|---|---|---|
| Privacy Framework 1.1 | Identify-P, Govern-P, Control-P, Communicate-P, Protect-P outcomes | Asset/context identity, consumer policy, reports, and integrity checks; `tests/integration/test_release_gate.py` exercises a purpose/destination/consumer-bound gate | Does not implement, score, certify, or claim achievement of a complete PF Profile |
| Privacy Engineering Program | Predictability, manageability, disassociability objectives | Typed intended use and consumer; expiry/revocation; distinct privacy-technique evidence; verification dimensions in `tests/unit/test_verification_extended.py` | Objectives are design lenses, not measured scores or guaranteed outcomes |
| SP 800-188 | Managed de-identification process, release model, disclosure risk, and re-identification considerations | Native Anonymeter boundary and disclosure-risk evidence model; `tests/integration/test_anonymeter_native.py` executes the tool on artificial data | Does not perform a complete agency de-identification program, Disclosure Review Board process, or legal determination |
| SP 800-226 | DP definition, privacy unit, neighbor relation, contribution bounds, mechanisms, accounting, implementation, and deployment | Formal DP claim fields and independent-review status are validated in model and policy tests | Does not execute a DP mechanism, re-run an accountant, or verify a mathematical proof |
| Privacy-Enhancing Technologies Testbeds | Evaluation, interoperability, and realistic PET testing | Versioned adapters and commit-bound assurance/performance harnesses retain tool versions, configurations, and limitations | No claim of NIST testbed participation, evaluation, recommendation, or endorsement |
| AI RMF 1.0 | Govern, Map, Measure, and Manage AI risks | Purpose-bound data/AI asset gates and auditable decisions can serve as governance inputs | Does not assess an AI system or implement the complete AI RMF; NIST is revising AI RMF 1.0 |
| Generative AI Profile (NIST AI 600-1) | Profiled generative-AI risks and risk-management actions | Contextual evidence can be attached to RAG/training dataset assets | Does not assess models, prompts, outputs, or all generative-AI risks |

## Verification dimensions and privacy engineering objectives

- **Predictability:** context, intended use, consumer, destination, assumptions, and limitations are
  explicit and machine-readable.
- **Manageability:** evidence status, expiry, revocation, trust policy, and deterministic release
  decisions support intervention and review.
- **Disassociability:** evidence categories can document de-identification or PET execution, but the
  framework never infers disassociability from a tag or signature alone.

## Required cautions

1. A framework mapping does not demonstrate implementation effectiveness.
2. A signed NIST-aligned claim is still an issuer claim.
3. A consumer policy pass is limited to the declared asset version, context, policy, trust store,
   evidence, and evaluation time.
4. Jurisdictional and regulatory conclusions require qualified human review.
5. Traceability is a maintainer interpretation. Independent reviewers should verify both the mapping
   and implementation effectiveness against the official publications.

## Primary sources

- [NIST Privacy Framework](https://www.nist.gov/privacy-framework)
- [NIST Privacy Framework 1.1 final publication](https://csrc.nist.gov/pubs/cswp/40/nist-privacy-framework-11/final)
- [NIST Privacy Engineering Program](https://www.nist.gov/itl/applied-cybersecurity/privacy-engineering)
- [NIST PETs Testbeds](https://www.nist.gov/itl/applied-cybersecurity/privacy-engineering/collaboration-space/pets-testbeds)
- [NIST SP 800-188](https://csrc.nist.gov/pubs/sp/800/188/final)
- [NIST SP 800-226](https://csrc.nist.gov/pubs/sp/800/226/final)
- [NIST AI Risk Management Framework](https://www.nist.gov/itl/ai-risk-management-framework)
- [NIST AI 600-1 Generative AI Profile](https://nvlpubs.nist.gov/nistpubs/ai/NIST.AI.600-1.pdf)
