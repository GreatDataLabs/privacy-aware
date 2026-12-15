# NIST traceability and limitations

PrivacyAware is not NIST-approved and this matrix is not a compliance assessment. It records design
traceability to public NIST guidance reviewed on 2026-12-15.

| NIST source | Relevant concept | PrivacyAware implementation | Limitation |
|---|---|---|---|
| Privacy Framework 1.1 | Identify-P, Govern-P, Control-P, Communicate-P, Protect-P outcomes | Asset/context identity, governance references, typed controls, portable reports, integrity checks | Does not implement or certify the complete framework profile |
| Privacy Engineering Program | Predictability, manageability, disassociability objectives | Explicit intended purpose and consumer; revocation/expiry; separate de-identification and PET evidence | Objectives are design lenses, not scores or guaranteed outcomes |
| SP 800-188 | Managed de-identification process, release model, risk, and re-identification considerations | Evidence categories for identifier removal, pseudonymization, anonymization, masking, and disclosure-risk assessment | Does not perform a complete de-identification process or legal determination |
| SP 800-226 | Evaluate DP definition, privacy unit, neighbor relation, contribution bounds, mechanisms, accounting, implementation, and deployment | Formal DP claim model records these fields and preserves independent-review status | Does not re-run an accountant or verify a mathematical proof |
| Privacy-Enhancing Technologies Testbeds | Evaluation, interoperability, and realistic PET testing | Adapter and benchmark direction; evidence artifacts retain evaluator versions and limitations | No claim of participation or endorsement; broader interoperability tests remain planned |
| AI RMF 1.0 | Govern, Map, Measure, and Manage AI risks | Purpose-bound AI dataset gates and auditable decisions can support governance inputs | PrivacyAware covers privacy evidence for data assets, not the complete AI RMF |
| Generative AI Profile (NIST AI 600-1) | Profiled generative-AI risks and risk-management actions | Planned RAG/training dataset assurance and present contextual data evidence | Does not assess models, prompts, outputs, or all generative-AI risks |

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
5. The attachment described Privacy Framework 1.1 as finalized on 2026-12-08; downstream references
   should cite the official NIST final publication rather than earlier drafts.

## Primary sources

- [NIST Privacy Framework](https://www.nist.gov/privacy-framework)
- [NIST Privacy Framework 1.1 final publication](https://csrc.nist.gov/pubs/cswp/40/nist-privacy-framework-11/final)
- [NIST Privacy Engineering Program](https://www.nist.gov/itl/applied-cybersecurity/privacy-engineering)
- [NIST PETs Testbeds](https://www.nist.gov/itl/applied-cybersecurity/privacy-engineering/collaboration-space/pets-testbeds)
- [NIST SP 800-188](https://csrc.nist.gov/pubs/sp/800/188/final)
- [NIST SP 800-226](https://csrc.nist.gov/pubs/sp/800/226/final)
- [NIST AI Risk Management Framework](https://www.nist.gov/itl/ai-risk-management-framework)
- [NIST AI 600-1 Generative AI Profile](https://nvlpubs.nist.gov/nistpubs/ai/NIST.AI.600-1.pdf)
