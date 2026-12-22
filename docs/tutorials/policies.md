# Privacy-as-code policies

Policies are deterministic consumer requirements. They do not define universal privacy
thresholds. A policy may require asset and processing-context binding, exact artifact matching,
valid/trusted/authorized signatures, evidence categories and age, threat models, documented DP
claims, consumer-selected epsilon/delta bounds, privacy units, independent review, and revocation
handling.

`PASS` means that verified, applicable evidence satisfies the defined consumer policy for the
specified asset and release context. It does not establish universal privacy, anonymity, safety,
or regulatory compliance.

Outcomes are:

- `PASS`: every configured rule has sufficient evidence and passed;
- `FAIL`: at least one configured rule was contradicted or violated;
- `INDETERMINATE`: a rule needs evidence or a verification result that is unavailable;
- `ERROR`: the policy or evaluation could not be processed.

The CLI exits zero only for `PASS`. It never uses an LLM for policy evaluation.

## Substantive evidence requirements

`required_categories` and `required_types` are presence checks. Use `required_evidence` when the
consumer needs a record with particular assurance characteristics. PrivacyAware does not treat
evidence statuses as a universal strength ladder: a formal claim, empirical measurement,
producer declaration, and independent review answer different questions.

```yaml
integrity:
  require_substantiated_evidence: true

evidence:
  required_evidence:
    - requirement_id: empirical-disclosure-risk
      category: disclosure_risk_assessment
      method: empirical
      accepted_statuses: [EMPIRICALLY_EVALUATED]
      require_measured_results: true
      require_threat_model: true
      require_assessment_scope: true
      require_asset_binding: true

    - requirement_id: independent-review
      category: independent_assessment
      method: independent_review
      require_authenticated_evaluator: true
      require_authorized_evaluator: true
      require_independent_evaluator: true
      require_asset_binding: true
```

One qualifying record must satisfy all fields in a requirement. A supporting category or type may
come from another record only when the qualifying record explicitly lists that record in
`supporting_evidence_ids`. Unrelated records are never merged to manufacture assurance.

Empirical evidence must contain measurements, a positive sample size, a threat model, assumptions,
scope, and exact asset binding. A producer may run the assessment when the policy permits it.
Independent review additionally requires a trusted attestation bound to the evidence and asset,
consumer authorization for the reviewer role and claim, and a reviewer distinct from the producer.
An evaluator identity string or an evidence status alone cannot establish independence.

Rule results expose stable reason codes such as `INSUFFICIENT_EVIDENCE`,
`UNSUPPORTED_EVIDENCE_CLASSIFICATION`, `MISSING_ASSESSMENT_MEASUREMENTS`,
`UNVERIFIED_EVALUATOR_IDENTITY`, `UNAUTHORIZED_EVALUATOR`,
`UNESTABLISHED_INDEPENDENCE`, `MISSING_ASSESSMENT_SCOPE`, `INAPPLICABLE_EVIDENCE`,
`CONFLICTING_EVIDENCE`, and `EXPIRED_EVIDENCE`.

`decision.on_missing_evidence` and `decision.on_unknown_applicability` can convert otherwise
indeterminate mandatory rules to a fail-closed decision. Policy and trust-store files are
security-sensitive inputs and should be change-controlled.

See `examples/research-release-policy.yaml`. Its settings are illustrative, not recommended
privacy or compliance thresholds.
