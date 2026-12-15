# Privacy-as-code policies

Policies are deterministic consumer requirements. They do not define universal privacy
thresholds. A policy may require asset and processing-context binding, exact artifact matching,
valid/trusted/authorized signatures, evidence categories and age, threat models, documented DP
claims, consumer-selected epsilon/delta bounds, privacy units, independent review, and revocation
handling.

Outcomes are:

- `PASS`: every configured rule has sufficient evidence and passed;
- `FAIL`: at least one configured rule was contradicted or violated;
- `INDETERMINATE`: a rule needs evidence or a verification result that is unavailable;
- `ERROR`: the policy or evaluation could not be processed.

The CLI exits zero only for `PASS`. It never uses an LLM for policy evaluation.

`decision.on_missing_evidence` and `decision.on_unknown_applicability` can convert otherwise
indeterminate mandatory rules to a fail-closed decision. Policy and trust-store files are
security-sensitive inputs and should be change-controlled.

See `examples/research-release-policy.yaml`. Its settings are illustrative, not recommended
privacy or compliance thresholds.
