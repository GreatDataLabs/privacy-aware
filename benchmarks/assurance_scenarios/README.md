# Controlled assurance scenarios

This suite executes artificial, local threat scenarios against the public PrivacyAware SDK and the
real Great-Generator 0.1.8 package boundary. It checks independent verification dimensions, policy
outcomes, and fail-closed enforcement. It does not claim to model every real-world attack or prove
the security, anonymity, or legal compliance of any dataset.

Run from the repository root:

```bash
python -m benchmarks.assurance_scenarios.runner \
  --output benchmarks/assurance_scenarios/results/latest.json \
  --readme benchmarks/assurance_scenarios/README.md
```

The runner creates ephemeral test keys and artificial datasets in an operating-system temporary
directory. No producer key is committed. Every scenario records its threat model, preconditions,
inputs, expected dimensions, expected policy/enforcement behavior, observed result, pass/fail state,
and limitations in the JSON artifact.

## Latest executed result

<!-- generated-results:start -->
Last executed: 2026-12-22T15:48:08.900507+00:00

- Scenarios passed: 38/38
- Controlled threat detection rate: 100.0%
- False acceptance rate: 0.0%
- False rejection rate: 0.0%
- Verification dimension correctness: 100.0%

| ID | Scenario | Result | Policy | Enforcement |
|---|---|---|---|---|
| CTRL-001 | Valid control | PASS | PASS | ALLOW |
| ADV-001 | Asset substitution | PASS | FAIL | BLOCK |
| ADV-002 | Dataset modification after approval | PASS | FAIL | BLOCK |
| ADV-003 | Evidence tampering | PASS | FAIL | BLOCK |
| ADV-004 | Forged signature | PASS | FAIL | BLOCK |
| ADV-005 | Missing signature | PASS | FAIL | BLOCK |
| ADV-006 | Untrusted signer | PASS | FAIL | BLOCK |
| ADV-007 | Unauthorized issuer role | PASS | FAIL | BLOCK |
| ADV-008 | Expired evidence | PASS | FAIL | BLOCK |
| ADV-009 | Revoked evidence | PASS | FAIL | BLOCK |
| ADV-010 | Stale revocation source | PASS | FAIL | BLOCK |
| ADV-011 | Missing mandatory evidence | PASS | FAIL | BLOCK |
| ADV-012 | Conflicting evidence | PASS | FAIL | BLOCK |
| ADV-013 | Context reuse | PASS | FAIL | BLOCK |
| ADV-014 | Dataset version mismatch | PASS | FAIL | BLOCK |
| ADV-015 | Policy version change | PASS | PASS | BLOCK |
| ADV-016 | Partial artifact manifest | PASS | FAIL | BLOCK |
| ADV-017 | Unsupported privacy claim | PASS | FAIL | BLOCK |
| ADV-018 | Unsupported transformation | PASS | FAIL | BLOCK |
| ADV-019 | Metadata leakage | PASS | ERROR | BLOCK |
| ADV-020 | Unsafe bundle input | PASS | ERROR | BLOCK |
| ADV-021 | Destination reuse | PASS | FAIL | BLOCK |
| ADV-022 | Directory file addition | PASS | FAIL | BLOCK |
| ADV-023 | Directory file rename | PASS | FAIL | BLOCK |
| ADV-024 | Directory file replacement | PASS | FAIL | BLOCK |
| CTRL-002 | Producer-executed empirical assessment | PASS | PASS | ALLOW |
| CTRL-003 | Authenticated independent assessment | PASS | PASS | ALLOW |
| ADV-025 | Self-declaration presented as empirical assurance | PASS | FAIL | BLOCK |
| ADV-026 | Status-only assurance escalation | PASS | FAIL | BLOCK |
| ADV-027 | Empirical label without measurements | PASS | FAIL | BLOCK |
| ADV-028 | Fictitious independent evaluator | PASS | FAIL | BLOCK |
| ADV-029 | Formal claim substituted for empirical evidence | PASS | FAIL | BLOCK |
| ADV-030 | Evidence bound to another asset | PASS | FAIL | BLOCK |
| ADV-031 | Unrelated records combined into assurance | PASS | FAIL | BLOCK |
| ADV-032 | Expired mandatory empirical evidence | PASS | FAIL | BLOCK |
| ADV-033 | Conflicting mandatory empirical evidence | PASS | FAIL | BLOCK |
| ADV-034 | Unauthorized independent evaluator | PASS | FAIL | BLOCK |
| ADV-035 | Allow-all OPA policy after verification failure | PASS | FAIL | BLOCK |
<!-- generated-results:end -->
