# Threat model

## Assets and boundaries

Protected assets include data-asset integrity, evidence integrity, issuer identity and authority,
trust configuration, signing keys, policies, confidential provenance, and decision history.
Passports, bundles, datasets, evidence files, issuer-provided keys, extensions, YAML/JSON, and report
text are hostile inputs. Consumer trust stores and policies are privileged inputs. Private signing
keys and platform credentials are out of band.

## Threats and controls

| Threat | Current control | Residual risk |
|---|---|---|
| Asset substitution | SHA-256 exact bytes/directory manifests; platform snapshot field; request version binding | Remote snapshots require connector-specific authenticated verification; TOCTOU remains |
| Passport/evidence tampering | Strict schemas, RFC 8785 digest, DSSE signature, evidence artifact hashes | A trusted issuer may sign a false or scientifically weak assertion |
| Forged issuer | Ed25519 verification and consumer-controlled issuer/key mapping | No global legal identity or certificate authority |
| Unauthorized issuer claim | Role, claim-type, and scope constraints reported separately from trust | Incorrect trust-store administration can over-authorize |
| Key compromise | Key IDs, key validity, expiry, revocation flag, attestation binding | No transparency service, hardware key requirement, or automated recovery |
| Replay of old approval | Asset/context binding, evidence and governance expiry, revocation status, trust-store freshness | Offline result is only as current as supplied data |
| Stale revocation | Explicit checked time and maximum age; indeterminate when missing/stale | No remote revocation distribution |
| Conflicting evidence | Explicit `CONFLICTING` state and fail-closed policy option | Automated scientific conflict resolution is intentionally absent |
| Missing/withheld evidence | `MISSING`/`INDETERMINATE`, visibility, withheld fields, decision behavior | A permissive policy can still accept weak evidence |
| Status-only assurance escalation | Status/method consistency, substantive record validation, and claim-specific policy requirements | Structural validity does not prove scientific correctness |
| Cross-record evidence assembly | Every substantive requirement must be met by one record or its explicit support links | A producer can still select misleading but internally consistent evidence |
| Fictitious or unauthorized evaluator | Evidence-bound evaluator attestations plus consumer-controlled role, claim, and scope authorization | Local trust configuration can over-authorize an evaluator |
| Misleading DP claim | Required definition, unit, neighbor relation, scope, bounds, mechanism, accountant, limitations | No proof or implementation verification |
| Misleading empirical evidence | Required method, numeric measurements, sample size, threat model, assumptions, scope, exact asset binding, and limitations | Source evaluator, measurement design, and export can still be incorrect |
| Sensitive metadata leakage | Aggregate Presidio contract; no raw data by default; public/restricted/withheld model | IDs, schema, counts, hashes, tags, and provenance can still be sensitive |
| Malicious JSON/YAML | Duplicate-key rejection, safe YAML loading, strict models, size-conscious local workflow | Host/parser dependency vulnerabilities remain possible |
| Archive traversal or bomb | No extraction; safe paths; entry/size/compression limits; bounded reads | ZIP library vulnerabilities and resource exhaustion below limits remain possible |
| Remote-reference SSRF | Core never resolves external references | Future connectors must add allowlists, authentication, and explicit authorization |
| Unsafe plugin | No automatic installation/execution; explicit entry-point environment | Installed plugin code has process privileges and must be trusted |
| Policy bypass | Validated rules, explicit statuses, nonzero gate exits, request digest; OPA is not invoked after an invalid mandatory verification dimension | Enforcement system must invoke and protect the gate inputs |
| Cross-tenant leakage | Local core and no telemetry | Future services/connectors require tenant isolation review |
| Supply-chain compromise | Pinned compatibility ranges, CI, build checks, SBOM workflow | Dependency and build infrastructure compromise remains possible |
| Prompt injection | Deterministic core treats strings as data | Future AI interfaces must preserve deterministic authorization boundaries |

## Cryptographic statement

A valid signature shows that the private key corresponding to the verified public key signed the
DSSE payload and bound passport digest. Local trust may associate that key with an issuer, and local
authorization may permit a role/claim/scope. None establishes that the underlying privacy assertion
is mathematically, empirically, legally, or ethically correct.

An authenticated evaluator attestation establishes key control, evidence binding, local trust, and
authorization. It does not re-perform an experiment, reproduce a formal proof, or establish that
the assessment method is scientifically valid.

## Sensitive logging

The core emits results and errors but no telemetry. Integrators must avoid logging raw evidence,
credentials, source rows, detected entity text, or sensitive tag values. OPA/CI decision logs can
contain input metadata and require their own masking and retention controls.

## Out of scope for 0.1

Malware scanning, remote trust discovery, Sigstore transparency, qualified signatures, hardware
keys, cryptographic selective disclosure, confidential computing attestations, arbitrary DP proof
verification, remote asset access, tenant isolation, and complete distributed snapshot consistency.
