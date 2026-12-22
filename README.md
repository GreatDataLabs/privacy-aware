# PrivacyAware

<p align="center">
  <img src="docs/assets/brand/privacy-aware-lockup.png" alt="PrivacyAware - from privacy claims to verifiable evidence" width="900">
</p>

PrivacyAware turns privacy evidence into a release decision that another team can verify.

A producer fingerprints an exact data artifact, attaches provenance or assessment evidence, and
optionally signs a portable PrivacyPassport. A consumer independently verifies the asset, evidence,
signature, trust, authorization, freshness, revocation, and use context before applying its own
fail-closed policy.

It is local-first, deterministic, and vendor-neutral. It is not a privacy certification, anonymizer,
data catalog, legal-compliance engine, or proof that a dataset is safe for every use.

`PASS` means verified, applicable evidence satisfied the defined consumer policy for the specified
asset and release context. It does not establish universal privacy, anonymity, safety, or
regulatory compliance.

## Architecture

PrivacyAware follows a four-stage, consumer-controlled release flow:

1. **Producer - collect evidence:** fingerprint the exact asset and normalize privacy-safe evidence.
2. **Exchange - bind and attest:** package claims, limitations, evidence, and asset identity in a
   portable PrivacyPassport with optional DSSE/in-toto signing.
3. **Consumer - verify and evaluate:** independently validate integrity, signature, trust,
   authorization, freshness, applicability, and the consumer's own context-bound policy.
4. **Enforcement - release gate:** permit the protected step only for an applicable `PASS`; all
   other outcomes fail closed and retain auditable reasons.

[![PrivacyAware release architecture: collect evidence, bind and attest, independently verify and evaluate, then enforce a fail-closed release gate](docs/assets/architecture/privacy-aware-release-architecture-v0.1.png)](docs/architecture/README.md)

The diagram is a conceptual release view. The [architecture documentation](docs/architecture/README.md)
and [implementation status](IMPLEMENTATION_STATUS.md) distinguish shipped, partial, and proposed
capabilities.

## Why use it?

Privacy approvals are commonly separated from the exact bytes, evidence, policy version, and use
context they approved. PrivacyAware makes those dependencies machine-verifiable:

- asset and evidence digests are checked independently from cryptographic signatures;
- signature authenticity is separate from attestation applicability, issuer trust, and authority;
- missing, stale, unsupported, or conflicting evidence cannot silently become proof of safety;
- claim-specific requirements distinguish declarations, tool measurements, empirical assessments,
  formal claims, and authenticated independent reviews without an ordinal status hierarchy;
- decisions bind the exact passport, asset version/digest, evidence manifest, trust configuration,
  policy digest, purpose, destination, consumer, evaluation time, and expiry;
- `FAIL`, `INDETERMINATE`, and `ERROR` all block the production release example.

## Five-minute proof

Python 3.10–3.13 is supported. The Great-Generator demo uses only artificial data and ephemeral
test keys:

```bash
python -m venv .venv
# Windows: .venv\Scripts\activate
# macOS/Linux: source .venv/bin/activate
python -m pip install -e ".[great-generator]"
python examples/great_generator_end_to_end.py
```

Expected outcome:

```text
valid release: PASS
tampered asset: INVALID
tampered release: FAIL
```

The producer API calls the real Great-Generator 0.1.8 package without changing its existing APIs:

```python
from privacy_aware.integrations.great_generator import (
    GreatGeneratorPrivacyConfig,
    generate_from_schema_with_passport,
)

result = generate_from_schema_with_passport(
    "customer_id int, email string",
    rows=100,
    seed=42,
    privacy_config=GreatGeneratorPrivacyConfig(
        output_dir="release",
        dataset_name="artificial-customers",
        dataset_version="1",
        purpose="software_testing",
        destination="nonproduction",
        issuer_id="producer",
    ),
)
print(result.dataset_path, result.passport_path)
```

Passport generation is opt-in. Signing requires an explicit `SigningConfig` and caller-managed
Ed25519 private-key path; the integration never creates persistent credentials automatically.
Schema-driven synthetic data is recorded as producer-declared provenance; it is not labeled
anonymous, independently evaluated, or differentially private.

The consumer operates separately:

```python
from privacy_aware import evaluate_release, verify

verification = verify(
    asset=result.dataset_path,
    passport=result.passport_path,
    trust_store="consumer-trust-store.json",
)
decision = evaluate_release(
    passport=result.passport_path,
    policy="examples/ci_gate/nonproduction-release.yaml",
    purpose="software_testing",
    destination="nonproduction",
    consumer_class="engineering",
    verification=verification,
)
decision.require_pass()
```

## Production-to-nonproduction gate

[`privacy-release-gate.yml`](.github/workflows/privacy-release-gate.yml) is an executable GitHub
Actions workflow, not a command sketch. Separate jobs:

1. test the success path and required blocked cases;
2. generate artificial data, evidence, passport, and an ephemeral signature;
3. independently verify and evaluate the consumer policy;
4. fail closed unless the bound decision is `PASS`; and
5. recheck the current asset/evidence/policy/trust/context immediately before the protected release.

Run the same producer and consumer locally:

```bash
python examples/ci_gate/produce.py --output gate-artifacts
python examples/ci_gate/enroll.py \
  --metadata gate-artifacts/producer-metadata.json \
  --output gate-artifacts/consumer-trust-store.json \
  --expected-issuer ci-artificial-data-producer
python examples/ci_gate/consume.py \
  --metadata gate-artifacts/producer-metadata.json \
  --policy examples/ci_gate/nonproduction-release.yaml \
  --output gate-artifacts
privacy-aware gate enforce gate-artifacts/decision.json \
  --passport gate-artifacts/artificial-customers.privacy-passport.json \
  --asset gate-artifacts/artificial-customers \
  --policy examples/ci_gate/nonproduction-release.yaml \
  --trust-store gate-artifacts/consumer-trust-store.json \
  --purpose software_testing --destination nonproduction \
  --consumer-class engineering --json
```

The demonstration also executes asset tampering, evidence expiry, purpose reuse, and missing-evidence
cases. PrivacyAware returns a decision; the CI system remains the enforcement point.

## Executed adversarial validation

The controlled suite at [`benchmarks/assurance_scenarios`](benchmarks/assurance_scenarios/README.md)
executes 35 threat scenarios plus three valid controls. The latest checked-in run produced:

- 38/38 scenarios matching their documented expectations;
- 100% controlled-threat detection;
- 0% false acceptance and 0% false rejection in these fixtures; and
- 100% correctness for the explicitly asserted verification dimensions.

These numbers come from [`latest.json`](benchmarks/assurance_scenarios/results/latest.json). They
describe only the controlled threat model in that artifact; they are not a general security or
privacy guarantee.

Reproduce them:

```bash
python -m pip install -e ".[dev,great-generator]"
python -m benchmarks.assurance_scenarios.runner \
  --output benchmarks/assurance_scenarios/results/latest.json \
  --readme benchmarks/assurance_scenarios/README.md
```

## Implemented integrations

| Integration | Executed boundary | What it establishes |
|---|---|---|
| Great-Generator 0.1.8 | Actual `generate_from_schema`, `generate_relational`, published `export_data`/repository `export_dataset`, and manifest APIs | Artificial-data artifact, schema and configuration binding, producer-declared provenance, optional empirical evidence and signing |
| Anonymeter 1.1.0 | Actual optional `SinglingOutEvaluator` boundary on Python 3.12, plus portable JSON import | Conditional empirical disclosure-risk evidence with threat model and uncertainty; aggregate output only |
| Microsoft Presidio 2.2.366 | Actual optional built-in recognizer boundary on Python 3.13, plus aggregate import | Entity counts and scan scope; source text, matched values, and column names are omitted/rejected |
| Generic Open Privacy Evidence JSON | Versioned evidence schema | Typed evidence and source artifact digest |
| OPA/Rego | Optional local executable boundary with normalized context and fail-closed mandatory verification guard | External policy evaluation cannot override an invalid mandatory verification dimension |
| Databricks | Offline Unity Catalog/Delta snapshot descriptor plus a locally tested fail-closed Python job bundle | Portable immutable-snapshot metadata and external release-gate task; no SDK, credentials, permissions, bundle deployment, or live workspace validation |

The Great-Generator companion API works today. A checked `git apply --check` upstream patch is in
[`integrations/great-generator`](integrations/great-generator/README.md); it has not been applied or
pushed to the external repository. The OPA boundary and offline Databricks descriptor are limited as
shown above and are not claimed as live platform integrations.

## Core CLI

The CLI can register arbitrary local files/directories, build passports, import evidence, sign,
verify, evaluate policy, enforce stored decisions, and create defensively parsed `.ppass` bundles:

```bash
privacy-aware asset register --file DATA.csv --name NAME --version VERSION --output asset.json
privacy-aware passport create \
  --asset asset.json --purpose PURPOSE --destination DESTINATION \
  --issuer-id PRODUCER --output passport.json
privacy-aware verify --passport passport.json --asset DATA.csv --json
privacy-aware gate evaluate \
  --passport passport.json --asset DATA.csv --policy policy.yaml \
  --purpose PURPOSE --destination DESTINATION --json
```

See [existing-dataset onboarding](docs/tutorials/existing-datasets.md) for the generator-independent
flow and the optional native privacy evaluation command.

See the [release-gate guide](docs/enterprise/release-gates.md), [policy tutorial](docs/tutorials/policies.md),
and [API overview](docs/api/overview.md).

## Security and scientific boundaries

- A signature proves control of a key and authenticates signed bytes. Consumer trust and issuer
  authorization are separate local decisions.
- A decision binding digest is an audit/comparison checksum, not a signed authorization token.
  Enforcement against untrusted decision files must re-verify the current passport, asset, policy,
  trust store, and context as the protected CI job does.
- A matching digest proves artifact identity, not anonymity, utility, legal compliance, or
  correctness of a scientific claim.
- Evidence status is descriptive, not a universal strength score. Substantive policies require a
  qualifying record with the requested method, measurements, scope, asset binding, and evaluator
  properties; unrelated records cannot be combined implicitly.
- Formal differential-privacy claims can be documented, but PrivacyAware does not re-run a
  mechanism, accountant, or proof.
- Revocation is only as current as the supplied trust-store timestamp.
- File hashes are representation-specific; logical equality across formats is undefined.
- Evidence and schema metadata can be sensitive. The Great-Generator manifest omits column names by
  default, and the Presidio adapter rejects detected text, but adopters must review all exports.
- Transformation-aware Privacy Evidence Lineage is experimental future work. Unsupported
  transformations remain `INDETERMINATE` and fail closed under the example policy.
- No global identity system, remote registry, web service, SSO/RBAC, Databricks credential flow, or
  OPA runtime is included in this milestone.

Read the [threat model](docs/security/threat-model.md) and
[implementation status](IMPLEMENTATION_STATUS.md) before adopting this alpha.
Invited evaluators should also follow the
[private-alpha pilot guide](docs/enterprise/private-alpha-pilot.md).

## Specification and project status

The bundled [Open Privacy Evidence Specification 0.1](specification/v0.1/README.md) is a proposed
alpha draft. It is not an international standard and is not endorsed or certified by NIST. The Python SDK,
JSON Schemas, and conformance fixtures evolve together.

- [Phase 2 P0 implementation report](docs/reports/phase-2-p0.md)
- [Evidence-assurance public-alpha review](docs/reports/evidence-assurance-public-alpha-readiness-2026-12-22.md)
- [Prioritized backlog](ISSUES.md)
- [Architecture](docs/architecture/README.md)
- [NIST traceability](docs/research/nist-alignment.md)
- [Roadmap](ROADMAP.md)
- [Security policy](SECURITY.md)

The package remains `0.1.0a1`; no production PyPI publication was performed. PrivacyAware naming,
domains, and trademarks still require formal clearance.

## Development

```bash
python -m pip install -e ".[dev,docs,great-generator]"
ruff check .
ruff format --check .
mypy
pytest --cov=privacy_aware --cov-report=term-missing
mkdocs build --strict
python -m build
twine check dist/*
```

Apache-2.0 licensed. Contributions are welcome under the repository governance and security
policies.
