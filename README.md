# PrivacyAware

**From privacy claims to verifiable evidence.**

Privacy decisions are often reconstructed from scanner exports, policy tickets, catalog tags,
spreadsheets, and one-off reports. Those artifacts may describe different asset versions, expire at
different times, or be reused for a purpose that was never assessed. A downstream data engineer or
AI pipeline therefore cannot safely infer that an approval still applies merely because some
privacy work occurred upstream.

Existing privacy tools remain essential, but many answer one part of the decision: detecting
identifiers, applying a privacy-enhancing technology, estimating disclosure risk, enforcing access,
or managing governance. Their outputs are not automatically interchangeable, version-bound, or
independently verifiable across platform boundaries.

PrivacyAware is local-first, vendor-neutral assurance infrastructure for enterprise data and AI. It
registers an immutable asset version, normalizes evidence from existing tools, creates a portable
**PrivacyPassport**, verifies integrity and issuer trust, and evaluates a deterministic,
consumer-specific release policy.

## What PrivacyAware does

- Binds claims and evidence to an exact file, directory manifest, or declared platform snapshot.
- Separates evidence state, evidence category, cryptographic integrity, issuer trust, issuer
  authorization, applicability, freshness, revocation, and scientific review.
- Produces JSON sidecars and safe `.ppass` evidence bundles for offline verification.
- Evaluates purpose-, destination-, consumer-, and asset-bound policies without an LLM.
- Preserves explicit limitations and treats missing or withheld evidence as unknown—not as proof of
  safety.

## What PrivacyAware does not do

PrivacyAware is not a privacy certification, legal-compliance engine, DLP product, data catalog,
access-control system, differential-privacy mechanism, anonymizer, or synthetic-data generator. A
valid signature proves key control and document integrity; it does not prove that an issuer's
scientific claim is correct. An empirical attack that fails does not prove anonymity.

This repository is an alpha reference implementation of the proposed **Open Privacy Evidence
Specification 0.1**. It is not an internationally recognized standard and is not endorsed or
certified by NIST.

## Five-minute quickstart

The package is prepared for `pip install privacy-aware`, but it has not been published from this
workspace. Install the checkout for evaluation:

```bash
python -m venv .venv
# Windows: .venv\Scripts\activate
# macOS/Linux: source .venv/bin/activate
python -m pip install -e .
```

Register a structured asset and create a context-bound passport:

```bash
privacy-aware asset register \
  --file examples/artificial-customers.csv \
  --name customer-analytics \
  --version 2026-12-15 \
  --type synthetic_dataset \
  --output asset.json

privacy-aware passport create \
  --asset asset.json \
  --purpose "model evaluation" \
  --destination "internal sandbox" \
  --consumer-class data-scientist \
  --issuer-id example-producer \
  --output passport.json

privacy-aware evidence import \
  --passport passport.json \
  --report examples/anonymeter-singling-out.json \
  --adapter anonymeter

privacy-aware verify \
  --passport passport.json \
  --asset examples/artificial-customers.csv \
  --json
```

The verification result retains independent dimensions. `VALID` asset integrity does not turn a
missing signature, stale revocation source, or unreviewed privacy assessment into a pass.

## Producer-to-consumer verification

The producer signs the passport with an Ed25519 key:

```bash
privacy-aware key generate --private-key issuer.pem --public-key issuer.pub.pem
privacy-aware passport sign \
  --passport passport.json \
  --key issuer.pem \
  --issuer-id example-producer \
  --issuer-role producer
```

The consumer creates a local trust store that maps the issuer and public key to authorized roles,
claim types, and scopes. The consumer then verifies independently:

```bash
privacy-aware verify \
  --passport passport.json \
  --asset examples/artificial-customers.csv \
  --trust-store consumer-trust-store.json \
  --json
```

The Python API exposes the same workflow:

```python
from privacy_aware import PrivacyAsset, PrivacyPassport, evaluate_release, verify

asset = PrivacyAsset.from_file(
    "examples/artificial-customers.csv",
    name="customer-analytics",
    version="2026-12-15",
    asset_type="synthetic_dataset",
)
passport = PrivacyPassport.create(
    asset=asset,
    purpose="model evaluation",
    destination="internal sandbox",
    issuer_id="example-producer",
)
passport.add_evidence("examples/anonymeter-singling-out.json", adapter="anonymeter")
passport.save("passport.json")

verification = verify(
    passport="passport.json",
    asset="examples/artificial-customers.csv",
)
decision = evaluate_release(
    passport="passport.json",
    policy="examples/research-release-policy.yaml",
    purpose="model evaluation",
    destination="internal sandbox",
    verification=verification,
)
decision.require_pass()
```

## Privacy-as-code

Policies are Draft 2020-12 JSON Schema-validated YAML or JSON. Rules can constrain the release
context, asset type, evidence categories, evidence age, empirical threat-model documentation,
signatures, trust, issuer authorization, revocation, human review, and documented differential
privacy claims.

```yaml
policy_version: "0.1"
policy_id: internal-model-evaluation
context:
  purpose: model evaluation
  destination: internal sandbox
asset:
  require_fingerprint: true
evidence:
  required_categories: [disclosure_risk_assessment]
  require_explicit_threat_model: true
  reject_conflicting: true
decision:
  on_missing_evidence: deny
  on_unknown_applicability: deny
```

Validate and evaluate it:

```bash
privacy-aware policy validate examples/research-release-policy.yaml
privacy-aware gate evaluate \
  --passport passport.json \
  --policy examples/research-release-policy.yaml \
  --purpose "model evaluation" \
  --destination "internal sandbox" \
  --asset examples/artificial-customers.csv \
  --json
```

Only `PASS` exits zero from the release gate. `FAIL`, `INDETERMINATE`, and `ERROR` are distinct.

## Enterprise data release gates

The local gate is designed for CI/CD, lakehouse promotion, research-data review, and AI dataset
onboarding. It binds the decision to a request digest covering the asset version and use context.
Modified assets, context reuse, untrusted or unauthorized signers, conflicting evidence, and expired
evidence remain separately diagnosable.

See the [release-gate guide](docs/enterprise/release-gates.md) for a complete artificial-data
scenario and integration pattern.

## PrivacyPassport

The flagship artifact contains:

- asset identity, exact fingerprints, platform snapshot identifiers, and ownership references;
- processing purpose, consumer, destination, sharing context, sensitivity, and policy references;
- typed evidence with status, scope, uncertainty, limitations, visibility, and artifact binding;
- explicit claims linked to supporting evidence and an asset version;
- DSSE-wrapped in-toto attestations with issuer role, claim type, and scope;
- governance, expiry, revocation, and namespaced extensions.

`.ppass` bundles use a hash-bound manifest and defensive archive limits. The current bundle profile
contains the passport, evidence, and reports. The proposed `attestations/`, `policies/`, and
`lineage/` profiles are not yet implemented.

## Supported integrations

Implemented and tested:

| Adapter | Input | Assurance boundary |
|---|---|---|
| Generic JSON | A normalized Open Privacy Evidence record | Validates schema and binds the source file digest |
| Anonymeter | Documented JSON export | Imports empirical singling-out, linkability, or inference risk with threat model and uncertainty |
| Microsoft Presidio | Aggregate, privacy-safe Analyzer summary | Imports entity counts and scan scope; rejects fields that could contain detected source text |

Great-Generator, Databricks Unity Catalog, OpenDP, SmartNoise, Snowflake, Purview, DataHub, and
OpenMetadata integrations are planned. They are not shipped in this milestone. Presidio itself is
not installed or executed by the core package; the adapter consumes an explicitly exported summary.

## Security and scientific limitations

- Trust stores are consumer-controlled local configuration; PrivacyAware does not establish a
  global identity or certificate authority.
- Revocation is only as current as the declared trust-store refresh timestamp.
- Embedded public keys are untrusted until matched to a configured issuer and authorized scope.
- File fingerprints are representation-specific. No logical cross-format dataset hash is defined.
- Parquet schema inspection requires the optional `pyarrow` dependency.
- Evidence may expose sensitive schema names, identifiers, counts, and metadata. Review public
  profiles before sharing; raw records and detected Presidio text are prohibited.
- Formal differential privacy metadata is documented, not mathematically re-proved.
- Evidence applicability after transformation and downstream impact analysis remain future research.
- The core workflow is local and offline; remote reference retrieval is intentionally absent.

Read the [threat model](docs/security/threat-model.md), [bundle safety model](docs/security/bundle-safety.md),
and [known implementation status](IMPLEMENTATION_STATUS.md) before adopting the alpha.

## Architecture and documentation

- [Architecture](docs/architecture/README.md)
- [Open Privacy Evidence Specification 0.1](specification/v0.1/README.md)
- [Conformance guide](docs/specification/conformance.md)
- [NIST traceability](docs/research/nist-alignment.md)
- [Research and competitive validation](docs/research/problem-validation.md)
- [Policy authoring](docs/tutorials/policies.md)
- [Evidence adapter development](docs/integrations/README.md)
- [Roadmap](ROADMAP.md)
- [Milestone report](docs/reports/milestone-0.1.md)

## Development

```bash
python -m pip install -e ".[dev,docs]"
ruff check src tests examples
ruff format --check src tests examples
mypy src
pytest --cov=privacy_aware
mkdocs build --strict
python -m build
twine check dist/*
```

The project is Apache-2.0 licensed and accepts contributions under the governance and security
policies in this repository. No release has been pushed or published from this workspace.

## Identity availability

`PrivacyAware`, `privacy-aware`, and the proposed repository URL are working identities, not legal
clearance. A public lookup on 2026-12-15 did not find the intended Great Data Labs repository, while
unrelated prior uses of “PrivacyAware” exist. PyPI, domains, and trademark rights require a formal
availability review before public launch.
