# Enterprise use cases and pilot hypotheses

All examples use artificial data in the public repository. They describe candidate workflows, not
deployed customer results.

## Financial-services model evaluation

A governed transaction extract is pseudonymized, assessed for singling-out and linkability risk,
and proposed for use in a restricted model-evaluation environment. The gate requires an exact asset
version, disclosure-risk evidence, an authorized privacy reviewer, destination match, and current
revocation data. External sharing is a different request and must not inherit the internal approval.

Measure: detection of asset/context substitution; time to reproduce the decision; false acceptance
of missing or stale evidence.

## Healthcare research release

A limited dataset is prepared for a named study. Evidence may include classification, direct
identifier treatment, risk assessment, data-use approval, retention, and human review. Restricted
evidence can be withheld from a public bundle, but the passport must identify unavailable fields.

Measure: evidence completeness and decision reproducibility across producer and research consumer.
Legal authorization remains outside the software's determination.

## Public-sector data sharing

An agency publishes or shares a statistical extract. A passport binds the release bytes, declared
release model, de-identification evidence, review date, and limitations. Any repackaged or updated
artifact requires a new binding or an explicit, scientifically justified transformation assessment.

Measure: substituted-release detection and audit reconstruction from archived inputs.

## Lakehouse promotion

A table snapshot moves from a restricted workspace to an analytics workspace. The future Databricks
adapter would bind the decision to a Unity Catalog table identifier and immutable Delta version,
import governed tags without sensitive tag values, and record the release decision in an existing
workflow.

Current limitation: only local files/directories and externally supplied snapshot IDs are supported;
the platform adapter is Phase 3 work.

## AI training and evaluation data

An AI pipeline checks whether a dataset version is approved for training, evaluation, or RAG
ingestion. These purposes are distinct. Policies may require classification, purpose restrictions,
data-sharing approval, retention, and a human exception. A policy pass does not establish model
safety or lawful use.

Measure: rejection of a training request when evidence was scoped only to evaluation.

## Synthetic-data release

Generation provenance, private-data use, empirical privacy evidence, and any formal DP claim remain
separate. An Anonymeter result is recorded as attack-based evidence; it is not converted into a DP
claim or a proof of anonymity.

Measure: correct interpretation of evidence type and detection of modified release artifacts.

## Pilot prerequisites

- A named owner, reviewer, consumer, and enforcement point.
- One immutable asset version and a documented release context.
- Real exports from the tools already used by the organization.
- A baseline manual decision process and controlled negative scenarios.
- Agreement that `INDETERMINATE` routes to review rather than silently allowing use.
- Privacy and security review of passport metadata before cross-boundary exchange.
