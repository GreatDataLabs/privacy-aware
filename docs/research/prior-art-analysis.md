# Prior-art analysis

## Attestation and supply-chain patterns

in-toto defines signed statements about named subjects; DSSE provides a signing envelope; Sigstore
adds identity and transparency services. PrivacyAware reuses the statement/envelope pattern for an
asset-bound privacy predicate. The embedded public key is never trusted by itself. Consumer trust
configuration separately determines issuer trust, authorized role, claim type, and scope.

Novelty is not claimed. A future predicate proposal should follow implementation experience and
independent review.

## Provenance, lineage, and dataset metadata

W3C PROV represents entities, activities, agents, and derivations. OpenLineage defines job/run/
dataset events and extensible facets. Croissant describes ML-ready dataset resources and metadata.
PrivacyAware's asset identifiers, owner references, and future lineage edges should map to these
models. The passport remains focused on evidence and release applicability rather than becoming a
general provenance graph.

## Privacy vocabularies and governance

The W3C Data Privacy Vocabulary provides terms for processing, purpose, personal data, technical and
organizational measures, legal bases, and risk. NIST Privacy Framework provides outcome-oriented risk
management. PrivacyAware uses a smaller executable model and should maintain documented mappings;
it must not imply that schema validation establishes regulatory compliance.

## De-identification and privacy-risk evaluation

NIST SP 800-188, statistical disclosure-control literature, ARX, Anonymeter, and TAPAS show that
privacy assessment is conditional on the data, release model, adversary, auxiliary information,
metrics, and transformations. Consequently:

- evidence scope and threat model are mandatory for empirical evaluations;
- uncertainty, baseline, and control remain first-class fields;
- a failed attack is not proof of anonymity;
- classification evidence cannot substitute for a disclosure-risk evaluation;
- transformation does not automatically preserve an upstream conclusion.

## Differential privacy

NIST SP 800-226, OpenDP, SmartNoise, and established research distinguish the mathematical
definition from implementation and deployment evidence. PrivacyAware records epsilon, delta,
neighbor relation, privacy unit, contribution bounds, mechanism, accountant, composition, scope,
and limitations. It does not re-prove a claim or implement a new accountant.

## Policy and telemetry patterns

OPA separates policy decision from enforcement and produces auditable decisions; its decision logs
can themselves contain sensitive inputs. OpenTelemetry demonstrates a vendor-neutral, extensible
signal model with stable semantic conventions. PrivacyAware applies these design lessons by keeping
policy deterministic, outputting an explicit request digest, using namespaced extensions, and
excluding raw production data from normal evidence.

## Proposed research contribution

“Context-Aware Privacy Evidence Lineage and Continuous Assurance” remains a hypothesis. The research
question is whether typed, version-bound, context-dependent claims can be invalidated or reassessed
through transformation events without increasing false acceptance. Work must compare against W3C
PROV, information-flow control, policy propagation, assurance cases, data lineage, and privacy
provenance literature before any novelty claim.

## Conservative conclusion

The initial specification is a pragmatic profile built from known ideas. Its value must be evaluated
through interoperability, reproducibility, and false-assurance tests. Its most important design
choice is semantic separation: integrity is not truth; trust is not authorization; evidence is not
certification; a policy pass is contextual rather than universal.
