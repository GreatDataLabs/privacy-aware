# Terminology

- **Asset:** a versioned data or AI input such as a file, directory, table snapshot, data product,
  training/evaluation dataset, or RAG source.
- **PrivacyPassport:** a portable document binding an asset, processing context, evidence, claims,
  governance, and attestations.
- **Evidence:** an observation or declaration from a named evaluator with scope, status, result, and
  limitations.
- **Claim:** an issuer assertion bound to an asset version and supporting evidence.
- **Context:** the purpose, consumer, destination, sharing model, sensitivity, and governance
  conditions under which evidence is evaluated.
- **Integrity:** whether bytes and bindings match. Integrity is not scientific truth.
- **Trust:** whether the consumer recognizes an issuer/key association.
- **Authorization:** whether that trusted issuer may attest a role, claim type, and scope.
- **Applicability:** whether evidence and claims cover the asset and requested context.
- **Indeterminate:** the verifier lacks enough current, applicable evidence to decide. It does not
  mean low risk.
- **Release gate:** a deterministic decision for one request; it is not universal certification.
