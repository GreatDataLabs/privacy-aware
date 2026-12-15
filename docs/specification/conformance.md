# Conformance

A conforming producer emits JSON accepted by the bundled Draft 2020-12 schema and semantic
model, includes an exact artifact or directory-manifest digest, preserves evidence kinds and
limitations, and follows Open Privacy Evidence attestation binding rules when signing.

A conforming verifier rejects unsupported versions and malformed inputs, recomputes supplied
artifact hashes, verifies DSSE signatures and passport/subject bindings, and reports signature,
trust, freshness, evidence, and policy dimensions independently. Missing evidence is never
reported as successful evidence.

Fixtures under `specification/conformance/` are normative examples for this implementation.
Cross-language RFC 8785 and DSSE test vectors remain a 0.2 milestone.
