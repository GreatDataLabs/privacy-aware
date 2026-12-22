# Open Privacy Evidence Specification 0.1

Status: proposed alpha specification. It is not an internationally recognized standard.

The key words MUST, MUST NOT, REQUIRED, SHOULD, SHOULD NOT, and MAY are interpreted as in BCP 14.

## PrivacyPassport document

A passport is a JSON object conforming to the bundled Draft 2020-12 schema. It contains:

- stable passport identity and timestamp;
- one asset identity and immutable version binding;
- one processing context;
- optional generation provenance;
- governance and revocation metadata;
- zero or more typed evidence records, claims, and DSSE attestations;
- namespaced extensions.

Timestamps MUST include a timezone and are normalized to UTC. Digests use lowercase SHA-256
hexadecimal. Extension keys use reverse-DNS namespaces. Producers MUST NOT include secrets, private
keys, credentials, raw private records, or identifying examples.

## Asset identity

An asset declares ID, name, type, version, format, created time, assessment scope, ownership and
stewardship references, upstream/downstream references, and optional platform identifiers. It MUST
have an exact artifact/directory fingerprint or a non-empty immutable snapshot identifier. A schema
fingerprint alone is not an immutable version binding.

`artifact_bytes` hashes exact bytes. `directory_manifest` hashes the RFC 8785 canonical form of the
ordered manifest. `schema` hashes a versioned structural representation. Logical equality across
encodings is undefined in 0.1.

## Processing context

The context records purpose, destination, consumer identity/class, distribution, sharing,
jurisdictions, data categories, sensitivity, retention, and policy references. Release decisions
MUST bind the asset ID/version and supplied context. An approval for one context MUST NOT be inferred
to apply to another.

## Evidence

Kinds are `formal_privacy_claim`, `empirical_evaluation`, `diagnostic`, and
`governance_declaration`. Categories cover classification, minimization, direct identifier removal,
pseudonymization, anonymization, masking/tokenization, disclosure-risk assessment, differential
privacy, synthetic provenance, access control, purpose restriction, retention/deletion, sharing
approval, PET execution, independent assessment, human review/exception, and `other`.

States are `NOT_ASSESSED`, `SELF_DECLARED`, `MECHANICALLY_COLLECTED`,
`EMPIRICALLY_EVALUATED`, `FORMAL_CLAIM_DOCUMENTED`, `INDEPENDENTLY_REVIEWED`, `INCONCLUSIVE`,
`EVIDENCE_EXPIRED`, `EVIDENCE_REVOKED`, `CONFLICTING`, `UNSUPPORTED`, and
`UNKNOWN_APPLICABILITY`. Consumers MUST NOT impose a universal maturity score.

Every record declares evaluator/version, time, scope, state, category, result, and limitations. A
record may additionally declare its assessment method, exact assessed asset ID/version, explicit
supporting evidence IDs, evaluator identity, and an independence assertion. These fields are
optional for document compatibility, but a consumer policy MAY require them.

Substantive empirical evidence requires an empirical assessment method, numeric measurements,
positive sample size, threat model, adversary assumptions, assessment scope, and exact asset
binding. A failed attack MUST NOT be interpreted as proof of anonymity. Formal DP evidence records the definition,
privacy unit, neighboring relation, contribution bounds, mechanism, accountant, composition, scope,
issuer, review status, and limitations. Numeric epsilon/delta alone are insufficient.

An independent-review status or evaluator identity string does not establish independence. When a
consumer requires authenticated independent review, an authorized attestation MUST bind the named
evaluator to the evidence and exact asset scope, and the evaluator MUST be distinct from the
producer under the consumer's trust configuration.

Visibility is public, restricted, or withheld. Withheld evidence MUST identify unavailable fields.
Missing or withheld evidence MUST NOT be interpreted as absence of risk.

## Claims

A claim binds its ID/type/scope to the passport asset ID and version, issuer, supporting evidence
IDs, assumptions, limitations, applicability conditions, issuance/expiry, review, supersession, and
revocation. Evidence and claim IDs MUST be unique. Referenced evidence MUST exist.

## Attestations and trust

The signed statement type is `https://in-toto.io/Statement/v1`; the predicate type is the versioned
PrivacyAware predicate URI. Subjects bind exact asset fingerprints. The predicate binds the RFC 8785
passport digest excluding attestations, issuer, times, purpose, issuer role, claim types, and scope.
The envelope payload type is `application/vnd.in-toto+json` and the current algorithm is Ed25519.

Signature validity, passport/asset binding, issuer identity, trust, authorization, freshness,
revocation, evidence completeness, evidence substantiation, applicability, claim consistency,
review, and policy acceptance MUST remain independently reportable.

## Policy and decisions

Policies are deterministic JSON/YAML conforming to the policy schema. A decision is `PASS`, `FAIL`,
`INDETERMINATE`, or `ERROR` and contains rule results, the release request, and its canonical SHA-256
digest. Mandatory unknown or missing evidence MUST NOT silently become `PASS`.

Substantive evidence requirements MUST be satisfied by one qualifying record or by evidence records
that it explicitly links. Consumers MUST NOT combine unrelated records or interpret the status
vocabulary as a universal ordinal assurance hierarchy.

`PASS` means that verified, applicable evidence satisfies the defined consumer policy for the
specified asset and release context. It does not establish universal privacy, anonymity, safety, or
regulatory compliance. Enforcement MUST block every outcome other than an applicable, valid
`PASS`.

## Bundle

A `.ppass` bundle contains `passport.json`, `manifest.json`, and optional evidence/report entries.
Manifest paths are relative POSIX paths without traversal, backslashes, links, or duplicates.
Verifiers enforce entry, compressed/uncompressed size, and ratio limits without extracting files.

## Compatibility

Implementations reject unsupported major versions. Additive fields require a compatible schema and
semantics. Unknown extensions are data, never instructions, and cannot override normative fields.
