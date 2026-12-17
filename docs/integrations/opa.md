# Open Policy Agent

PrivacyAware can export a versioned assurance context and pass it to an independently installed OPA
runtime. The core package does not download OPA, does not treat Rego availability as evidence, and
does not silently fall back to the native policy engine.

```console
privacy-aware policy context \
  --passport passport.json \
  --asset dataset.parquet \
  --trust-store consumer-trust.json \
  --purpose approved-research \
  --destination controlled-lab \
  --output assurance-context.json

privacy-aware policy opa-evaluate \
  --context assurance-context.json \
  --rego examples/opa/release.rego \
  --query data.privacyaware.release \
  --json
```

The query must return either a boolean or an object containing a boolean `allow` field and an
optional non-empty `reasons` array. An undefined query returns `INDETERMINATE`. A missing runtime,
timeout, non-zero process result, malformed JSON, or unsupported result shape returns `ERROR`.
Callers should fail closed for every result other than `PASS`.

The context binds the passport, exact asset version, evidence manifest, and supplied consumer trust
configuration. Rego policy identity is reported separately as a SHA-256 digest of the policy file.
The example is a portable contract test, not evidence that an external OPA deployment was executed.
