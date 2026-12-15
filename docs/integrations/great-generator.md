# Great-Generator integration design

Status: designed, not implemented in 0.1.0a1.

The inspected Great-Generator 0.1.8 API returns pandas/Spark objects from schema, relational,
domain, Unity Catalog metadata, dbt, JSON Schema, and data-dictionary workflows. Changing those
return types would create compatibility risk. A future optional `privacy_aware.integrations`
wrapper should therefore:

1. call the existing public generation API;
2. export through an explicit caller-selected path/format;
3. capture generator version, schema/configuration digest, seed, row count, and declared method;
4. set private-data-use stages to false only when the actual pathway establishes that fact;
5. fingerprint the exported artifact; and
6. return a separate `(generated_result, passport)` integration result.

Schema-driven output must not be labeled zero-risk or differentially private. Great-Generator
remains optional; PrivacyAware has no runtime dependency on it.
