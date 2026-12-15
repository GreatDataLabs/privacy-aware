# Open Privacy Evidence Specification 0.1 conformance fixtures

Files under `valid/` MUST pass both the normative JSON Schema and the typed semantic
validation in `PassportDocument`. Files under `invalid/` MUST be rejected by at least one
of those layers. These fixtures are intentionally small and use only artificial metadata.

Run them with:

```console
pytest tests/conformance
```
