# Python API overview

```python
from privacy_aware import (
    PrivacyAsset,
    PrivacyPassport,
    evaluate_release,
    import_evidence,
    verify,
)
```

- `PrivacyAsset.from_file(...)` registers and fingerprints one asset version.
- `PrivacyPassport.create(...)` binds the asset to a processing context and issuer.
- `passport.add_evidence(...)` normalizes a supported evidence export.
- `passport.add_claim(...)` attaches an evidence-backed, version-bound claim.
- `passport.sign(...)` appends an Ed25519 DSSE attestation.
- `verify(...)` returns independent verification dimensions.
- `evaluate_release(...)` evaluates a context-bound request.
- `decision.require_pass()` raises when the result is not `PASS`.

Models are strict Pydantic v2 models: unknown fields are rejected, timestamps require timezones, and
assignment is validated. The JSON Schemas remain the language-independent contract.
