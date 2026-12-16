# Great-Generator 0.1.8

Status: implemented and exercised against the real package boundary.

PrivacyAware provides opt-in companion functions for Great-Generator's public
`generate_from_schema`, `generate_relational`, and generation-manifest APIs. Great-Generator 0.1.8
has two observed export surfaces under the same version: the published PyPI wheel exposes
`export_data`, while the inspected repository commit also exposes `export_dataset`. The bridge
supports both without altering existing Great-Generator signatures or return types.

```python
from privacy_aware.integrations.great_generator import (
    GreatGeneratorPrivacyConfig,
    SigningConfig,
    generate_from_schema_with_passport,
)

result = generate_from_schema_with_passport(
    "customer_id int, email string",
    rows=100,
    seed=42,
    privacy_config=GreatGeneratorPrivacyConfig(
        output_dir="release",
        dataset_name="customers",
        dataset_version="1",
        purpose="software_testing",
        destination="nonproduction",
        issuer_id="producer",
        signing=SigningConfig(
            private_key_path="producer-private.pem",
            issuer_id="producer",
        ),
    ),
)
```

The result contains the generated DataFrame(s), exported file or directory, PrivacyPassport, and a
privacy-safe generation manifest. The passport records:

- exact artifact/directory and schema digests;
- Great-Generator name and version;
- generation method and canonical configuration digest;
- source-data classification and declared private-data/training usage;
- producer assumptions, privacy-mechanism status, and limitations;
- self-declared generation provenance plus optional imported empirical evidence; and
- an optional Ed25519 attestation over the completed passport.

Schema-only generation is declared `not_evaluated` for a privacy mechanism. It is never promoted to
a formal differential-privacy, anonymity, or independent-review claim. The generated evidence is
`SELF_DECLARED` unless a separate adapter imports an empirical assessment.

Signing is disabled unless the caller supplies `SigningConfig`. The integration never creates a
persistent key, reads ambient signing credentials, or embeds secrets. Runnable schema, relational,
unsigned, signed, insufficient-evidence, modified-data, empirical-evidence, and unauthorized-purpose
scenarios are covered in `tests/integration/test_great_generator.py`.

CI installs the published PyPI wheel and therefore exercises the `export_data` path. The repository
API path remains supported for source checkouts that expose `export_dataset`.

Great-Generator commit `1d4ef6f381751cd927117da56ac9a85f50fa3e25` did not contain native producer
hooks. The checked patch in `integrations/great-generator` exposes the companion functions upstream;
it passed `git apply --check` but was not applied or pushed. Its optional dependency also depends on
a publishable PrivacyAware distribution, which remains an external release action.
