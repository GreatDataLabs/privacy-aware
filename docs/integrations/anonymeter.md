# Anonymeter adapter

The adapter imports a portable JSON snapshot; it does not require or execute Anonymeter. This
keeps the verifier lightweight and prevents the adapter from receiving original private data.

Required fields are `evaluation_type` (`singling_out`, `linkability`, or `inference`),
`anonymeter_version`, `observed_at`, `scope`, `threat_model`, a non-empty
`adversary_assumptions` array, and a numeric `risk` in `[0, 1]`. An object risk may include
`value` and `confidence_interval`. Optional fields preserve main, control, and baseline attacks,
configuration, sample counts, uncertainty, native results, expiry, and limitations.

The adapter adds the source report's exact SHA-256 fingerprint and a standard limitation: an
attack-based result is conditional evidence, not proof of anonymity or differential privacy.
It never converts the risk value to epsilon.

See `examples/anonymeter-singling-out.json`. Its values are illustrative and are not benchmark
results.
