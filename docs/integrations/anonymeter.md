# Anonymeter adapter

The default adapter imports a portable JSON snapshot and does not require Anonymeter. This keeps
the verifier lightweight and prevents the import path from receiving original private data. A
separate optional command can execute the native tool when an evaluator intentionally supplies the
three datasets.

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

# Native execution

Install the optional dependency and run the actual Anonymeter evaluator through the CLI:

```bash
python -m pip install "privacy-aware[anonymeter]"
privacy-aware evidence anonymeter-singling-out \
  --original original.csv --synthetic synthetic.csv --control control.csv \
  --scope "named release and evaluated columns" \
  --n-attacks 100 --output anonymeter-evidence.json
```

This path calls `anonymeter.evaluators.SinglingOutEvaluator` and retains aggregate rates, counts,
uncertainty, version, configuration, threat model, and limitations. It deliberately omits source
rows, attack predicates, column names, and detected values. Anonymeter 1.1.0's NumPy constraint is
not installable from wheels on Python 3.13; the actual-dependency CI boundary therefore runs on
Python 3.12. The import-only adapter remains usable on Python 3.13.
