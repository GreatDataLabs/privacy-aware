# Microsoft Presidio summary adapter

The default adapter consumes a deliberately aggregate JSON summary. A separate optional command
runs actual Presidio built-in recognizers and writes that same safe aggregate profile.

```bash
python -m pip install "privacy-aware[presidio]"
privacy-aware evidence presidio-scan \
  --dataset artificial-customers.csv \
  --scope "public artificial customer dataset; all fields" \
  --output presidio-summary.json
```

The native path executes Presidio's `EmailRecognizer` and `PhoneRecognizer` without copying source
text, matched values, snippets, column names, or row identifiers to the report. It is classification
evidence, not a disclosure-risk evaluation or proof of anonymity.

Required fields:

```json
{
  "presidio_version": "2.2.360",
  "observed_at": "2026-12-15T12:00:00Z",
  "scope": "approved 500-row sample",
  "language": "en",
  "entity_counts": {"EMAIL_ADDRESS": 4, "PHONE_NUMBER": 1},
  "records_scanned": 500,
  "analyzer_configuration": {"score_threshold": 0.7},
  "limitations": ["Only the approved sample was scanned."]
}
```

Import it with:

```bash
privacy-aware evidence import \
  --passport passport.json \
  --report presidio-summary.json \
  --adapter presidio
```

The result is mechanically collected `data_classification` evidence. It is not an anonymity claim.
Non-detection does not prove that identifiers are absent; results depend on recognizers, language,
thresholds, custom configuration, and scanned scope.

To reduce leakage, the adapter accepts only documented top-level fields and a small configuration
allowlist (`score_threshold`, recognizer/entity names, configuration digest, NLP engine, and context-
enhancement flag). It recursively rejects keys such as `text`, `value`, `snippet`, `matched_text`,
and `raw_record`. Sensitive custom recognizer patterns or deny lists must remain outside the export.
