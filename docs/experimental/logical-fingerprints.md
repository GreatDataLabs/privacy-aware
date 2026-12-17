# Experimental logical-content fingerprints

Physical fingerprints bind exact bytes. Schema fingerprints bind a representation-specific schema.
The experimental logical-content fingerprint is a third, independent identity signal for typed
tabular rows. It does not replace either physical or schema identity.

The `0.1-experimental` profile requires an ordered list of named columns and explicit logical types:
string, integer, decimal, boolean, date, or timestamp. It defines null tokens, nullability, optional
decimal scale, and a maximum row count. Canonicalization:

- normalizes strings to Unicode NFC;
- rejects integer leading zeros and non-finite decimals;
- normalizes timestamps to UTC with microsecond precision;
- ignores row order while preserving duplicate multiplicity; and
- includes the complete profile in the digest.

CSV and Parquet inputs can therefore match only when the declared types and values are equivalent
under the exact profile. Ambiguous coercion fails. Column order in the source is irrelevant, but the
profile column order is part of the canonicalization contract.

This implementation sorts encoded rows in memory and defaults to a one-million-row limit. It is a
research prototype, not a collision-proof proof of semantic equivalence for arbitrary formats,
floating-point values, nested data, locale-specific text, or evolving schemas. Use the physical
fingerprint for enforcement unless a reviewed consumer policy explicitly accepts this experimental
signal.

```console
privacy-aware fingerprint dataset.csv --logical-profile logical-profile.json --json
```
