# Open Privacy Evidence Specification

This directory contains the proposed, vendor-neutral specification stewarded with the PrivacyAware
reference implementation. Version 0.1 is alpha and is not an internationally recognized standard.

- Normative text: [`v0.1/README.md`](v0.1/README.md)
- Positive and negative fixtures: [`conformance/`](conformance/)
- Machine-readable schemas: [`../src/privacy_aware/schemas/v0.1/`](../src/privacy_aware/schemas/v0.1/)

The Python SDK validates against the same schema files included in the wheel. Independent
implementations should use the conformance fixtures and must preserve the interpretation boundaries
in the normative text.
