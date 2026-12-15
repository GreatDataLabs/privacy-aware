# Contributing

PrivacyAware welcomes focused issues, research corrections, conformance fixtures, adapters,
and implementation changes.

1. Open an issue for protocol semantics or breaking API changes.
2. Create a branch and install `python -m pip install -e ".[dev,parquet]"`.
3. Add tests for positive, negative, and claim-boundary behavior.
4. Run `ruff check .`, `ruff format --check .`, `mypy`, and `pytest`.
5. Update the specification or an ADR when behavior changes.

Never include real sensitive data, credentials, signing keys, proprietary evaluation reports, or
unlicensed datasets. Fixtures must be artificial or clearly licensed. Claims about privacy,
standards, compliance, adoption, or performance require a verifiable source or reproducible
result.

Contributions are licensed under Apache-2.0. The project uses review rather than a separate CLA
at this stage.
