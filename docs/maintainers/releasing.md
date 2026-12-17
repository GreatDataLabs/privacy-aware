# Release process

PrivacyAware has not been published to production PyPI. Before the first release, maintainers
must reserve the intended package name, complete professional trademark review, and configure a
protected `pypi` GitHub environment with PyPI Trusted Publishing.

1. Confirm the changelog, version, schema compatibility statement, and conformance fixtures.
2. Run `ruff check .`, `ruff format --check .`, `mypy`, the coverage-gated test suite,
   `python -m build`, and `python -m twine check dist/*` from a clean checkout.
3. Create a signed, annotated version tag and have a second maintainer review the tag and commit.
4. Run the `release-candidate` workflow with publishing disabled. Retain its wheel, source archive,
   CycloneDX SBOM, and GitHub build-provenance attestation for review.
5. Install the wheel into a clean environment and run the documented artificial-data flow.
6. Only after review, rerun the workflow on the intended tagged commit with
   `publish_to_pypi=true`. The protected environment should require explicit maintainer approval.

The workflow never publishes on push, pull request, or tag creation alone. PyPI API tokens are not
used. Package signing/provenance establishes build origin and integrity; it does not certify the
scientific or legal validity of passport evidence.

Use the [initial release checklist](release-checklist.md) for the full go/no-go evidence and the
[identity-clearance record](identity-clearance.md) before enabling any publishing input.
