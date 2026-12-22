# Initial release checklist

This checklist is evidence for a release decision, not permission to publish. Production PyPI and
TestPyPI uploads require a separately authorized maintainer action.

## Source and review

- [ ] Release commit is identified, pushed, protected, and has no uncommitted source changes.
- [ ] All mandatory external review materials are present and their commit applicability is recorded.
- [ ] Privacy-science, application-security/cryptographic, enterprise-adopter, and release-engineering
      reviews have independent named owners and no unresolved critical findings.
- [ ] Preliminary naming review has been replaced by professional clearance and the distribution
      name/domain decisions are recorded.

## Executable gates

- [ ] Python 3.10-3.13 CI, Ruff, format, strict Mypy, overall branch coverage, and strict docs are
      green; trust-critical signing, verification, policy, bundle, enforcement, and publication
      paths meet the documented 95% branch target or have owner-approved, time-bounded exceptions.
- [ ] Published Great-Generator 0.1.8 public API behavior and directory/overwrite failure modes pass.
- [ ] Python 3.13 native Presidio boundary passes with no unexpected skips and a clean dependency audit.
- [ ] Anonymeter native execution remains excluded from release evidence until its PyArrow dependency
      can consume a non-vulnerable release; portable Anonymeter export import remains supported.
- [ ] Commit-bound adversarial results have zero false acceptance in declared scenarios.
- [ ] Performance evidence records parameters/environment and stays within reviewed deployment budgets.
- [ ] Release-gate success and tampering, expiry, missing evidence, context reuse, trust substitution,
      decision-tamper, and TOCTOU failures are retained as CI artifacts.
- [ ] Dependency audit is clean or every exception has a time-bounded owner-approved rationale.

## Package and supply chain

- [ ] `python -m build` and `python -m twine check dist/*` pass from a clean checkout.
- [ ] Wheel and sdist contents contain licenses, schemas, typing marker, docs, examples, and no secrets.
- [ ] Wheel installs in a new environment and the CLI/version, schema loading, native demo, and
      existing-dataset onboarding smoke tests pass.
- [ ] CycloneDX SBOM and GitHub build-provenance attestation are retained with exact artifact digests.
- [ ] A signed annotated tag has two-maintainer review and matches the built commit.

## TestPyPI rehearsal (only after explicit authorization)

1. Build once in the protected workflow with publishing disabled and download that exact artifact.
2. Upload the reviewed artifact to TestPyPI using a protected environment/Trusted Publisher configured
   for TestPyPI; do not rebuild between review and upload.
3. Install from TestPyPI in a clean environment while resolving dependencies from production PyPI:

   ```bash
   python -m pip install --index-url https://test.pypi.org/simple/ \
     --extra-index-url https://pypi.org/simple/ privacy-aware==VERSION
   privacy-aware --version
   ```

4. Repeat CLI, schema, Great-Generator, and native-evidence smoke tests and record artifact digests.

## Decision

- `READY_FOR_PUBLIC_ALPHA` requires every mandatory checkbox and no unresolved release
  blocker.
- `READY_FOR_PRIVATE_ALPHA` permits explicitly scoped invited evaluation with documented blockers,
  no public package publication, and no production assurances.
- `RELEASE_BLOCKED` applies when a mandatory technical or governance gate is missing or failing.
