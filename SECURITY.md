# Security policy

## Supported versions

The project is pre-release. Security fixes are applied to the latest commit; no released version
currently carries a support guarantee.

## Reporting

Do not file a public issue for a vulnerability that could enable signature bypass, trust-store
bypass, archive exploitation, arbitrary file access, key disclosure, or materially false policy
acceptance. Use GitHub's private vulnerability reporting for this repository. If that channel is
unavailable, contact the maintainers through the organization profile without including secrets
in the first message.

Include affected version/commit, reproduction, impact, and suggested mitigation. Do not include
real personal data or private keys.

## Operational guidance

- Keep signing keys outside repositories and CI logs; prefer a managed signer for production.
- Review and protect consumer trust stores and policies as security-sensitive configuration.
- Treat every passport, bundle, report, extension, and public key as untrusted input.
- Run verification in a least-privilege environment and do not auto-extract bundle attachments.

See the [threat model](docs/security/threat-model.md) for scoped controls and residual risks.
