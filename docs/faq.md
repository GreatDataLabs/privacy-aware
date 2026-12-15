# Frequently asked questions

## Does a valid PrivacyPassport prove that data is anonymous?

No. It shows which checks passed and which evidence and claims were supplied. An anonymity
conclusion requires an appropriate methodology, scope, threat model, and review.

## Is PrivacyAware a NIST or regulatory certification?

No. Documentation maps design concepts to public NIST guidance; NIST does not endorse this project.

## Why not use one privacy score?

Classification, access control, empirical risk, formal DP claims, and independent review answer
different questions. A universal score would hide missing evidence and assumptions.

## Why is a trusted signature sometimes unauthorized?

A known producer may attest provenance without being allowed to claim independent review. Trust and
authority are separate consumer decisions.

## Does the core upload data?

No. Core registration, verification, policy, and reporting are local and make no network calls.

## What should happen on `INDETERMINATE`?

Route the request to review or deny it according to policy. Never coerce it to `PASS` silently.

## Can a passport survive a transformation?

The asset binding cannot be reused automatically. Transformation-aware claim preservation is future
research; default to reassessment.
