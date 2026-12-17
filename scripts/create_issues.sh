#!/usr/bin/env bash
set -euo pipefail

# Dry-run by default. Remote writes require an explicit --apply after review.
apply=false
if [[ "${1:-}" == "--apply" ]]; then apply=true; fi

create_issue() {
  local title="$1" labels="$2" milestone="$3" body="$4"
  if [[ "$apply" == true ]]; then
    gh issue create --title "$title" --label "$labels" --milestone "$milestone" --body "$body"
  else
    printf 'DRY RUN: %s | labels=%s | milestone=%s\n' "$title" "$labels" "$milestone"
  fi
}

create_issue "IR-01 Independent assurance reviews" \
  "priority:p0,area:security,area:science,area:adoption" "initial-public-release" \
  "Obtain commit-bound independent privacy-science, application-security/cryptographic, and enterprise-adopter reviews. Publish scope, methods, findings, dispositions, and limitations; no unresolved critical/high finding."
create_issue "IR-02 Professional identity and trademark clearance" \
  "priority:p0,area:release" "initial-public-release" \
  "Complete counsel-reviewed exact/similar mark and common-law clearance; approve and reserve distribution/import/domain names; record a fallback rename plan."
create_issue "IR-03 Raise trust-critical branch coverage to 95%" \
  "priority:p0,area:security,area:release" "initial-public-release" \
  "Reach 95% branch coverage for signing, verification, policy, bundle, enforcement, and publication paths, including rollback and malformed-input cases."
create_issue "IR-04 Resolve Anonymeter Python 3.13 incompatibility" \
  "priority:p1,area:science,area:interop,area:release" "initial-public-release" \
  "Validate the actual native dependency on every advertised Python or narrow metadata/docs explicitly; prohibit silent CI skips."
create_issue "PA-01 Consumer trust bootstrap profiles" \
  "priority:p1,area:security,area:adoption" "private-alpha" \
  "Implement authenticated enrollment, rotation, revocation, ownership, and negative substitution/replay cases for one pilot environment."
create_issue "PA-02 Evidence publication and redaction profile" \
  "priority:p1,area:security,area:adoption" "private-alpha" \
  "Define public/restricted/withheld bundles, deterministic redaction manifests, and tests excluding raw records and detected values."
create_issue "PA-03 Representative performance budgets" \
  "priority:p1,area:adoption,area:release" "private-alpha" \
  "Set latency, memory, and artifact-size budgets on pilot hardware; retain three-run evidence and document scaling limits."
create_issue "IN-01 Genuine Databricks immutable-snapshot adapter" \
  "priority:p2,area:interop" "enterprise-interop" \
  "After release gates, implement immutable Delta/table identity, safe tags, error tests, mocked contracts, and an authorized live run."
create_issue "IN-02 OPA/Rego policy interoperability" \
  "priority:p2,area:interop,area:security" "enterprise-interop" \
  "After release gates, implement normalized input, four outcomes, stable reasons, local/endpoint adapters, and fail-closed error tests."
create_issue "IN-03 Typed Privacy Evidence Lineage prototype" \
  "priority:p2,area:science,area:interop" "enterprise-interop" \
  "After independent review, implement typed graph and conservative transformation outcomes with counterexamples and impact analysis."
create_issue "CA-01 Evidence lifecycle and reassessment events" \
  "priority:p3,area:security,area:interop" "continuous-assurance" \
  "After lineage, implement bounded expiry/revocation/policy/trust triggers, historical decisions, and retention controls."
