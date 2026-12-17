package privacyaware

import rego.v1

default release := {"allow": false, "reasons": ["release requirements were not satisfied"]}

required_dimensions := [
    "spec_validity",
    "asset_integrity",
    "evidence_integrity",
    "signature_validity",
    "attestation_binding",
    "issuer_trust",
    "issuer_authorization",
    "revocation_status",
    "evidence_completeness",
    "evidence_freshness",
    "assessment_applicability",
    "claim_consistency",
]

release := {"allow": true, "reasons": ["all required assurance dimensions are valid"]} if {
    input.context_version == "0.1"
    every dimension in required_dimensions {
        input.verification_dimensions[dimension].status == "VALID"
    }
}
