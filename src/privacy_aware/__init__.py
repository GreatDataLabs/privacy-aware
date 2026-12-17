"""PrivacyAware public API."""

from importlib.metadata import PackageNotFoundError, version

from .asset import PrivacyAsset
from .assurance import AssuranceContext, OpaDecision, build_assurance_context, evaluate_opa
from .bundles import create_bundle, verify_bundle
from .evidence import import_evidence
from .fingerprints import inspect_asset, inspect_dataset
from .logical_fingerprints import (
    LogicalColumn,
    LogicalFingerprintProfile,
    fingerprint_logical_table,
)
from .models import (
    AssetIdentity,
    AssetType,
    CheckStatus,
    EvidenceCategory,
    EvidenceKind,
    EvidenceRecord,
    EvidenceStatus,
    GenerationMethod,
    PassportDocument,
    PolicyDecision,
    PolicyStatus,
    PrivacyClaim,
    ProcessingContext,
    ReleaseRequest,
    VerificationResult,
)
from .passport import PrivacyPassport
from .policy import evaluate_policy, evaluate_release
from .trust import EnrollmentMode, enroll_issuer
from .verification import verify

try:
    __version__ = version("privacy-aware")
except PackageNotFoundError:  # pragma: no cover - source tree without installation
    __version__ = "0.1.0a1"

__all__ = [
    "AssetIdentity",
    "AssetType",
    "AssuranceContext",
    "CheckStatus",
    "EvidenceCategory",
    "EvidenceKind",
    "EvidenceRecord",
    "EvidenceStatus",
    "GenerationMethod",
    "LogicalColumn",
    "LogicalFingerprintProfile",
    "EnrollmentMode",
    "OpaDecision",
    "PassportDocument",
    "PolicyDecision",
    "PolicyStatus",
    "PrivacyAsset",
    "PrivacyClaim",
    "PrivacyPassport",
    "ProcessingContext",
    "ReleaseRequest",
    "VerificationResult",
    "__version__",
    "create_bundle",
    "build_assurance_context",
    "enroll_issuer",
    "evaluate_policy",
    "evaluate_opa",
    "evaluate_release",
    "fingerprint_logical_table",
    "import_evidence",
    "inspect_asset",
    "inspect_dataset",
    "verify",
    "verify_bundle",
]
