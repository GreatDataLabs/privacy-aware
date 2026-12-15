"""PrivacyAware public API."""

from importlib.metadata import PackageNotFoundError, version

from .asset import PrivacyAsset
from .bundles import create_bundle, verify_bundle
from .evidence import import_evidence
from .fingerprints import inspect_asset, inspect_dataset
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
from .verification import verify

try:
    __version__ = version("privacy-aware")
except PackageNotFoundError:  # pragma: no cover - source tree without installation
    __version__ = "0.1.0a1"

__all__ = [
    "AssetIdentity",
    "AssetType",
    "CheckStatus",
    "EvidenceCategory",
    "EvidenceKind",
    "EvidenceRecord",
    "EvidenceStatus",
    "GenerationMethod",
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
    "evaluate_policy",
    "evaluate_release",
    "import_evidence",
    "inspect_asset",
    "inspect_dataset",
    "verify",
    "verify_bundle",
]
