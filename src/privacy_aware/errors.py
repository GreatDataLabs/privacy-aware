"""Public exception hierarchy."""


class PrivacyAwareError(Exception):
    """Base class for expected SDK failures."""


class ValidationError(PrivacyAwareError):
    """A document failed structural or semantic validation."""


class FingerprintError(PrivacyAwareError):
    """A dataset could not be fingerprinted safely."""


class EvidenceError(PrivacyAwareError):
    """Evidence could not be normalized or validated."""


class SigningError(PrivacyAwareError):
    """Signing or signature verification failed."""


class TrustEnrollmentError(PrivacyAwareError):
    """Consumer trust enrollment failed without changing trust policy."""


class PolicyError(PrivacyAwareError):
    """A policy is invalid or could not be evaluated."""


class BundleSecurityError(PrivacyAwareError):
    """A bundle violates a security limit or path rule."""
