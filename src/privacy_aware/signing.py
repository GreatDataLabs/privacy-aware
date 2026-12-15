"""Ed25519 DSSE signing and offline trust evaluation."""

from __future__ import annotations

import base64
import binascii
import hashlib
import os
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from .constants import DSSE_PAYLOAD_TYPE, IN_TOTO_STATEMENT_TYPE, PREDICATE_TYPE
from .errors import SigningError
from .jsonutil import canonicalize, loads_json
from .models import Attestation, PassportDocument, TrustStore


@dataclass(frozen=True)
class AttestationVerification:
    signature_valid: bool
    binding_valid: bool
    trusted: bool
    authorized: bool
    revoked: bool
    fresh: bool
    details: list[str] = field(default_factory=list)


def _public_der(key: Ed25519PublicKey) -> bytes:
    return key.public_bytes(
        encoding=serialization.Encoding.DER,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )


def key_id_for(key: Ed25519PublicKey) -> str:
    return f"sha256:{hashlib.sha256(_public_der(key)).hexdigest()}"


def _public_pem(key: Ed25519PublicKey) -> str:
    return key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    ).decode("ascii")


def generate_keypair(private_key_path: str | Path, public_key_path: str | Path) -> str:
    """Generate a new Ed25519 key pair without overwriting either path."""

    private_path = Path(private_key_path)
    public_path = Path(public_key_path)
    if private_path.exists() or public_path.exists():
        raise SigningError("Refusing to overwrite an existing key file")
    private_path.parent.mkdir(parents=True, exist_ok=True)
    public_path.parent.mkdir(parents=True, exist_ok=True)
    key = Ed25519PrivateKey.generate()
    private_bytes = key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    public_bytes = _public_pem(key.public_key()).encode("ascii")
    descriptor = os.open(private_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        with os.fdopen(descriptor, "wb") as stream:
            stream.write(private_bytes)
    except Exception:
        private_path.unlink(missing_ok=True)
        raise
    try:
        public_path.write_bytes(public_bytes)
    except Exception:
        private_path.unlink(missing_ok=True)
        raise
    return key_id_for(key.public_key())


def load_private_key(path: str | Path) -> Ed25519PrivateKey:
    try:
        value = serialization.load_pem_private_key(Path(path).read_bytes(), password=None)
    except (OSError, ValueError, TypeError) as exc:
        raise SigningError(f"Could not load private key: {exc}") from exc
    if not isinstance(value, Ed25519PrivateKey):
        raise SigningError("Only Ed25519 private keys are supported")
    return value


def load_public_key_pem(pem: str) -> Ed25519PublicKey:
    try:
        value = serialization.load_pem_public_key(pem.encode("ascii"))
    except (ValueError, TypeError, UnicodeError) as exc:
        raise SigningError(f"Could not load public key: {exc}") from exc
    if not isinstance(value, Ed25519PublicKey):
        raise SigningError("Only Ed25519 public keys are supported")
    return value


def _pae(payload_type: bytes, payload: bytes) -> bytes:
    return b"DSSEv1 %d %s %d %s" % (len(payload_type), payload_type, len(payload), payload)


def _signable_passport(document: PassportDocument) -> dict[str, Any]:
    return document.model_dump(mode="json", exclude={"attestations"})


def passport_digest(document: PassportDocument) -> str:
    return hashlib.sha256(canonicalize(_signable_passport(document))).hexdigest()


def _subjects(document: PassportDocument) -> list[dict[str, Any]]:
    subjects = []
    for fingerprint in document.asset.fingerprints:
        if fingerprint.kind.value not in {"artifact_bytes", "directory_manifest"}:
            continue
        subjects.append(
            {
                "name": f"{document.asset.name}:{fingerprint.scope}",
                "digest": {"sha256": fingerprint.digest},
            }
        )
    return subjects


def sign_document(
    document: PassportDocument,
    *,
    private_key_path: str | Path,
    issuer_id: str,
    expires_at: datetime | None = None,
    purpose: str = "privacy-aware-passport-issuance",
    issuer_role: str = "producer",
    claim_types: list[str] | None = None,
    scope: str | None = None,
    issued_at: datetime | None = None,
) -> Attestation:
    key = load_private_key(private_key_path)
    public = key.public_key()
    key_id = key_id_for(public)
    now = issued_at or datetime.now(timezone.utc)
    if now.tzinfo is None:
        raise SigningError("issued_at must include a timezone")
    if expires_at is not None and expires_at.tzinfo is None:
        raise SigningError("expires_at must include a timezone")
    bound_claim_types = claim_types
    if bound_claim_types is None:
        bound_claim_types = sorted({claim.claim_type for claim in document.claims})
    bound_scope = scope or document.asset.assessment_scope
    predicate = {
        "passportDigest": {"sha256": passport_digest(document)},
        "issuer": issuer_id,
        "issuedAt": now.isoformat().replace("+00:00", "Z"),
        "expiresAt": expires_at.isoformat().replace("+00:00", "Z") if expires_at else None,
        "purpose": purpose,
        "issuerRole": issuer_role,
        "claimTypes": bound_claim_types,
        "scope": bound_scope,
    }
    statement = {
        "_type": IN_TOTO_STATEMENT_TYPE,
        "subject": _subjects(document),
        "predicateType": PREDICATE_TYPE,
        "predicate": predicate,
    }
    payload = canonicalize(statement)
    signature = key.sign(_pae(DSSE_PAYLOAD_TYPE.encode("utf-8"), payload))
    envelope = {
        "payloadType": DSSE_PAYLOAD_TYPE,
        "payload": base64.b64encode(payload).decode("ascii"),
        "signatures": [{"keyid": key_id, "sig": base64.b64encode(signature).decode("ascii")}],
    }
    return Attestation(
        issuer_id=issuer_id,
        key_id=key_id,
        public_key_pem=_public_pem(public),
        issued_at=now,
        expires_at=expires_at,
        purpose=purpose,
        issuer_role=issuer_role,
        claim_types=bound_claim_types,
        scope=bound_scope,
        envelope=envelope,
    )


def _decode_base64(value: Any, field_name: str) -> bytes:
    if not isinstance(value, str):
        raise SigningError(f"{field_name} must be a base64 string")
    translated = value.replace("-", "+").replace("_", "/")
    translated += "=" * (-len(translated) % 4)
    try:
        return base64.b64decode(translated, validate=True)
    except (ValueError, binascii.Error) as exc:
        raise SigningError(f"Invalid base64 in {field_name}") from exc


def _trusted_key(
    attestation: Attestation,
    public_key: Ed25519PublicKey,
    trust_store: TrustStore | None,
) -> tuple[bool, bool, bool, str]:
    if trust_store is None:
        return False, False, False, "No trust store was supplied"
    for issuer in trust_store.issuers:
        if issuer.issuer_id != attestation.issuer_id:
            continue
        for key in issuer.keys:
            if key.key_id != attestation.key_id:
                continue
            try:
                trusted_public = load_public_key_pem(key.public_key_pem)
            except SigningError as exc:
                return False, False, False, f"Trust-store key is invalid: {exc}"
            if _public_der(trusted_public) != _public_der(public_key):
                return (
                    False,
                    False,
                    False,
                    "Trust-store key material does not match the attestation key",
                )
            if key.revoked:
                return False, False, True, "Trusted key is revoked"
            if key.valid_from and attestation.issued_at < key.valid_from:
                return False, False, False, "Attestation predates trusted key validity"
            if key.valid_until and attestation.issued_at > key.valid_until:
                return False, False, False, "Attestation postdates trusted key validity"
            role_allowed = (
                "*" in issuer.authorized_roles or attestation.issuer_role in issuer.authorized_roles
            )
            claim_types_allowed = "*" in issuer.authorized_claim_types or set(
                attestation.claim_types
            ).issubset(issuer.authorized_claim_types)
            scope_allowed = (
                "*" in issuer.authorized_scopes or attestation.scope in issuer.authorized_scopes
            )
            authorized = role_allowed and claim_types_allowed and scope_allowed
            if not authorized:
                return (
                    True,
                    False,
                    False,
                    "Issuer key is trusted but is not authorized for this role, claim set, and scope",
                )
            return (
                True,
                True,
                False,
                "Issuer key is trusted and authorized by the supplied trust store",
            )
        return False, False, False, "Issuer is present but the signing key is not trusted"
    return False, False, False, "Issuer is not present in the trust store"


def verify_attestation(
    attestation: Attestation,
    document: PassportDocument,
    *,
    trust_store: TrustStore | None = None,
    now: datetime | None = None,
) -> AttestationVerification:
    details: list[str] = []
    signature_valid = False
    binding_valid = False
    trusted = False
    authorized = False
    revoked = False
    current = now or datetime.now(timezone.utc)
    fresh = attestation.expires_at is None or current <= attestation.expires_at
    if not fresh:
        details.append("Attestation has expired")
    try:
        public = load_public_key_pem(attestation.public_key_pem)
        derived_key_id = key_id_for(public)
        if derived_key_id != attestation.key_id:
            raise SigningError("Attestation key_id does not match embedded public key")
        envelope = attestation.envelope
        if envelope.get("payloadType") != DSSE_PAYLOAD_TYPE:
            raise SigningError("Unexpected DSSE payload type")
        payload = _decode_base64(envelope.get("payload"), "payload")
        signatures = envelope.get("signatures")
        if not isinstance(signatures, list) or not signatures:
            raise SigningError("DSSE envelope has no signatures")
        matched = False
        for signature_entry in signatures:
            if (
                not isinstance(signature_entry, dict)
                or signature_entry.get("keyid") != attestation.key_id
            ):
                continue
            signature = _decode_base64(signature_entry.get("sig"), "signature")
            public.verify(signature, _pae(DSSE_PAYLOAD_TYPE.encode("utf-8"), payload))
            matched = True
            break
        if not matched:
            raise SigningError("No DSSE signature matched the attestation key")
        signature_valid = True
        details.append("DSSE Ed25519 signature is valid")

        statement = loads_json(payload)
        if not isinstance(statement, dict):
            raise SigningError("DSSE payload is not an in-toto statement object")
        if statement.get("_type") != IN_TOTO_STATEMENT_TYPE:
            raise SigningError("Unexpected in-toto statement type")
        if statement.get("predicateType") != PREDICATE_TYPE:
            raise SigningError("Unexpected Open Privacy Evidence predicate type")
        predicate = statement.get("predicate")
        if not isinstance(predicate, dict):
            raise SigningError("Open Privacy Evidence predicate is missing")
        if predicate.get("issuer") != attestation.issuer_id:
            raise SigningError("Predicate issuer does not match attestation issuer")
        expected_issued_at = attestation.issued_at.isoformat().replace("+00:00", "Z")
        expected_expires_at = (
            attestation.expires_at.isoformat().replace("+00:00", "Z")
            if attestation.expires_at
            else None
        )
        if predicate.get("issuedAt") != expected_issued_at:
            raise SigningError("Predicate issue time does not match the attestation")
        if predicate.get("expiresAt") != expected_expires_at:
            raise SigningError("Predicate expiry does not match the attestation")
        if predicate.get("purpose") != attestation.purpose:
            raise SigningError("Predicate purpose does not match attestation purpose")
        if predicate.get("issuerRole") != attestation.issuer_role:
            raise SigningError("Predicate role does not match attestation issuer role")
        if predicate.get("claimTypes") != attestation.claim_types:
            raise SigningError("Predicate claim types do not match the attestation")
        if predicate.get("scope") != attestation.scope:
            raise SigningError("Predicate scope does not match the attestation")
        expected_digest = passport_digest(document)
        if predicate.get("passportDigest") != {"sha256": expected_digest}:
            raise SigningError("Attestation is not bound to the current passport content")
        if statement.get("subject") != _subjects(document):
            raise SigningError("Attestation subjects do not match asset fingerprints")
        binding_valid = True
        details.append("Predicate and subjects are bound to the current passport and asset")
        trusted, authorized, revoked, trust_detail = _trusted_key(attestation, public, trust_store)
        details.append(trust_detail)
    except (SigningError, InvalidSignature, ValueError, TypeError) as exc:
        details.append(str(exc) or "Ed25519 signature is invalid")
    return AttestationVerification(
        signature_valid=signature_valid,
        binding_valid=binding_valid,
        trusted=trusted,
        authorized=authorized,
        revoked=revoked,
        fresh=fresh,
        details=details,
    )
