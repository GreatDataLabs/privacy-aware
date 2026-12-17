"""Consumer-controlled issuer enrollment with explicit TOFU semantics."""

from __future__ import annotations

import hashlib
from datetime import datetime, timezone
from enum import Enum
from pathlib import Path
from typing import Literal

from pydantic import Field, field_validator
from pydantic import ValidationError as PydanticValidationError

from .errors import PrivacyAwareError, TrustEnrollmentError
from .formats import load_json_or_yaml
from .jsonutil import canonicalize, load_json, write_json
from .models import StrictModel, TrustedIssuer, TrustedKey, TrustStore, normalize_utc
from .signing import key_id_for, load_public_key_pem


class EnrollmentMode(str, Enum):
    """How a consumer associated an issuer identity with a key."""

    EXPLICIT = "explicit"
    TOFU = "tofu"


class TrustEnrollmentEvent(StrictModel):
    """A hash-chained record of a consumer enrollment action."""

    event_version: Literal["0.1"] = "0.1"
    sequence: int = Field(ge=1)
    event_type: Literal["ISSUER_ENROLLED", "KEY_CONTINUITY_CONFIRMED"]
    mode: EnrollmentMode
    issuer_id: str = Field(min_length=1, max_length=512)
    key_id: str = Field(pattern=r"^sha256:[0-9a-f]{64}$")
    occurred_at: datetime
    actor: str = Field(min_length=1, max_length=512)
    source: str = Field(min_length=1, max_length=2048)
    identity_assurance: Literal["CONSUMER_ASSERTED_OUT_OF_BAND", "UNVERIFIED_TOFU"]
    authorized_roles: list[str] = Field(min_length=1)
    authorized_claim_types: list[str] = Field(min_length=1)
    authorized_scopes: list[str] = Field(min_length=1)
    previous_event_digest: str | None = Field(default=None, pattern=r"^sha256:[0-9a-f]{64}$")
    event_digest: str = Field(pattern=r"^sha256:[0-9a-f]{64}$")

    _utc_occurred_at = field_validator("occurred_at")(normalize_utc)


class TrustEnrollmentLog(StrictModel):
    """Portable audit sidecar for a consumer trust store."""

    log_version: Literal["0.1"] = "0.1"
    events: list[TrustEnrollmentEvent] = Field(default_factory=list)


def _event_digest(value: TrustEnrollmentEvent) -> str:
    payload = value.model_dump(mode="json", exclude={"event_digest"})
    return f"sha256:{hashlib.sha256(canonicalize(payload)).hexdigest()}"


def _load_store(path: Path) -> TrustStore:
    if not path.exists():
        return TrustStore()
    try:
        return TrustStore.model_validate(load_json_or_yaml(path))
    except PydanticValidationError as exc:
        raise TrustEnrollmentError(f"Invalid trust store: {exc}") from exc


def _load_log(path: Path) -> TrustEnrollmentLog:
    if not path.exists():
        return TrustEnrollmentLog()
    try:
        log = TrustEnrollmentLog.model_validate(load_json(path))
    except PydanticValidationError as exc:
        raise TrustEnrollmentError(f"Invalid enrollment log: {exc}") from exc
    previous: str | None = None
    for sequence, event in enumerate(log.events, start=1):
        if event.sequence != sequence:
            raise TrustEnrollmentError("Enrollment log sequence is not contiguous")
        if event.previous_event_digest != previous:
            raise TrustEnrollmentError("Enrollment log hash chain is invalid")
        if event.event_digest != _event_digest(event):
            raise TrustEnrollmentError("Enrollment log event digest is invalid")
        previous = event.event_digest
    return log


def _require_safe_output(path: Path, label: str) -> None:
    if path.is_symlink():
        raise TrustEnrollmentError(f"Refusing to update a symbolic-link {label}: {path}")


def enroll_issuer(
    *,
    public_key_path: str | Path,
    issuer_id: str,
    trust_store_path: str | Path,
    audit_log_path: str | Path,
    mode: EnrollmentMode,
    actor: str,
    source: str,
    authorized_roles: list[str],
    authorized_claim_types: list[str],
    authorized_scopes: list[str],
    expected_key_id: str | None = None,
    acknowledge_tofu_risk: bool = False,
    now: datetime | None = None,
) -> TrustEnrollmentEvent:
    """Enroll or continuity-check one issuer without silently changing its key or authority.

    Explicit enrollment requires a key ID obtained through an independent channel. TOFU requires an
    affirmative risk acknowledgment and records that issuer identity was not verified. An existing
    issuer may only be observed with the exact same key and authorization; key rotation and
    authorization changes require a separate reviewed trust-policy update.
    """

    store_path = Path(trust_store_path)
    log_path = Path(audit_log_path)
    key_path = Path(public_key_path)
    if store_path.resolve(strict=False) == log_path.resolve(strict=False):
        raise TrustEnrollmentError("Trust store and enrollment log must use different paths")
    _require_safe_output(store_path, "trust store")
    _require_safe_output(log_path, "enrollment log")
    if not key_path.is_file():
        raise TrustEnrollmentError(f"Public key is not a readable file: {key_path}")
    if not actor.strip() or not source.strip() or not issuer_id.strip():
        raise TrustEnrollmentError("Issuer, actor, and source must be non-empty")
    if not authorized_roles or not authorized_claim_types or not authorized_scopes:
        raise TrustEnrollmentError("Enrollment requires explicit non-empty authorization lists")

    try:
        public_key_pem = key_path.read_text(encoding="ascii")
        key_id = key_id_for(load_public_key_pem(public_key_pem))
    except (OSError, UnicodeError, ValueError, PrivacyAwareError) as exc:
        raise TrustEnrollmentError(f"Could not read the Ed25519 public key: {exc}") from exc

    if mode == EnrollmentMode.EXPLICIT:
        if expected_key_id is None:
            raise TrustEnrollmentError("Explicit enrollment requires --expected-key-id")
        if expected_key_id != key_id:
            raise TrustEnrollmentError(
                "Observed key ID does not match the independently expected ID"
            )
        identity_assurance = "CONSUMER_ASSERTED_OUT_OF_BAND"
    else:
        if expected_key_id is not None:
            raise TrustEnrollmentError("TOFU enrollment does not accept --expected-key-id")
        if not acknowledge_tofu_risk:
            raise TrustEnrollmentError("TOFU enrollment requires --acknowledge-tofu-risk")
        identity_assurance = "UNVERIFIED_TOFU"

    store = _load_store(store_path)
    log = _load_log(log_path)
    for configured in store.issuers:
        for configured_key in configured.keys:
            if configured_key.key_id == key_id and configured.issuer_id != issuer_id:
                raise TrustEnrollmentError("The observed key is already assigned to another issuer")

    matching = next((item for item in store.issuers if item.issuer_id == issuer_id), None)
    expected_authority = (
        authorized_roles,
        authorized_claim_types,
        authorized_scopes,
    )
    if matching is None:
        event_type = "ISSUER_ENROLLED"
        issuer = TrustedIssuer(
            issuer_id=issuer_id,
            keys=[TrustedKey(key_id=key_id, public_key_pem=public_key_pem)],
            authorized_roles=authorized_roles,
            authorized_claim_types=authorized_claim_types,
            authorized_scopes=authorized_scopes,
        )
        updated_store = store.model_copy(update={"issuers": [*store.issuers, issuer]})
    else:
        configured_key_ids = {item.key_id for item in matching.keys}
        if key_id not in configured_key_ids:
            raise TrustEnrollmentError(
                "Issuer key continuity check failed; refusing the unexpected key change"
            )
        configured_authority = (
            matching.authorized_roles,
            matching.authorized_claim_types,
            matching.authorized_scopes,
        )
        if configured_authority != expected_authority:
            raise TrustEnrollmentError(
                "Enrollment cannot change existing issuer authorization; review the trust policy"
            )
        event_type = "KEY_CONTINUITY_CONFIRMED"
        updated_store = store

    occurred_at = now or datetime.now(timezone.utc)
    previous_digest = log.events[-1].event_digest if log.events else None
    event_value: dict[str, object] = {
        "event_version": "0.1",
        "sequence": len(log.events) + 1,
        "event_type": event_type,
        "mode": mode,
        "issuer_id": issuer_id,
        "key_id": key_id,
        "occurred_at": occurred_at,
        "actor": actor,
        "source": source,
        "identity_assurance": identity_assurance,
        "authorized_roles": authorized_roles,
        "authorized_claim_types": authorized_claim_types,
        "authorized_scopes": authorized_scopes,
        "previous_event_digest": previous_digest,
    }
    event_value["event_digest"] = f"sha256:{'0' * 64}"
    unsigned_event = TrustEnrollmentEvent.model_validate(event_value)
    event = unsigned_event.model_copy(update={"event_digest": _event_digest(unsigned_event)})

    # Both files are individually atomic. The trust store remains the enforcement source of truth;
    # the sidecar is an unauthenticated, hash-chain-consistent audit record, not an authorization
    # input. Protect both files with the consumer's access controls and audit storage.
    write_json(store_path, updated_store.model_dump(mode="json"))
    write_json(log_path, TrustEnrollmentLog(events=[*log.events, event]).model_dump(mode="json"))
    return event
