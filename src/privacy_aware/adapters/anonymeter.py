"""Normalize a documented Anonymeter JSON export without importing Anonymeter."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from pydantic import ValidationError as PydanticValidationError

from ..errors import EvidenceError
from ..fingerprints import hash_file
from ..jsonutil import load_json
from ..models import (
    EvidenceCategory,
    EvidenceKind,
    EvidenceRecord,
    EvidenceStatus,
    Fingerprint,
    FingerprintKind,
    SoftwareComponent,
)


class AnonymeterAdapter:
    """Import an explicit, portable export of an Anonymeter evaluation.

    The accepted export is documented in ``docs/integrations/anonymeter.md``. Requiring the
    threat model and assumptions prevents the adapter from inventing scientific context.
    """

    name = "anonymeter"
    _allowed_types = {"singling_out", "linkability", "inference"}

    def import_file(self, path: str | Path) -> EvidenceRecord:
        target = Path(path)
        raw: Any = load_json(target)
        if not isinstance(raw, dict):
            raise EvidenceError("Anonymeter export must be a JSON object")
        evaluation_type = raw.get("evaluation_type") or raw.get("evaluator_type")
        if evaluation_type not in self._allowed_types:
            raise EvidenceError(
                "Anonymeter evaluation_type must be singling_out, linkability, or inference"
            )
        version = raw.get("anonymeter_version")
        observed_at = raw.get("observed_at")
        threat_model = raw.get("threat_model")
        assumptions = raw.get("adversary_assumptions")
        scope = raw.get("scope")
        if not all(
            isinstance(item, str) and item for item in [version, observed_at, threat_model, scope]
        ):
            raise EvidenceError(
                "Anonymeter export requires anonymeter_version, observed_at, threat_model, and scope"
            )
        if (
            not isinstance(assumptions, list)
            or not assumptions
            or not all(isinstance(item, str) and item for item in assumptions)
        ):
            raise EvidenceError("Anonymeter export requires non-empty adversary_assumptions")

        risk = raw.get("risk")
        uncertainty: dict[str, Any] | None = None
        if isinstance(risk, dict):
            risk_value = risk.get("value")
            interval = risk.get("confidence_interval") or risk.get("ci")
            if interval is not None:
                uncertainty = {
                    "confidence_interval": interval,
                    "confidence_level": raw.get("confidence_level"),
                    "method": raw.get("uncertainty_method", "reported_by_anonymeter"),
                }
        else:
            risk_value = risk
        if not isinstance(risk_value, (int, float)) or isinstance(risk_value, bool):
            raise EvidenceError("Anonymeter export requires a numeric risk value")
        if not 0 <= float(risk_value) <= 1:
            raise EvidenceError("Anonymeter risk value must be between 0 and 1")

        digest, size = hash_file(target)
        limitations = list(raw.get("limitations") or [])
        limitations.append(
            "This is an attack-based empirical estimate conditional on the declared threat "
            "model, control data, evaluator configuration, and implemented attacks; it is not "
            "a proof of anonymity or a differential privacy guarantee."
        )
        status = (
            EvidenceStatus.INCONCLUSIVE
            if bool(raw.get("inconclusive"))
            else EvidenceStatus.EMPIRICALLY_EVALUATED
        )
        sample_sizes: dict[str, int] = {}
        if isinstance(raw.get("n_attacks"), int) and raw["n_attacks"] >= 0:
            sample_sizes["attacks"] = raw["n_attacks"]

        payload = {
            "id": f"urn:privacy-aware:evidence:sha256:{digest}",
            "kind": EvidenceKind.EMPIRICAL_EVALUATION,
            "category": EvidenceCategory.DISCLOSURE_RISK_ASSESSMENT,
            "type": f"anonymeter.{evaluation_type}",
            "version": str(raw.get("metric_version", "1")),
            "status": status,
            "evaluator": SoftwareComponent(
                name="anonymeter",
                version=version,
                uri="https://github.com/statice/anonymeter",
            ),
            "evaluator_identity": None,
            "observed_at": observed_at,
            "expires_at": raw.get("expires_at"),
            "scope": scope,
            "threat_model": threat_model,
            "adversary_assumptions": assumptions,
            "configuration": dict(raw.get("configuration") or {}),
            "sample_sizes": sample_sizes,
            "baseline": raw.get("baseline_attack") or raw.get("baseline"),
            "control": raw.get("control_attack") or raw.get("control"),
            "uncertainty": uncertainty,
            "result": {
                "risk": float(risk_value),
                "main_attack": raw.get("main_attack"),
                "native_result": raw.get("native_result"),
            },
            "formal_claim": None,
            "limitations": limitations,
            "evidence_artifact": Fingerprint(
                kind=FingerprintKind.ARTIFACT_BYTES,
                digest=digest,
                scope=target.name,
                size_bytes=size,
            ),
            "source_uri": target.name,
            "extensions": {},
        }
        try:
            return EvidenceRecord.model_validate(payload)
        except PydanticValidationError as exc:
            raise EvidenceError(f"Invalid normalized Anonymeter evidence: {exc}") from exc
