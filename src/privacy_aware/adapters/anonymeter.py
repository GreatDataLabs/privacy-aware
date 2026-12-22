"""Normalize a documented Anonymeter JSON export without importing Anonymeter."""

from __future__ import annotations

import importlib.metadata
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from pydantic import ValidationError as PydanticValidationError

from ..errors import EvidenceError
from ..fingerprints import hash_file
from ..jsonutil import load_json, write_json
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
            "assessment_method": "empirical",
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


def run_singling_out_evaluation(
    *,
    original: str | Path,
    synthetic: str | Path,
    control: str | Path,
    output: str | Path,
    scope: str,
    n_attacks: int = 100,
    n_cols: int = 3,
    mode: str = "multivariate",
    seed: int | None = 0,
    max_attempts: int = 10_000,
    confidence_level: float = 0.95,
    overwrite: bool = False,
) -> Path:
    """Run Anonymeter's native singling-out evaluator and write an aggregate-only export.

    Source rows, attack queries, and column values are deliberately excluded from the report.
    The three CSV inputs must be independently supplied by the adopter; PrivacyAware does not
    manufacture a holdout control or infer that the result proves anonymity.
    """

    if n_attacks < 1 or n_cols < 1 or max_attempts < n_attacks:
        raise EvidenceError("n_attacks/n_cols must be positive and max_attempts >= n_attacks")
    if mode not in {"univariate", "multivariate"}:
        raise EvidenceError("mode must be univariate or multivariate")
    if not 0 < confidence_level < 1:
        raise EvidenceError("confidence_level must be between 0 and 1")
    destination = Path(output)
    if destination.exists() and not overwrite:
        raise EvidenceError(f"Refusing to overwrite Anonymeter evidence report: {destination}")

    try:
        import pandas as pd
        from anonymeter.evaluators import SinglingOutEvaluator
    except ImportError as exc:  # pragma: no cover - exercised in an isolated packaging check
        raise EvidenceError(
            'Native Anonymeter execution requires `pip install "privacy-aware[anonymeter]"`.'
        ) from exc

    paths = [Path(original), Path(synthetic), Path(control)]
    if not all(path.is_file() for path in paths):
        raise EvidenceError("original, synthetic, and control must all be readable CSV files")
    frames = [pd.read_csv(path) for path in paths]
    column_sets = [list(frame.columns) for frame in frames]
    if not column_sets[0] or any(columns != column_sets[0] for columns in column_sets[1:]):
        raise EvidenceError("original, synthetic, and control CSV columns must match in order")

    evaluator = SinglingOutEvaluator(
        ori=frames[0],
        syn=frames[1],
        control=frames[2],
        n_attacks=n_attacks,
        n_cols=n_cols,
        seed=seed,
        max_attempts=max_attempts,
    )
    evaluator.evaluate(mode=mode)
    risk = evaluator.risk(confidence_level=confidence_level)
    results = evaluator.results()

    def rate(value: Any) -> dict[str, float]:
        return {"success_rate": float(value.value), "error": float(value.error)}

    report = {
        "evaluation_type": "singling_out",
        "anonymeter_version": importlib.metadata.version("anonymeter"),
        "metric_version": "1",
        "observed_at": datetime.now(timezone.utc).isoformat(),
        "scope": scope,
        "threat_model": (
            "An attacker uses the released synthetic table to construct Anonymeter "
            f"{mode} singling-out queries against the separately supplied original and "
            "holdout-control populations."
        ),
        "adversary_assumptions": [
            "The attacker has the released synthetic table.",
            "Risk is conditional on Anonymeter's implemented attack family and supplied control.",
        ],
        "n_attacks": n_attacks,
        "risk": {
            "value": float(risk.value),
            "confidence_interval": [float(risk.ci[0]), float(risk.ci[1])],
        },
        "confidence_level": confidence_level,
        "configuration": {
            "mode": mode,
            "n_cols": n_cols,
            "seed": seed,
            "max_attempts": max_attempts,
        },
        "main_attack": rate(results.attack_rate),
        "control_attack": rate(results.control_rate),
        "baseline_attack": rate(results.baseline_rate),
        "native_result": {
            "successful_main_attacks": int(results.n_success),
            "successful_control_attacks": int(results.n_control),
            "successful_baseline_attacks": int(results.n_baseline),
        },
        "limitations": [
            "This attack-based estimate is not proof of anonymity or differential privacy.",
            "The result is valid only for the supplied datasets, control split, configuration, "
            "and Anonymeter version.",
        ],
    }
    destination.parent.mkdir(parents=True, exist_ok=True)
    write_json(destination, report)
    return destination
