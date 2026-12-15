from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from privacy_aware import PrivacyPassport
from privacy_aware.models import TrustedIssuer, TrustedKey, TrustStore
from privacy_aware.signing import generate_keypair


@pytest.fixture
def dataset_path(tmp_path: Path) -> Path:
    path = tmp_path / "synthetic.csv"
    path.write_text("id,group,value\n1,A,10\n2,B,20\n", encoding="utf-8", newline="\n")
    return path


@pytest.fixture
def anonymeter_report(tmp_path: Path) -> Path:
    path = tmp_path / "anonymeter.json"
    value: dict[str, Any] = {
        "evaluation_type": "singling_out",
        "anonymeter_version": "1.1.0",
        "observed_at": "2026-12-01T00:00:00Z",
        "scope": "synthetic.csv, all records",
        "threat_model": "Attacker has the synthetic release and executes declared queries.",
        "adversary_assumptions": ["No auxiliary data beyond the declared release."],
        "n_attacks": 100,
        "risk": {"value": 0.1, "confidence_interval": [0.05, 0.15]},
        "baseline_attack": {"success_rate": 0.02},
        "control_attack": {"success_rate": 0.04},
        "main_attack": {"success_rate": 0.12},
        "configuration": {"mode": "multivariate"},
        "limitations": ["Artificial test fixture."],
    }
    path.write_text(json.dumps(value), encoding="utf-8")
    return path


@pytest.fixture
def keypair(tmp_path: Path) -> tuple[Path, Path, str]:
    private = tmp_path / "private.pem"
    public = tmp_path / "public.pem"
    key_id = generate_keypair(private, public)
    return private, public, key_id


@pytest.fixture
def passport(dataset_path: Path, anonymeter_report: Path) -> PrivacyPassport:
    result = PrivacyPassport.create(
        dataset=dataset_path,
        dataset_name="synthetic-test",
        dataset_version="1.0.0",
        generator="test-generator",
        generator_version="1.2.3",
        generation_method="schema_only",
        issuer_id="test-issuer",
    )
    result.add_evidence(anonymeter_report, adapter="anonymeter")
    return result


@pytest.fixture
def trust_store(keypair: tuple[Path, Path, str]) -> TrustStore:
    _, public, key_id = keypair
    return TrustStore(
        issuers=[
            TrustedIssuer(
                issuer_id="test-issuer",
                keys=[
                    TrustedKey(
                        key_id=key_id,
                        public_key_pem=public.read_text(encoding="ascii"),
                    )
                ],
            )
        ]
    )
