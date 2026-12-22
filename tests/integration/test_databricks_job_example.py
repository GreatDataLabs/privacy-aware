from __future__ import annotations

from pathlib import Path

import pytest

from examples.databricks.release_gate import run_release_gate
from privacy_aware import PrivacyPassport
from privacy_aware.errors import PolicyError
from privacy_aware.models import PolicyStatus


def _policy(path: Path) -> Path:
    path.write_text(
        """policy_version: \"0.1\"
integrity:
  require_verified_asset: true
decision:
  on_missing_evidence: deny
""",
        encoding="utf-8",
    )
    return path


def test_databricks_consumer_task_allows_current_asset(
    passport: PrivacyPassport,
    dataset_path: Path,
    tmp_path: Path,
) -> None:
    decision = run_release_gate(
        passport=passport,
        asset=dataset_path,
        policy=_policy(tmp_path / "policy.yaml"),
        trust_store=None,
        purpose=passport.document.context.purpose,
        destination=passport.document.context.destination,
    )
    assert decision.status == PolicyStatus.PASS


def test_databricks_consumer_task_blocks_tampered_asset(
    passport: PrivacyPassport,
    dataset_path: Path,
    tmp_path: Path,
) -> None:
    dataset_path.write_text("id,email\n2,tampered@example.test\n", encoding="utf-8")
    with pytest.raises(PolicyError, match="blocked with FAIL"):
        run_release_gate(
            passport=passport,
            asset=dataset_path,
            policy=_policy(tmp_path / "policy.yaml"),
            trust_store=None,
            purpose=passport.document.context.purpose,
            destination=passport.document.context.destination,
        )
