from __future__ import annotations

from pathlib import Path

import pyarrow as pa
import pyarrow.parquet as pq
import pytest

from privacy_aware.errors import FingerprintError
from privacy_aware.logical_fingerprints import (
    LogicalColumn,
    LogicalFingerprintProfile,
    fingerprint_logical_rows,
    fingerprint_logical_table,
    load_logical_profile,
)

PROFILE = LogicalFingerprintProfile(
    columns=[
        LogicalColumn(name="id", type="integer", nullable=False),
        LogicalColumn(name="amount", type="decimal", decimal_scale=2),
        LogicalColumn(name="active", type="boolean"),
        LogicalColumn(name="observed_at", type="timestamp"),
        LogicalColumn(name="label", type="string"),
    ],
    null_tokens=[""],
)


def test_csv_and_parquet_logical_equivalence_ignores_row_order(tmp_path: Path) -> None:
    csv_path = tmp_path / "data.csv"
    csv_path.write_text(
        "id,amount,active,observed_at,label\n"
        "2,10.50,false,2026-12-17T10:00:00-05:00,café\n"
        "1,2.00,true,2026-12-17T15:00:00Z,alpha\n",
        encoding="utf-8",
    )
    parquet_path = tmp_path / "data.parquet"
    table = pa.table(
        {
            "id": pa.array([1, 2], type=pa.int64()),
            "amount": pa.array(["2.00", "10.50"], type=pa.string()),
            "active": pa.array([True, False], type=pa.bool_()),
            "observed_at": pa.array(
                ["2026-12-17T15:00:00Z", "2026-12-17T15:00:00Z"], type=pa.string()
            ),
            "label": pa.array(["alpha", "cafe\u0301"], type=pa.string()),
        }
    )
    pq.write_table(table, parquet_path)

    csv_fingerprint = fingerprint_logical_table(csv_path, PROFILE)
    parquet_fingerprint = fingerprint_logical_table(parquet_path, PROFILE)

    assert csv_fingerprint.digest == parquet_fingerprint.digest
    assert csv_fingerprint.kind.value == "logical_content"


def test_duplicate_multiplicity_changes_digest() -> None:
    profile = LogicalFingerprintProfile(
        columns=[LogicalColumn(name="id", type="integer", nullable=False)]
    )
    one = fingerprint_logical_rows([{"id": 1}], profile)
    duplicate = fingerprint_logical_rows([{"id": 1}, {"id": 1}], profile)
    assert one.digest != duplicate.digest


def test_type_and_null_rules_fail_closed() -> None:
    profile = LogicalFingerprintProfile(
        columns=[LogicalColumn(name="id", type="integer", nullable=False)]
    )
    with pytest.raises(FingerprintError, match="leading zeros"):
        fingerprint_logical_rows([{"id": "01"}], profile)
    with pytest.raises(FingerprintError, match="not nullable"):
        fingerprint_logical_rows([{"id": ""}], profile)


def test_profile_and_resource_limits_fail_closed(tmp_path: Path) -> None:
    invalid_profile = tmp_path / "invalid-profile.json"
    invalid_profile.write_text('{"columns": []}', encoding="utf-8")
    with pytest.raises(FingerprintError, match="Invalid logical fingerprint profile"):
        load_logical_profile(invalid_profile)

    bounded = LogicalFingerprintProfile(
        columns=[LogicalColumn(name="id", type="integer")], max_rows=1
    )
    with pytest.raises(FingerprintError, match="row limit"):
        fingerprint_logical_rows([{"id": 1}, {"id": 2}], bounded)

    unsupported = tmp_path / "data.json"
    unsupported.write_text("[]", encoding="utf-8")
    with pytest.raises(FingerprintError, match="CSV and Parquet"):
        fingerprint_logical_table(unsupported, bounded)


def test_decimal_scale_and_timestamp_offset_are_strict() -> None:
    decimal_profile = LogicalFingerprintProfile(
        columns=[LogicalColumn(name="amount", type="decimal", decimal_scale=2)]
    )
    with pytest.raises(FingerprintError, match="configured scale"):
        fingerprint_logical_rows([{"amount": "1.234"}], decimal_profile)

    timestamp_profile = LogicalFingerprintProfile(
        columns=[LogicalColumn(name="time", type="timestamp")]
    )
    with pytest.raises(FingerprintError, match="include an offset"):
        fingerprint_logical_rows([{"time": "2026-12-17T12:00:00"}], timestamp_profile)
