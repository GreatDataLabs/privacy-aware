"""Experimental, typed logical-content fingerprints for tabular assets."""

from __future__ import annotations

import csv
import hashlib
import re
import unicodedata
from collections.abc import Iterable, Mapping
from datetime import date, datetime, timezone
from decimal import Decimal, InvalidOperation
from pathlib import Path
from typing import Any, Literal

from pydantic import Field, model_validator

from .errors import FingerprintError
from .jsonutil import canonicalize, load_json
from .models import Fingerprint, FingerprintKind, StrictModel

LogicalType = Literal["string", "integer", "decimal", "boolean", "date", "timestamp"]


class LogicalColumn(StrictModel):
    name: str = Field(min_length=1, max_length=512)
    type: LogicalType
    nullable: bool = True
    decimal_scale: int | None = Field(default=None, ge=0, le=38)

    @model_validator(mode="after")
    def scale_only_for_decimal(self) -> LogicalColumn:
        if self.type != "decimal" and self.decimal_scale is not None:
            raise ValueError("decimal_scale is only valid for decimal columns")
        return self


class LogicalFingerprintProfile(StrictModel):
    profile_version: Literal["0.1-experimental"] = "0.1-experimental"
    columns: list[LogicalColumn] = Field(min_length=1)
    null_tokens: list[str] = Field(default_factory=lambda: [""])
    max_rows: int = Field(default=1_000_000, ge=1, le=10_000_000)

    @model_validator(mode="after")
    def unique_columns_and_nulls(self) -> LogicalFingerprintProfile:
        names = [column.name for column in self.columns]
        if len(names) != len(set(names)):
            raise ValueError("logical fingerprint column names must be unique")
        if len(self.null_tokens) != len(set(self.null_tokens)):
            raise ValueError("logical fingerprint null tokens must be unique")
        return self


def load_logical_profile(path: str | Path) -> LogicalFingerprintProfile:
    try:
        return LogicalFingerprintProfile.model_validate(load_json(path))
    except (ValueError, OSError) as exc:
        raise FingerprintError(f"Invalid logical fingerprint profile: {exc}") from exc


def _null(value: Any, profile: LogicalFingerprintProfile) -> bool:
    return value is None or (isinstance(value, str) and value in profile.null_tokens)


def _integer(value: Any) -> int:
    if isinstance(value, bool):
        raise ValueError("boolean is not an integer")
    if isinstance(value, int):
        return value
    if isinstance(value, str) and re.fullmatch(r"-?(0|[1-9][0-9]*)", value):
        return int(value)
    raise ValueError("expected a base-10 integer without leading zeros")


def _decimal(value: Any, scale: int | None) -> str:
    if isinstance(value, bool):
        raise ValueError("boolean is not a decimal")
    try:
        parsed = value if isinstance(value, Decimal) else Decimal(str(value))
    except (InvalidOperation, ValueError) as exc:
        raise ValueError("expected a finite decimal") from exc
    if not parsed.is_finite():
        raise ValueError("expected a finite decimal")
    if scale is not None:
        quantum = Decimal(1).scaleb(-scale)
        quantized = parsed.quantize(quantum)
        if quantized != parsed:
            raise ValueError(f"decimal exceeds configured scale {scale}")
        parsed = quantized
    if parsed == 0:
        parsed = abs(parsed)
    return format(parsed, "f")


def _boolean(value: Any) -> bool:
    if isinstance(value, bool):
        return value
    if value in {"true", "1", 1}:
        return True
    if value in {"false", "0", 0}:
        return False
    raise ValueError("expected boolean true/false or 1/0")


def _date(value: Any) -> str:
    if isinstance(value, datetime):
        raise ValueError("timestamp is not a date")
    if isinstance(value, date):
        return value.isoformat()
    if isinstance(value, str):
        return date.fromisoformat(value).isoformat()
    raise ValueError("expected an ISO 8601 date")


def _timestamp(value: Any) -> str:
    parsed: datetime
    if isinstance(value, datetime):
        parsed = value
    elif isinstance(value, str):
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    else:
        raise ValueError("expected an RFC 3339 timestamp")
    if parsed.tzinfo is None or parsed.utcoffset() is None:
        raise ValueError("timestamp must include an offset")
    utc = parsed.astimezone(timezone.utc)
    return utc.isoformat(timespec="microseconds").replace("+00:00", "Z")


def _canonical_value(value: Any, column: LogicalColumn) -> list[Any]:
    try:
        if column.type == "string":
            if not isinstance(value, str):
                raise ValueError("expected a string")
            normalized: Any = unicodedata.normalize("NFC", value)
        elif column.type == "integer":
            normalized = _integer(value)
        elif column.type == "decimal":
            normalized = _decimal(value, column.decimal_scale)
        elif column.type == "boolean":
            normalized = _boolean(value)
        elif column.type == "date":
            normalized = _date(value)
        else:
            normalized = _timestamp(value)
    except (ValueError, InvalidOperation) as exc:
        raise FingerprintError(f"Column {column.name!r}: {exc}") from exc
    return [column.type, normalized]


def fingerprint_logical_rows(
    rows: Iterable[Mapping[str, Any]],
    profile: LogicalFingerprintProfile,
    *,
    scope: str = "entire_artifact",
) -> Fingerprint:
    """Fingerprint typed rows; row order is ignored and duplicate multiplicity is retained."""

    encoded_rows: list[bytes] = []
    for index, row in enumerate(rows, start=1):
        if index > profile.max_rows:
            raise FingerprintError(f"Logical fingerprint exceeds {profile.max_rows} row limit")
        encoded: list[list[Any]] = []
        for column in profile.columns:
            if column.name not in row:
                raise FingerprintError(f"Row {index} is missing column {column.name!r}")
            value = row[column.name]
            if _null(value, profile):
                if not column.nullable:
                    raise FingerprintError(
                        f"Row {index} column {column.name!r} is null but not nullable"
                    )
                encoded.append([column.type, None])
            else:
                encoded.append(_canonical_value(value, column))
        encoded_rows.append(canonicalize(encoded))
    encoded_rows.sort()
    digest = hashlib.sha256()
    digest.update(b"privacy-aware-logical-fingerprint-v0.1\x00")
    digest.update(canonicalize(profile.model_dump(mode="json")))
    digest.update(len(encoded_rows).to_bytes(8, "big"))
    for row_bytes in encoded_rows:
        digest.update(len(row_bytes).to_bytes(8, "big"))
        digest.update(row_bytes)
    return Fingerprint(
        kind=FingerprintKind.LOGICAL_CONTENT,
        digest=digest.hexdigest(),
        scope=scope,
        canonicalization="privacy-aware.logical-tabular.v0.1-experimental",
    )


def _csv_rows(path: Path) -> Iterable[Mapping[str, Any]]:
    with path.open("r", encoding="utf-8", newline="") as stream:
        reader = csv.DictReader(stream)
        if reader.fieldnames is None:
            raise FingerprintError("CSV has no header")
        if len(reader.fieldnames) != len(set(reader.fieldnames)):
            raise FingerprintError("CSV has duplicate column names")
        yield from reader


def _parquet_rows(path: Path, profile: LogicalFingerprintProfile) -> Iterable[Mapping[str, Any]]:
    try:
        import pyarrow.parquet as pq
    except ImportError as exc:  # pragma: no cover - optional dependency boundary
        raise FingerprintError(
            "Parquet logical fingerprints require privacy-aware[parquet]"
        ) from exc
    try:
        table = pq.read_table(path, columns=[column.name for column in profile.columns])
    except Exception as exc:
        raise FingerprintError(f"Could not read Parquet columns: {exc}") from exc
    yield from table.to_pylist()


def fingerprint_logical_table(
    path: str | Path,
    profile: LogicalFingerprintProfile,
    *,
    scope: str = "entire_artifact",
) -> Fingerprint:
    target = Path(path)
    suffix = target.suffix.lower()
    if suffix == ".csv":
        rows = _csv_rows(target)
    elif suffix in {".parquet", ".pq"}:
        rows = _parquet_rows(target, profile)
    else:
        raise FingerprintError("Logical fingerprints currently support CSV and Parquet only")
    return fingerprint_logical_rows(rows, profile, scope=scope)
