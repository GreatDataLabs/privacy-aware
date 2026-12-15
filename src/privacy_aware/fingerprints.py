"""Streaming exact artifact, directory manifest, and schema fingerprints."""

from __future__ import annotations

import csv
import hashlib
import json
import os
from dataclasses import dataclass
from pathlib import Path
from typing import Any, BinaryIO

from .constants import DEFAULT_CHUNK_SIZE
from .errors import FingerprintError
from .jsonutil import canonicalize
from .models import ArtifactEntry, Fingerprint, FingerprintKind


@dataclass(frozen=True)
class DatasetInspection:
    artifact_format: str
    fingerprints: list[Fingerprint]
    artifacts: list[ArtifactEntry]
    record_count: int | None


# New public terminology; the legacy name remains source-compatible.
AssetInspection = DatasetInspection


def _hash_stream(stream: BinaryIO, *, chunk_size: int = DEFAULT_CHUNK_SIZE) -> tuple[str, int]:
    digest = hashlib.sha256()
    size = 0
    while chunk := stream.read(chunk_size):
        digest.update(chunk)
        size += len(chunk)
    return digest.hexdigest(), size


def hash_file(path: str | Path, *, chunk_size: int = DEFAULT_CHUNK_SIZE) -> tuple[str, int]:
    target = Path(path)
    if not target.is_file() or target.is_symlink():
        raise FingerprintError(f"Expected a regular non-symlink file: {target}")
    try:
        with target.open("rb") as stream:
            return _hash_stream(stream, chunk_size=chunk_size)
    except OSError as exc:
        raise FingerprintError(f"Could not hash {target}: {exc}") from exc


def _format_for(path: Path) -> str:
    suffix = path.suffix.lower()
    return {
        ".csv": "csv",
        ".json": "json",
        ".jsonl": "jsonl",
        ".ndjson": "jsonl",
        ".parquet": "parquet",
    }.get(suffix, suffix.removeprefix(".") or "binary")


def _type_name(value: Any) -> str:
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "boolean"
    if isinstance(value, int):
        return "integer"
    if isinstance(value, float):
        return "number"
    if isinstance(value, str):
        return "string"
    if isinstance(value, list):
        return "array"
    if isinstance(value, dict):
        return "object"
    return type(value).__name__


def _schema_fingerprint(schema: dict[str, Any], scope: str) -> Fingerprint:
    digest = hashlib.sha256(canonicalize(schema)).hexdigest()
    return Fingerprint(
        kind=FingerprintKind.SCHEMA,
        digest=digest,
        scope=scope,
        canonicalization="privacy-aware-schema-profile-v0.1",
    )


def _inspect_csv(path: Path) -> tuple[Fingerprint | None, int | None]:
    try:
        with path.open("r", encoding="utf-8-sig", newline="") as stream:
            reader = csv.reader(stream)
            header = next(reader, None)
            if header is None:
                return _schema_fingerprint({"format": "csv", "columns": []}, path.name), 0
            if len(set(header)) != len(header):
                raise FingerprintError("CSV header contains duplicate column names")
            rows = sum(1 for _ in reader)
        schema = {"format": "csv", "columns": [{"name": name} for name in header]}
        return _schema_fingerprint(schema, path.name), rows
    except (OSError, UnicodeDecodeError, csv.Error) as exc:
        raise FingerprintError(f"Could not inspect CSV schema {path}: {exc}") from exc


def _merge_record_schema(records: list[dict[str, Any]], format_name: str) -> dict[str, Any]:
    fields: dict[str, set[str]] = {}
    for record in records:
        for key, value in record.items():
            fields.setdefault(key, set()).add(_type_name(value))
    return {
        "format": format_name,
        "fields": [
            {"name": name, "types": sorted(types)} for name, types in sorted(fields.items())
        ],
        "profile": "first-100-records",
    }


def _inspect_jsonl(path: Path) -> tuple[Fingerprint | None, int | None]:
    records: list[dict[str, Any]] = []
    count = 0
    try:
        with path.open("r", encoding="utf-8") as stream:
            for line_number, line in enumerate(stream, start=1):
                if not line.strip():
                    continue
                count += 1
                if len(records) < 100:
                    value = json.loads(line)
                    if not isinstance(value, dict):
                        raise FingerprintError(f"JSONL record {line_number} is not an object")
                    records.append(value)
        return _schema_fingerprint(_merge_record_schema(records, "jsonl"), path.name), count
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise FingerprintError(f"Could not inspect JSONL schema {path}: {exc}") from exc


def _inspect_json(
    path: Path, *, max_bytes: int = 16 * 1024 * 1024
) -> tuple[Fingerprint | None, int | None]:
    if path.stat().st_size > max_bytes:
        return None, None
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise FingerprintError(f"Could not inspect JSON schema {path}: {exc}") from exc
    records: list[dict[str, Any]]
    if isinstance(value, list):
        if not all(isinstance(item, dict) for item in value[:100]):
            schema = {"format": "json", "root_type": "array"}
        else:
            records = value[:100]
            schema = _merge_record_schema(records, "json")
        count: int | None = len(value)
    elif isinstance(value, dict):
        schema = _merge_record_schema([value], "json")
        count = 1
    else:
        schema = {"format": "json", "root_type": _type_name(value)}
        count = None
    return _schema_fingerprint(schema, path.name), count


def _inspect_parquet(path: Path) -> tuple[Fingerprint | None, int | None]:
    try:
        import pyarrow.parquet as pq
    except ImportError:
        return None, None
    try:
        file = pq.ParquetFile(path)
        schema = {
            "format": "parquet",
            "fields": [
                {"name": field.name, "type": str(field.type), "nullable": field.nullable}
                for field in file.schema_arrow
            ],
        }
        return _schema_fingerprint(schema, path.name), file.metadata.num_rows
    except Exception as exc:
        raise FingerprintError(f"Could not inspect Parquet metadata {path}: {exc}") from exc


def _directory_entries(path: Path, *, max_files: int = 100_000) -> list[ArtifactEntry]:
    entries: list[ArtifactEntry] = []
    root = path.resolve(strict=True)
    for current, dirs, files in os.walk(root, followlinks=False):
        current_path = Path(current)
        for directory in list(dirs):
            if (current_path / directory).is_symlink():
                raise FingerprintError(
                    f"Directory symlinks are not supported: {current_path / directory}"
                )
        for filename in files:
            target = current_path / filename
            if target.is_symlink():
                raise FingerprintError(f"File symlinks are not supported: {target}")
            relative = target.relative_to(root).as_posix()
            digest, size = hash_file(target)
            entries.append(ArtifactEntry(path=relative, size_bytes=size, sha256=digest))
            if len(entries) > max_files:
                raise FingerprintError(f"Directory exceeds {max_files} file limit")
    return sorted(entries, key=lambda item: item.path.encode("utf-8"))


def inspect_dataset(path: str | Path) -> DatasetInspection:
    target = Path(path)
    if not target.exists():
        raise FingerprintError(f"Dataset does not exist: {target}")
    if target.is_symlink():
        raise FingerprintError(f"Dataset symlinks are not supported: {target}")
    if target.is_dir():
        artifacts = _directory_entries(target)
        manifest = [entry.model_dump(mode="json") for entry in artifacts]
        digest = hashlib.sha256(canonicalize(manifest)).hexdigest()
        total_size = sum(entry.size_bytes for entry in artifacts)
        fingerprint = Fingerprint(
            kind=FingerprintKind.DIRECTORY_MANIFEST,
            digest=digest,
            scope=target.name,
            size_bytes=total_size,
            canonicalization="privacy-aware-directory-manifest-v0.1",
        )
        return DatasetInspection("directory", [fingerprint], artifacts, None)
    if not target.is_file():
        raise FingerprintError(f"Unsupported dataset artifact: {target}")

    digest, size = hash_file(target)
    artifact = Fingerprint(
        kind=FingerprintKind.ARTIFACT_BYTES,
        digest=digest,
        scope=target.name,
        size_bytes=size,
    )
    format_name = _format_for(target)
    schema: Fingerprint | None = None
    count: int | None = None
    if format_name == "csv":
        schema, count = _inspect_csv(target)
    elif format_name == "jsonl":
        schema, count = _inspect_jsonl(target)
    elif format_name == "json":
        schema, count = _inspect_json(target)
    elif format_name == "parquet":
        schema, count = _inspect_parquet(target)
    fingerprints = [artifact]
    if schema is not None:
        fingerprints.append(schema)
    return DatasetInspection(format_name, fingerprints, [], count)


def inspect_asset(path: str | Path) -> AssetInspection:
    """Fingerprint a local enterprise data or AI asset without reading it into memory."""

    return inspect_dataset(path)
