"""Safe portable ``.ppass`` bundle creation and verification."""

from __future__ import annotations

import hashlib
import io
import stat
import tempfile
import zipfile
from datetime import datetime, timezone
from pathlib import Path, PurePosixPath
from typing import Any

from .errors import BundleSecurityError, ValidationError
from .jsonutil import dumps_pretty, loads_json
from .models import BundleVerificationResult, CheckStatus
from .passport import PrivacyPassport

MAX_BUNDLE_BYTES = 512 * 1024 * 1024
MAX_MEMBER_BYTES = 128 * 1024 * 1024
MAX_TOTAL_UNCOMPRESSED_BYTES = 512 * 1024 * 1024
MAX_ENTRIES = 256
MAX_COMPRESSION_RATIO = 200
READ_CHUNK = 1024 * 1024


def _safe_name(name: str) -> str:
    path = PurePosixPath(name)
    if (
        not name
        or name.startswith(("/", "\\"))
        or "\\" in name
        or path.is_absolute()
        or ".." in path.parts
        or any(part in {"", "."} for part in path.parts)
        or ":" in path.parts[0]
    ):
        raise BundleSecurityError(f"Unsafe bundle member path: {name!r}")
    return path.as_posix()


def _entry(path: str, data: bytes) -> dict[str, Any]:
    return {"path": path, "size_bytes": len(data), "sha256": hashlib.sha256(data).hexdigest()}


def create_bundle(
    *,
    passport: str | Path,
    output: str | Path,
    evidence: list[str | Path] | None = None,
    reports: list[str | Path] | None = None,
) -> Path:
    passport_path = Path(passport)
    loaded = PrivacyPassport.load(passport_path)
    output_path = Path(output)
    if output_path.exists():
        raise BundleSecurityError(f"Refusing to overwrite existing bundle: {output_path}")
    output_path.parent.mkdir(parents=True, exist_ok=True)
    files: dict[str, bytes] = {
        "passport.json": dumps_pretty(loaded.document.model_dump(mode="json")).encode("utf-8")
    }
    for prefix, paths in (("evidence", evidence or []), ("reports", reports or [])):
        for item in paths:
            source = Path(item)
            if not source.is_file() or source.is_symlink():
                raise BundleSecurityError(f"Bundle attachment must be a regular file: {source}")
            name = _safe_name(f"{prefix}/{source.name}")
            if name in files:
                raise BundleSecurityError(f"Duplicate bundle attachment name: {name}")
            if source.stat().st_size > MAX_MEMBER_BYTES:
                raise BundleSecurityError(f"Bundle attachment exceeds size limit: {source}")
            files[name] = source.read_bytes()
    if len(files) + 1 > MAX_ENTRIES:
        raise BundleSecurityError("Bundle contains too many entries")
    if sum(len(value) for value in files.values()) > MAX_TOTAL_UNCOMPRESSED_BYTES:
        raise BundleSecurityError("Bundle exceeds uncompressed size limit")
    manifest = {
        "bundle_version": "0.1",
        "created_at": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
        "entries": [_entry(name, data) for name, data in sorted(files.items())],
    }
    manifest_bytes = dumps_pretty(manifest).encode("utf-8")
    temporary_name: str | None = None
    try:
        with tempfile.NamedTemporaryFile(
            prefix=f".{output_path.name}.",
            suffix=".tmp",
            dir=output_path.parent,
            delete=False,
        ) as temporary:
            temporary_name = temporary.name
        with zipfile.ZipFile(
            temporary_name,
            mode="w",
            compression=zipfile.ZIP_DEFLATED,
            compresslevel=6,
        ) as archive:
            for name, data in sorted(files.items()):
                archive.writestr(name, data)
            archive.writestr("manifest.json", manifest_bytes)
        Path(temporary_name).replace(output_path)
    except Exception:
        if temporary_name is not None:
            Path(temporary_name).unlink(missing_ok=True)
        raise
    return output_path


def _validate_infos(infos: list[zipfile.ZipInfo]) -> None:
    if len(infos) > MAX_ENTRIES:
        raise BundleSecurityError(f"Bundle exceeds {MAX_ENTRIES} entry limit")
    names: set[str] = set()
    total = 0
    for info in infos:
        name = _safe_name(info.filename)
        if name in names:
            raise BundleSecurityError(f"Duplicate bundle member: {name}")
        names.add(name)
        if info.is_dir():
            raise BundleSecurityError(f"Directory entries are not allowed: {name}")
        mode = info.external_attr >> 16
        if mode and stat.S_ISLNK(mode):
            raise BundleSecurityError(f"Symbolic links are not allowed: {name}")
        if info.flag_bits & 0x1:
            raise BundleSecurityError(f"Encrypted entries are not supported: {name}")
        if info.file_size > MAX_MEMBER_BYTES:
            raise BundleSecurityError(f"Member exceeds size limit: {name}")
        total += info.file_size
        if total > MAX_TOTAL_UNCOMPRESSED_BYTES:
            raise BundleSecurityError("Bundle exceeds total uncompressed size limit")
        if info.file_size and info.compress_size == 0:
            raise BundleSecurityError(f"Invalid compressed size for member: {name}")
        if info.compress_size and info.file_size / info.compress_size > MAX_COMPRESSION_RATIO:
            raise BundleSecurityError(f"Suspicious compression ratio for member: {name}")
    if "passport.json" not in names or "manifest.json" not in names:
        raise BundleSecurityError("Bundle must contain passport.json and manifest.json")


def _read_bounded(archive: zipfile.ZipFile, info: zipfile.ZipInfo) -> bytes:
    output = io.BytesIO()
    total = 0
    with archive.open(info, "r") as stream:
        while chunk := stream.read(READ_CHUNK):
            total += len(chunk)
            if total > MAX_MEMBER_BYTES or total > info.file_size:
                raise BundleSecurityError(f"Member exceeded declared size: {info.filename}")
            output.write(chunk)
    if total != info.file_size:
        raise BundleSecurityError(f"Member size does not match ZIP metadata: {info.filename}")
    return output.getvalue()


def verify_bundle(path: str | Path) -> BundleVerificationResult:
    target = Path(path)
    try:
        if not target.is_file() or target.is_symlink():
            raise BundleSecurityError(f"Bundle must be a regular non-symlink file: {target}")
        if target.stat().st_size > MAX_BUNDLE_BYTES:
            raise BundleSecurityError(f"Bundle exceeds {MAX_BUNDLE_BYTES} byte limit")
        with zipfile.ZipFile(target, "r") as archive:
            infos = archive.infolist()
            _validate_infos(infos)
            by_name = {info.filename: info for info in infos}
            manifest_raw = loads_json(_read_bounded(archive, by_name["manifest.json"]))
            if not isinstance(manifest_raw, dict) or manifest_raw.get("bundle_version") != "0.1":
                raise BundleSecurityError("Unsupported or malformed bundle manifest")
            entries = manifest_raw.get("entries")
            if not isinstance(entries, list):
                raise BundleSecurityError("Bundle manifest entries must be an array")
            expected: dict[str, dict[str, Any]] = {}
            for entry in entries:
                if not isinstance(entry, dict):
                    raise BundleSecurityError("Bundle manifest entry must be an object")
                name = _safe_name(entry.get("path", ""))
                if name in expected:
                    raise BundleSecurityError(f"Duplicate path in bundle manifest: {name}")
                expected[name] = entry
            actual_names = set(by_name) - {"manifest.json"}
            if set(expected) != actual_names:
                raise BundleSecurityError("Bundle entries do not exactly match the manifest")
            details: list[str] = []
            passport_value: Any = None
            for name in sorted(actual_names):
                data = _read_bounded(archive, by_name[name])
                entry = expected[name]
                if entry.get("size_bytes") != len(data):
                    raise BundleSecurityError(f"Manifest size mismatch: {name}")
                digest = hashlib.sha256(data).hexdigest()
                if entry.get("sha256") != digest:
                    raise BundleSecurityError(f"Manifest digest mismatch: {name}")
                details.append(f"Verified {name}")
                if name == "passport.json":
                    passport_value = loads_json(data)
            if not isinstance(passport_value, dict):
                raise BundleSecurityError("passport.json is not an object")
            from pydantic import ValidationError as PydanticValidationError

            from .models import PassportDocument
            from .schema import validate_schema

            validate_schema(passport_value, "passport")
            try:
                document = PassportDocument.model_validate(passport_value)
            except PydanticValidationError as exc:
                raise ValidationError(f"Bundled passport is invalid: {exc}") from exc
            return BundleVerificationResult(
                status=CheckStatus.VALID,
                summary="Bundle manifest, entries, and passport are valid",
                details=details,
                passport_id=document.id,
                entry_count=len(infos),
            )
    except (BundleSecurityError, ValidationError, zipfile.BadZipFile, OSError) as exc:
        return BundleVerificationResult(
            status=CheckStatus.INVALID,
            summary="Bundle verification failed",
            details=[str(exc)],
        )
