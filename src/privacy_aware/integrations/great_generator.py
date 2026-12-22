"""Opt-in Great-Generator producer integration.

The integration calls Great-Generator's public 0.1.x API and leaves its existing return
types unchanged. PrivacyPassport creation is explicit through these companion functions;
signing occurs only when the caller supplies a ``SigningConfig``.
"""

from __future__ import annotations

import hashlib
import os
import shutil
import tempfile
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field, replace
from datetime import datetime
from pathlib import Path
from typing import Any

from ..asset import PrivacyAsset
from ..errors import ValidationError
from ..fingerprints import hash_file
from ..jsonutil import canonicalize, write_json
from ..models import (
    EvidenceCategory,
    EvidenceKind,
    EvidenceRecord,
    EvidenceStatus,
    Fingerprint,
    FingerprintKind,
    GenerationMethod,
    PrivateDataUse,
    SoftwareComponent,
    SourceDataClassification,
    utc_now,
)
from ..passport import PrivacyPassport


@dataclass(frozen=True)
class EvidenceInput:
    """An empirical or normalized evidence file to copy beside the passport."""

    path: str | Path
    adapter: str = "generic"


@dataclass(frozen=True)
class SigningConfig:
    """Explicit signing inputs; this integration never generates credentials."""

    private_key_path: str | Path
    issuer_id: str
    expires_at: datetime | None = None
    issuer_role: str = "producer"
    scope: str | None = None


@dataclass(frozen=True)
class GreatGeneratorPrivacyConfig:
    """Privacy evidence settings for one Great-Generator output."""

    output_dir: str | Path
    dataset_name: str
    dataset_version: str
    purpose: str
    destination: str
    issuer_id: str
    consumer_id: str | None = None
    consumer_class: str | None = None
    source_data_classification: str | SourceDataClassification = "unknown"
    training_data_used: bool = False
    generation_method: str | GenerationMethod = GenerationMethod.SCHEMA_ONLY
    assumptions: Sequence[str] = field(
        default_factory=lambda: ("Generation follows the supplied schema and configuration.",)
    )
    privacy_mechanism_status: str = "not_evaluated"
    limitations: Sequence[str] = field(
        default_factory=lambda: (
            "Schema-driven synthetic generation does not establish anonymity or differential privacy.",
        )
    )
    evidence: Sequence[EvidenceInput] = field(default_factory=tuple)
    signing: SigningConfig | None = None
    output_format: str = "csv"
    overwrite: bool = False
    generated_at: datetime | None = None

    def __post_init__(self) -> None:
        if not self.dataset_name or not self.dataset_version:
            raise ValueError("dataset_name and dataset_version must be non-empty")
        if Path(self.dataset_name).name != self.dataset_name or any(
            separator in self.dataset_name for separator in ("/", "\\")
        ):
            raise ValueError("dataset_name must be a single safe path component")
        if not self.purpose or not self.destination or not self.issuer_id:
            raise ValueError("purpose, destination, and issuer_id must be non-empty")
        if self.output_format not in {"csv", "jsonl", "parquet"}:
            raise ValueError("output_format must be csv, jsonl, or parquet")
        if not self.limitations:
            raise ValueError("at least one limitation is required")
        supported_mechanism_states = {"not_evaluated", "empirically_evaluated"}
        if self.privacy_mechanism_status not in supported_mechanism_states:
            raise ValueError(
                "privacy_mechanism_status must be not_evaluated or empirically_evaluated"
            )
        if self.privacy_mechanism_status == "empirically_evaluated" and not self.evidence:
            raise ValueError("empirically_evaluated status requires empirical evidence input")
        if self.signing is not None and self.signing.issuer_id != self.issuer_id:
            raise ValueError("signing issuer_id must match the passport issuer_id")


@dataclass(frozen=True)
class GreatGeneratorResult:
    """Generated data plus the portable producer artifacts."""

    data: Any
    dataset_path: Path
    passport_path: Path
    generation_manifest_path: Path
    passport: PrivacyPassport


def _great_generator() -> tuple[Any, Any, Any | None, Any | None, str]:
    try:
        import great_generator
    except ImportError as exc:  # pragma: no cover - covered in an isolated packaging check
        raise ImportError(
            'Great-Generator integration requires `pip install "privacy-aware[great-generator]"`.'
        ) from exc
    export_dataset = getattr(great_generator, "export_dataset", None)
    export_data = getattr(great_generator, "export_data", None)
    if export_dataset is None and export_data is None:
        raise ImportError(
            "Installed Great-Generator exposes neither export_dataset nor export_data."
        )
    return (
        great_generator.generate_from_schema,
        great_generator.generate_relational,
        export_dataset,
        export_data,
        str(great_generator.__version__),
    )


def _prepare_table_export(path: Path, *, output_dir: Path, overwrite: bool) -> None:
    if not path.exists():
        return
    resolved = path.resolve()
    try:
        resolved.relative_to(output_dir.resolve())
    except ValueError as exc:  # pragma: no cover - dataset_name validation prevents this
        raise ValidationError(f"Refusing to overwrite output outside {output_dir}: {path}") from exc
    if not overwrite:
        raise ValidationError(f"Generated dataset already exists: {path}")
    # Live destinations are never removed here. Producer entry points always export into an
    # isolated staging directory and publish the complete result only after finalization.
    raise ValidationError(f"Staging destination unexpectedly exists: {path}")


def _export_generated_data(
    data: Any,
    *,
    config: GreatGeneratorPrivacyConfig,
    export_dataset: Any | None,
    export_data: Any | None,
    table_name: str | None,
) -> Path:
    """Export through either the repository or published 0.1.8 API surface."""

    output_dir = Path(config.output_dir)
    output_path = output_dir / config.dataset_name
    if export_dataset is not None:
        locations = export_dataset(
            data,
            output_path,
            format=config.output_format,
            overwrite=config.overwrite,
        )
        return output_path if output_path.is_dir() else Path(locations[0])

    if export_data is None:  # pragma: no cover - guarded by _great_generator
        raise ImportError("Great-Generator export API is unavailable")
    _prepare_table_export(output_path, output_dir=output_dir, overwrite=config.overwrite)
    tables = data if isinstance(data, Mapping) else {table_name or "sample": data}
    table_format = "json" if config.output_format == "jsonl" else config.output_format
    export_data(
        tables,
        output_path=output_path,
        output_format=table_format,
        engine="pandas",
        mode="overwrite",
    )
    if table_name is None:
        return output_path
    suffix = "json" if config.output_format == "jsonl" else config.output_format
    exported = output_path / table_name / f"{table_name}.{suffix}"
    if not exported.is_file():
        raise ValidationError(f"Great-Generator did not create expected output: {exported}")
    return output_path


def _jsonable(value: Any) -> Any:
    if value is None or isinstance(value, (bool, int, float, str)):
        return value
    if isinstance(value, Path):
        return str(value)
    if isinstance(value, Mapping):
        return {str(key): _jsonable(item) for key, item in sorted(value.items(), key=str)}
    if isinstance(value, Sequence) and not isinstance(value, (str, bytes, bytearray)):
        return [_jsonable(item) for item in value]
    if hasattr(value, "model_dump"):
        return _jsonable(value.model_dump(mode="json"))
    dtypes = getattr(value, "dtypes", None)
    if dtypes is not None and hasattr(dtypes, "items"):
        return {str(name): str(dtype) for name, dtype in dtypes.items()}
    return {"python_type": f"{type(value).__module__}.{type(value).__qualname__}"}


def _sha256(value: Any) -> str:
    return f"sha256:{hashlib.sha256(canonicalize(_jsonable(value))).hexdigest()}"


def _exact_schema_digest(asset: PrivacyAsset) -> str | None:
    for fingerprint in asset.identity.fingerprints:
        if fingerprint.kind == FingerprintKind.SCHEMA:
            return f"sha256:{fingerprint.digest}"
    return None


def _prepare_output(config: GreatGeneratorPrivacyConfig) -> Path:
    output_dir = Path(config.output_dir)
    if output_dir.exists() and not output_dir.is_dir():
        raise ValidationError(f"Output path is not a directory: {output_dir}")
    output_dir.mkdir(parents=True, exist_ok=True)
    return output_dir


def _remove_path(path: Path) -> None:
    if path.is_dir() and not path.is_symlink():
        shutil.rmtree(path)
    elif path.exists() or path.is_symlink():
        path.unlink()


def _known_destination_paths(config: GreatGeneratorPrivacyConfig) -> list[Path]:
    """Return every destination name known before Great-Generator runs."""

    output_dir = Path(config.output_dir)
    names = {
        config.dataset_name,
        f"{config.dataset_name}.csv",
        f"{config.dataset_name}.jsonl",
        f"{config.dataset_name}.parquet",
        f"{config.dataset_name}.generation-manifest.json",
        f"{config.dataset_name}.privacy-passport.json",
        *(Path(item.path).name for item in config.evidence),
    }
    return [output_dir / name for name in sorted(names)]


class _DestinationLock:
    """A fail-fast cross-process publication lock for one dataset name."""

    def __init__(self, output_dir: Path, dataset_name: str) -> None:
        self.path = output_dir / f".{dataset_name}.privacy-aware.lock"
        self._fd: int | None = None

    def __enter__(self) -> None:
        try:
            self._fd = os.open(self.path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
            os.write(self._fd, str(os.getpid()).encode("ascii"))
        except FileExistsError as exc:
            raise ValidationError(
                f"Another producer is already publishing dataset {self.path.name}"
            ) from exc

    def __exit__(self, *_: object) -> None:
        if self._fd is not None:
            os.close(self._fd)
            self._fd = None
        self.path.unlink(missing_ok=True)


def _preflight_destination(config: GreatGeneratorPrivacyConfig) -> None:
    if config.overwrite:
        return
    collisions = [path for path in _known_destination_paths(config) if path.exists()]
    if collisions:
        names = ", ".join(path.name for path in collisions)
        raise ValidationError(f"Refusing to overwrite existing release artifacts: {names}")


def _publish_staged(
    staged: GreatGeneratorResult,
    *,
    stage_root: Path,
    config: GreatGeneratorPrivacyConfig,
) -> GreatGeneratorResult:
    """Publish all staged children with backup-and-rollback replacement semantics."""

    output_dir = Path(config.output_dir)
    staged_children = sorted(stage_root.iterdir(), key=lambda path: path.name)
    if not staged_children:
        raise ValidationError("Great-Generator staging produced no release artifacts")

    final_paths = [output_dir / child.name for child in staged_children]
    collisions = [path for path in final_paths if path.exists() or path.is_symlink()]
    if collisions and not config.overwrite:
        names = ", ".join(path.name for path in collisions)
        raise ValidationError(f"Refusing to overwrite existing release artifacts: {names}")

    backup_root = Path(tempfile.mkdtemp(prefix=".pb-", dir=output_dir.parent))
    backed_up: list[tuple[Path, Path]] = []
    published: list[Path] = []
    try:
        for final_path in collisions:
            backup_path = backup_root / final_path.name
            final_path.replace(backup_path)
            backed_up.append((backup_path, final_path))
        for child, final_path in zip(staged_children, final_paths, strict=True):
            child.replace(final_path)
            published.append(final_path)
    except BaseException:
        for path in reversed(published):
            _remove_path(path)
        for backup_path, final_path in reversed(backed_up):
            backup_path.replace(final_path)
        raise
    finally:
        shutil.rmtree(backup_root, ignore_errors=True)

    def published_path(staged_path: Path) -> Path:
        return output_dir / staged_path.relative_to(stage_root)

    return GreatGeneratorResult(
        data=staged.data,
        dataset_path=published_path(staged.dataset_path),
        passport_path=published_path(staged.passport_path),
        generation_manifest_path=published_path(staged.generation_manifest_path),
        passport=staged.passport,
    )


def _run_staged(
    config: GreatGeneratorPrivacyConfig,
    operation: Any,
) -> GreatGeneratorResult:
    """Run a producer operation off to the side and publish only a complete result."""

    output_dir = _prepare_output(config)
    with _DestinationLock(output_dir, config.dataset_name):
        _preflight_destination(config)
        # A sibling keeps Windows paths no longer than the live destination while preserving
        # same-volume rename semantics.
        stage_root = Path(tempfile.mkdtemp(prefix=".ps-", dir=output_dir.parent))
        staged_config = replace(config, output_dir=stage_root, overwrite=False)
        try:
            staged = operation(staged_config)
            return _publish_staged(staged, stage_root=stage_root, config=config)
        finally:
            shutil.rmtree(stage_root, ignore_errors=True)


def _copy_and_attach_evidence(
    passport: PrivacyPassport,
    output_dir: Path,
    inputs: Sequence[EvidenceInput],
) -> None:
    for evidence_input in inputs:
        source = Path(evidence_input.path)
        if not source.is_file():
            raise ValidationError(f"Evidence input is not a file: {source}")
        target = output_dir / source.name
        if source.resolve() != target.resolve():
            if target.exists():
                source_digest, _ = hash_file(source)
                target_digest, _ = hash_file(target)
                if source_digest != target_digest:
                    raise ValidationError(
                        f"Evidence output collides with another artifact: {target}"
                    )
            else:
                shutil.copy2(source, target)
        passport.add_evidence(target, adapter=evidence_input.adapter)


def _finalize(
    *,
    data: Any,
    dataset_path: Path,
    tables: Mapping[str, Any],
    config: GreatGeneratorPrivacyConfig,
    generator_version: str,
    generation_configuration: Mapping[str, Any],
) -> GreatGeneratorResult:
    from great_generator.io import build_generation_manifest

    output_dir = Path(config.output_dir)
    asset = PrivacyAsset.from_file(
        dataset_path,
        name=config.dataset_name,
        version=config.dataset_version,
        asset_type="synthetic_dataset",
    )
    configuration_digest = _sha256(generation_configuration)
    observed_at = config.generated_at or utc_now()
    manifest = build_generation_manifest(
        dataset_name=config.dataset_name,
        tables=tables,
        engine="pandas",
        seed=generation_configuration.get("seed"),
        schema_fingerprint=_exact_schema_digest(asset),
        parameters={
            "configuration_digest": configuration_digest,
            "generation_method": GenerationMethod(config.generation_method).value,
            "source_data_classification": SourceDataClassification(
                config.source_data_classification
            ).value,
            "training_data_used": config.training_data_used,
            "privacy_mechanism_status": config.privacy_mechanism_status,
            "assumptions": list(config.assumptions),
        },
        warnings=list(config.limitations),
        real_data_ingested=bool(config.training_data_used),
        generated_at=observed_at.isoformat(),
    )
    # Avoid publishing raw column names or example values in the assurance artifact.
    manifest["tables"] = {
        name: {"row_count": details.get("row_count")}
        for name, details in manifest["tables"].items()
    }
    manifest["generator"] = {"name": "great-generator", "version": generator_version}
    manifest_path = output_dir / f"{config.dataset_name}.generation-manifest.json"
    if manifest_path.exists() and not config.overwrite:
        raise ValidationError(f"Generation manifest already exists: {manifest_path}")
    write_json(manifest_path, manifest)

    passport = PrivacyPassport.create(
        asset=asset,
        purpose=config.purpose,
        destination=config.destination,
        consumer_id=config.consumer_id,
        consumer_class=config.consumer_class,
        issuer_id=config.issuer_id,
        generator="great-generator",
        generator_version=generator_version,
        generation_method=config.generation_method,
        methodology="Schema-first artificial-data generation through Great-Generator.",
        source_data_classification=config.source_data_classification,
    )
    passport.document.created_at = observed_at
    if passport.document.generation is None:  # pragma: no cover - create guarantees provenance
        raise ValidationError("Generation provenance was not created")
    passport.document.generation.configuration_digest = configuration_digest
    passport.document.generation.private_data_use = PrivateDataUse(
        preprocessing=config.training_data_used,
        model_selection=False,
        training=config.training_data_used,
        validation=False,
        generation=config.training_data_used,
        postprocessing=False,
    )
    passport.document.extensions["org.greatdatalabs.great-generator"] = {
        "manifest_version": manifest["manifest_version"],
        "generation_manifest": manifest_path.name,
        "configuration_digest": configuration_digest,
        "privacy_mechanism_status": config.privacy_mechanism_status,
    }
    manifest_digest, manifest_size = hash_file(manifest_path)
    passport.add_evidence(
        EvidenceRecord(
            id=f"urn:privacy-aware:evidence:sha256:{manifest_digest}",
            kind=EvidenceKind.GOVERNANCE_DECLARATION,
            category=EvidenceCategory.SYNTHETIC_DATA_PROVENANCE,
            type="great-generator.generation-manifest",
            version=str(manifest["manifest_version"]),
            status=EvidenceStatus.SELF_DECLARED,
            assessment_method="producer_declaration",
            evaluator=SoftwareComponent(
                name="great-generator",
                version=generator_version,
                uri="https://github.com/GreatDataLabs/great-generator",
            ),
            observed_at=observed_at,
            scope="entire generated artifact",
            configuration={"configuration_digest": configuration_digest},
            result={
                "privacy_mechanism_status": config.privacy_mechanism_status,
                "training_data_used": config.training_data_used,
                "assumptions": list(config.assumptions),
            },
            limitations=list(config.limitations),
            evidence_artifact=Fingerprint(
                kind=FingerprintKind.ARTIFACT_BYTES,
                digest=manifest_digest,
                scope=manifest_path.name,
                size_bytes=manifest_size,
            ),
            source_uri=manifest_path.name,
        )
    )
    _copy_and_attach_evidence(passport, output_dir, config.evidence)
    if config.signing is not None:
        passport.sign(
            private_key_path=config.signing.private_key_path,
            issuer_id=config.signing.issuer_id,
            expires_at=config.signing.expires_at,
            issuer_role=config.signing.issuer_role,
            scope=config.signing.scope,
        )
    passport_path = output_dir / f"{config.dataset_name}.privacy-passport.json"
    if passport_path.exists() and not config.overwrite:
        raise ValidationError(f"PrivacyPassport already exists: {passport_path}")
    passport.save(passport_path)
    return GreatGeneratorResult(
        data=data,
        dataset_path=dataset_path,
        passport_path=passport_path,
        generation_manifest_path=manifest_path,
        passport=passport,
    )


def generate_from_schema_with_passport(
    schema: Any,
    *,
    rows: int = 100,
    seed: int | None = None,
    privacy_config: GreatGeneratorPrivacyConfig,
    table_name: str = "sample",
    **generation_options: Any,
) -> GreatGeneratorResult:
    """Generate one real Great-Generator dataset and an opt-in PrivacyPassport."""

    generate_from_schema, _, export_dataset, export_data, generator_version = _great_generator()

    def operation(staged_config: GreatGeneratorPrivacyConfig) -> GreatGeneratorResult:
        data = generate_from_schema(
            schema,
            rows=rows,
            seed=seed,
            table_name=table_name,
            **generation_options,
        )
        if isinstance(data, tuple):
            raise ValidationError(
                "return_report=True is not supported by this producer integration"
            )
        dataset_path = _export_generated_data(
            data,
            config=staged_config,
            export_dataset=export_dataset,
            export_data=export_data,
            table_name=table_name,
        )
        return _finalize(
            data=data,
            dataset_path=dataset_path,
            tables={table_name: data},
            config=staged_config,
            generator_version=generator_version,
            generation_configuration={
                "workflow": "generate_from_schema",
                "schema": schema,
                "rows": rows,
                "seed": seed,
                "table_name": table_name,
                "options": generation_options,
            },
        )

    return _run_staged(privacy_config, operation)


def generate_relational_with_passport(
    tables: Mapping[str, Any],
    *,
    rows: Mapping[str, int] | int | None = None,
    relationships: list[str | Mapping[str, str]] | None = None,
    seed: int | None = None,
    privacy_config: GreatGeneratorPrivacyConfig,
    **generation_options: Any,
) -> GreatGeneratorResult:
    """Generate related tables through Great-Generator and passport the directory."""

    _, generate_relational, export_dataset, export_data, generator_version = _great_generator()

    def operation(staged_config: GreatGeneratorPrivacyConfig) -> GreatGeneratorResult:
        data = generate_relational(
            tables,
            rows=rows,
            relationships=relationships,
            seed=seed,
            **generation_options,
        )
        dataset_path = _export_generated_data(
            data,
            config=staged_config,
            export_dataset=export_dataset,
            export_data=export_data,
            table_name=None,
        )
        return _finalize(
            data=data,
            dataset_path=dataset_path,
            tables=data,
            config=staged_config,
            generator_version=generator_version,
            generation_configuration={
                "workflow": "generate_relational",
                "tables": tables,
                "rows": rows,
                "relationships": relationships,
                "seed": seed,
                "options": generation_options,
            },
        )

    return _run_staged(privacy_config, operation)
