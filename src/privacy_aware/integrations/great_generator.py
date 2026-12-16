"""Opt-in Great-Generator producer integration.

The integration calls Great-Generator's public 0.1.x API and leaves its existing return
types unchanged. PrivacyPassport creation is explicit through these companion functions;
signing occurs only when the caller supplies a ``SigningConfig``.
"""

from __future__ import annotations

import hashlib
import shutil
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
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
    if path.is_dir():
        shutil.rmtree(path)
    else:
        path.unlink()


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
        return Path(locations[0]) if table_name is not None else output_path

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
    return exported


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
    _prepare_output(privacy_config)
    data = generate_from_schema(
        schema,
        rows=rows,
        seed=seed,
        table_name=table_name,
        **generation_options,
    )
    if isinstance(data, tuple):
        raise ValidationError("return_report=True is not supported by this producer integration")
    dataset_path = _export_generated_data(
        data,
        config=privacy_config,
        export_dataset=export_dataset,
        export_data=export_data,
        table_name=table_name,
    )
    return _finalize(
        data=data,
        dataset_path=dataset_path,
        tables={table_name: data},
        config=privacy_config,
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
    _prepare_output(privacy_config)
    data = generate_relational(
        tables,
        rows=rows,
        relationships=relationships,
        seed=seed,
        **generation_options,
    )
    dataset_path = _export_generated_data(
        data,
        config=privacy_config,
        export_dataset=export_dataset,
        export_data=export_data,
        table_name=None,
    )
    return _finalize(
        data=data,
        dataset_path=dataset_path,
        tables=data,
        config=privacy_config,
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
