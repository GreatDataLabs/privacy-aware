"""High-level PrivacyPassport SDK object."""

from __future__ import annotations

import uuid
from datetime import datetime
from pathlib import Path
from typing import Any

from pydantic import ValidationError as PydanticValidationError

from .asset import PrivacyAsset
from .errors import ValidationError
from .evidence import import_evidence
from .jsonutil import load_json, write_json
from .models import (
    AssetIdentity,
    AssetType,
    EvidenceRecord,
    GenerationMethod,
    GenerationProvenance,
    Governance,
    Party,
    PassportDocument,
    PrivacyClaim,
    PrivateDataUse,
    ProcessingContext,
    SoftwareComponent,
    SourceDataClassification,
)
from .schema import validate_schema
from .signing import sign_document


class PrivacyPassport:
    """Mutable convenience wrapper around a validated ``PassportDocument``."""

    def __init__(self, document: PassportDocument, *, source_path: Path | None = None) -> None:
        self.document = document
        self.source_path = source_path

    @classmethod
    def create(
        cls,
        *,
        asset: PrivacyAsset | AssetIdentity | None = None,
        context: ProcessingContext | None = None,
        purpose: str = "unspecified",
        destination: str = "unspecified",
        consumer_id: str | None = None,
        consumer_class: str | None = None,
        distribution_model: str | None = None,
        sharing_context: str | None = None,
        jurisdictions: list[str] | None = None,
        data_categories: list[str] | None = None,
        sensitivity_classification: str | None = None,
        retention_requirements: list[str] | None = None,
        policy_references: list[str] | None = None,
        issuer_id: str = "self-declared",
        dataset: str | Path | None = None,
        dataset_name: str | None = None,
        dataset_version: str | None = None,
        generator: str | None = None,
        generation_method: str | GenerationMethod | None = None,
        generator_version: str = "unspecified",
        methodology: str | None = None,
        source_data_classification: str | SourceDataClassification = "unknown",
        dataset_id: str | None = None,
        passport_id: str | None = None,
    ) -> PrivacyPassport:
        if asset is None:
            if dataset is None or dataset_name is None or dataset_version is None:
                raise ValidationError(
                    "create requires asset=PrivacyAsset or dataset, dataset_name, and dataset_version"
                )
            inferred_type = (
                AssetType.SYNTHETIC_DATASET
                if generation_method is not None
                else AssetType.STRUCTURED_DATASET
            )
            asset_object = PrivacyAsset.from_file(
                dataset,
                name=dataset_name,
                version=dataset_version,
                asset_type=inferred_type,
                asset_id=dataset_id,
            )
            asset_identity = asset_object.identity
        elif isinstance(asset, PrivacyAsset):
            asset_identity = asset.identity
        else:
            asset_identity = asset

        provenance: GenerationProvenance | None = None
        if generator is not None or generation_method is not None:
            if generator is None or generation_method is None:
                raise ValidationError("generator and generation_method must be supplied together")
            method = GenerationMethod(generation_method)
            classification = SourceDataClassification(source_data_classification)
            provenance = GenerationProvenance(
                generator=SoftwareComponent(name=generator, version=generator_version),
                method=method,
                methodology=methodology
                or f"{method.value} generation, as declared by the passport issuer.",
                source_data_classification=classification,
                private_data_use=PrivateDataUse(),
            )
        processing_context = context or ProcessingContext(
            purpose=purpose,
            destination=destination,
            consumer_id=consumer_id,
            consumer_class=consumer_class,
            distribution_model=distribution_model,
            sharing_context=sharing_context,
            jurisdictions=jurisdictions or [],
            data_categories=data_categories or [],
            sensitivity_classification=sensitivity_classification
            or SourceDataClassification(source_data_classification).value,
            retention_requirements=retention_requirements or [],
            policy_references=policy_references or [],
        )
        document = PassportDocument(
            id=passport_id or f"urn:uuid:{uuid.uuid4()}",
            asset=asset_identity,
            context=processing_context,
            generation=provenance,
            governance=Governance(
                issuer=Party(id=issuer_id, role="passport_issuer"),
                intended_uses=[processing_context.purpose]
                if processing_context.purpose != "unspecified"
                else [],
                data_classification=processing_context.sensitivity_classification,
            ),
        )
        return cls(document)

    @classmethod
    def load(cls, path: str | Path) -> PrivacyPassport:
        target = Path(path)
        raw: Any = load_json(target)
        if not isinstance(raw, dict):
            raise ValidationError("Passport must be a JSON object")
        validate_schema(raw, "passport")
        try:
            document = PassportDocument.model_validate(raw)
        except PydanticValidationError as exc:
            raise ValidationError(f"Passport semantic validation failed: {exc}") from exc
        return cls(document, source_path=target)

    def validate(self) -> None:
        validate_schema(self.document.model_dump(mode="json"), "passport")
        PassportDocument.model_validate(self.document.model_dump(mode="python"))

    def save(self, path: str | Path) -> None:
        self.validate()
        target = Path(path)
        write_json(target, self.document.model_dump(mode="json"))
        self.source_path = target

    def add_evidence(
        self, report: str | Path | EvidenceRecord, *, adapter: str = "generic"
    ) -> PrivacyPassport:
        record = (
            report
            if isinstance(report, EvidenceRecord)
            else import_evidence(report, adapter=adapter)
        )
        if any(existing.id == record.id for existing in self.document.evidence):
            raise ValidationError(f"Evidence ID already exists: {record.id}")
        updates: dict[str, str] = {}
        if record.assessed_asset_id is None:
            updates["assessed_asset_id"] = self.document.asset.id
        if record.assessed_asset_version is None:
            updates["assessed_asset_version"] = self.document.asset.version
        if updates:
            record = record.model_copy(update=updates)
        self.document.evidence.append(record)
        return self

    def add_claim(self, claim: PrivacyClaim) -> PrivacyPassport:
        if any(existing.id == claim.id for existing in self.document.claims):
            raise ValidationError(f"Claim ID already exists: {claim.id}")
        candidate = self.document.model_copy(deep=True)
        candidate.claims.append(claim)
        PassportDocument.model_validate(candidate.model_dump(mode="python"))
        self.document.claims.append(claim)
        return self

    def sign(
        self,
        *,
        private_key_path: str | Path,
        issuer_id: str,
        expires_at: datetime | None = None,
        purpose: str = "privacy-aware-passport-issuance",
        issuer_role: str = "producer",
        claim_types: list[str] | None = None,
        scope: str | None = None,
    ) -> PrivacyPassport:
        attestation = sign_document(
            self.document,
            private_key_path=private_key_path,
            issuer_id=issuer_id,
            expires_at=expires_at,
            purpose=purpose,
            issuer_role=issuer_role,
            claim_types=claim_types,
            scope=scope,
        )
        self.document.attestations.append(attestation)
        return self

    def export_report(
        self,
        path: str | Path,
        *,
        format: str = "markdown",
        verification: Any | None = None,
        decision: Any | None = None,
    ) -> None:
        from .reports import export_report

        export_report(
            self.document, path, format=format, verification=verification, decision=decision
        )
