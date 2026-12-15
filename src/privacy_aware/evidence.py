"""Evidence adapter protocol and discovery."""

from __future__ import annotations

from importlib import metadata
from pathlib import Path
from typing import Protocol, cast

from .errors import EvidenceError
from .models import EvidenceRecord


class EvidenceAdapter(Protocol):
    name: str

    def import_file(self, path: str | Path) -> EvidenceRecord:
        """Normalize one external report into an Open Privacy Evidence record."""


def _built_in_adapter(name: str) -> EvidenceAdapter | None:
    if name == "generic":
        from .adapters.generic import GenericEvidenceAdapter

        return GenericEvidenceAdapter()
    if name == "anonymeter":
        from .adapters.anonymeter import AnonymeterAdapter

        return AnonymeterAdapter()
    if name == "presidio":
        from .adapters.presidio import PresidioAdapter

        return PresidioAdapter()
    return None


def get_adapter(name: str) -> EvidenceAdapter:
    built_in = _built_in_adapter(name)
    if built_in is not None:
        return built_in
    try:
        candidates = metadata.entry_points(group="privacy_aware.evidence_adapters")
    except TypeError:  # pragma: no cover - Python/importlib compatibility
        candidates = metadata.entry_points().select(group="privacy_aware.evidence_adapters")
    for entry_point in candidates:
        if entry_point.name == name:
            adapter = entry_point.load()()
            if not hasattr(adapter, "import_file"):
                raise EvidenceError(f"Adapter {name!r} does not implement import_file")
            return cast(EvidenceAdapter, adapter)
    raise EvidenceError(f"Unknown evidence adapter {name!r}")


def import_evidence(path: str | Path, *, adapter: str = "generic") -> EvidenceRecord:
    return get_adapter(adapter).import_file(path)
