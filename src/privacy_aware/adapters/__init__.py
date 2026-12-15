"""Built-in evidence adapters."""

from .anonymeter import AnonymeterAdapter
from .generic import GenericEvidenceAdapter
from .presidio import PresidioAdapter

__all__ = ["AnonymeterAdapter", "GenericEvidenceAdapter", "PresidioAdapter"]
