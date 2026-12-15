"""Strict JSON and RFC 8785 helpers."""

from __future__ import annotations

import json
import math
from collections.abc import Iterable
from pathlib import Path
from typing import Any

import rfc8785

from .errors import ValidationError


def _reject_constant(value: str) -> None:
    raise ValidationError(f"Non-finite JSON number is not permitted: {value}")


def _unique_object(pairs: Iterable[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValidationError(f"Duplicate JSON object key: {key!r}")
        result[key] = value
    return result


def loads_json(data: str | bytes) -> Any:
    """Parse JSON while rejecting duplicate keys and non-finite numbers."""

    try:
        return json.loads(
            data,
            object_pairs_hook=_unique_object,
            parse_constant=_reject_constant,
        )
    except ValidationError:
        raise
    except (json.JSONDecodeError, UnicodeDecodeError) as exc:
        raise ValidationError(f"Invalid JSON: {exc}") from exc


def load_json(path: str | Path, *, max_bytes: int = 16 * 1024 * 1024) -> Any:
    target = Path(path)
    try:
        size = target.stat().st_size
    except OSError as exc:
        raise ValidationError(f"Cannot read JSON file {target}: {exc}") from exc
    if size > max_bytes:
        raise ValidationError(f"JSON file exceeds {max_bytes} byte limit: {target}")
    try:
        return loads_json(target.read_bytes())
    except OSError as exc:
        raise ValidationError(f"Cannot read JSON file {target}: {exc}") from exc


def _check_finite(value: Any, path: str = "$") -> None:
    if isinstance(value, float) and not math.isfinite(value):
        raise ValidationError(f"Non-finite number at {path}")
    if isinstance(value, dict):
        for key, child in value.items():
            if not isinstance(key, str):
                raise ValidationError(f"JSON object key at {path} is not a string")
            _check_finite(child, f"{path}.{key}")
    elif isinstance(value, (list, tuple)):
        for index, child in enumerate(value):
            _check_finite(child, f"{path}[{index}]")


def canonicalize(value: Any) -> bytes:
    """Return RFC 8785 canonical JSON bytes."""

    _check_finite(value)
    try:
        return rfc8785.dumps(value)
    except (rfc8785.CanonicalizationError, UnicodeError, TypeError, ValueError) as exc:
        raise ValidationError(f"Value cannot be represented as RFC 8785 JSON: {exc}") from exc


def dumps_pretty(value: Any) -> str:
    _check_finite(value)
    return json.dumps(value, indent=2, ensure_ascii=False, allow_nan=False) + "\n"


def write_json(path: str | Path, value: Any) -> None:
    """Atomically write human-readable JSON."""

    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    temporary = target.with_name(f".{target.name}.tmp")
    temporary.write_text(dumps_pretty(value), encoding="utf-8", newline="\n")
    temporary.replace(target)
