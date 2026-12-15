"""Strict JSON/YAML configuration loading."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import yaml

from .errors import ValidationError
from .jsonutil import load_json


class _UniqueKeyLoader(yaml.SafeLoader):
    pass


def _construct_mapping(loader: _UniqueKeyLoader, node: yaml.MappingNode, deep: bool = False) -> Any:
    mapping: dict[Any, Any] = {}
    for key_node, value_node in node.value:
        key = loader.construct_object(key_node, deep=deep)
        if key in mapping:
            raise ValidationError(f"Duplicate YAML mapping key: {key!r}")
        mapping[key] = loader.construct_object(value_node, deep=deep)
    return mapping


_UniqueKeyLoader.add_constructor(
    yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG,
    _construct_mapping,
)


def load_json_or_yaml(path: str | Path, *, max_bytes: int = 4 * 1024 * 1024) -> Any:
    target = Path(path)
    if target.suffix.lower() == ".json":
        return load_json(target, max_bytes=max_bytes)
    try:
        if target.stat().st_size > max_bytes:
            raise ValidationError(f"Configuration exceeds {max_bytes} byte limit: {target}")
        return yaml.load(target.read_text(encoding="utf-8"), Loader=_UniqueKeyLoader)
    except ValidationError:
        raise
    except (OSError, UnicodeDecodeError, yaml.YAMLError) as exc:
        raise ValidationError(f"Invalid configuration {target}: {exc}") from exc
