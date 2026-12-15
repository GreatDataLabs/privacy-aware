"""JSON Schema loading and validation."""

from __future__ import annotations

from importlib import resources
from typing import Any, Literal

from jsonschema import Draft202012Validator, FormatChecker
from referencing import Registry, Resource

from .errors import ValidationError
from .jsonutil import loads_json

SchemaName = Literal["asset", "passport", "evidence", "attestation", "policy"]


def load_schema(name: SchemaName) -> dict[str, Any]:
    resource = (
        resources.files("privacy_aware")
        .joinpath("schemas")
        .joinpath("v0.1")
        .joinpath(f"{name}.schema.json")
    )
    try:
        value = loads_json(resource.read_bytes())
    except FileNotFoundError as exc:
        raise ValidationError(f"Packaged schema is missing: {name}") from exc
    if not isinstance(value, dict):
        raise ValidationError(f"Packaged schema is not an object: {name}")
    return value


def validate_schema(instance: Any, name: SchemaName) -> None:
    schemas = {
        schema_name: load_schema(schema_name)
        for schema_name in ("asset", "passport", "evidence", "attestation", "policy")
    }
    registry = Registry().with_resources(
        (
            str(schema["$id"]),
            Resource.from_contents(schema),
        )
        for schema in schemas.values()
    )
    validator = Draft202012Validator(
        schemas[name], registry=registry, format_checker=FormatChecker()
    )
    errors = sorted(validator.iter_errors(instance), key=lambda item: list(item.absolute_path))
    if not errors:
        return
    messages: list[str] = []
    for error in errors[:20]:
        location = "$"
        for part in error.absolute_path:
            location += f"[{part}]" if isinstance(part, int) else f".{part}"
        messages.append(f"{location}: {error.message}")
    if len(errors) > 20:
        messages.append(f"... {len(errors) - 20} more schema error(s)")
    raise ValidationError("Schema validation failed:\n" + "\n".join(messages))
