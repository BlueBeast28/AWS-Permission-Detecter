"""JSON Schema validation against the shared contracts in shared/schemas."""

from __future__ import annotations

import json
from functools import lru_cache
from pathlib import Path

from jsonschema import Draft202012Validator
from referencing import Registry, Resource

from common.errors import ConfigError, ValidationError

SCHEMA_FILES = {
    "iam-role": "iam-role.schema.json",
    "snapshot": "snapshot.schema.json",
    "finding": "finding.schema.json",
    "report": "report.schema.json",
}


@lru_cache(maxsize=4)
def _load(schemas_dir: str) -> tuple[Registry, dict]:
    base = Path(schemas_dir)
    registry = Registry()
    schemas = {}
    for name, filename in SCHEMA_FILES.items():
        path = base / filename
        try:
            contents = json.loads(path.read_text(encoding="utf-8"))
        except FileNotFoundError as exc:
            raise ConfigError(f"Schema file not found: {filename}", {"path": str(path)}) from exc
        except json.JSONDecodeError as exc:
            raise ConfigError(f"Schema file is not valid JSON: {filename}", {"error": str(exc)}) from exc
        resource = Resource.from_contents(contents)
        registry = registry.with_resource(contents["$id"], resource)
        schemas[name] = contents
    return registry, schemas


class SchemaValidator:
    def __init__(self, schemas_dir: Path):
        self.schemas_dir = Path(schemas_dir)
        self._registry, self._schemas = _load(str(self.schemas_dir.resolve()))
        self._validators = {
            name: Draft202012Validator(schema, registry=self._registry)
            for name, schema in self._schemas.items()
        }

    def errors(self, instance: object, schema_name: str, limit: int = 10) -> list[str]:
        validator = self._validators.get(schema_name)
        if validator is None:
            raise ConfigError(f"Unknown schema '{schema_name}'.")
        messages = []
        for error in sorted(validator.iter_errors(instance), key=lambda e: list(e.absolute_path)):
            location = "/".join(str(p) for p in error.absolute_path) or "(root)"
            messages.append(f"{location}: {error.message[:300]}")
            if len(messages) >= limit:
                break
        return messages

    def validate(self, instance: object, schema_name: str) -> None:
        messages = self.errors(instance, schema_name)
        if messages:
            raise ValidationError(
                f"Data does not match the {schema_name} schema.",
                {"schema": schema_name, "errors": messages},
            )
