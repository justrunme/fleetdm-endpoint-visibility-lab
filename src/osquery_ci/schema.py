"""Load the embedded or custom osquery table catalog."""

from __future__ import annotations

import json
from importlib.resources import files
from pathlib import Path
from typing import Any


KNOWN_PLATFORMS = ("linux", "darwin", "windows")


class SchemaError(ValueError):
    """Raised when a schema file cannot be loaded."""


def _normalize_platforms(value: Any, table: str) -> tuple[str, ...]:
    if isinstance(value, str):
        items = [part.strip().lower() for part in value.split(",") if part.strip()]
    elif isinstance(value, (list, tuple)):
        items = [str(part).strip().lower() for part in value if str(part).strip()]
    else:
        raise SchemaError(f"table {table} platforms must be a list or comma-separated string")
    platforms = []
    for item in items:
        if item not in KNOWN_PLATFORMS:
            raise SchemaError(f"table {table} has unknown platform {item}")
        if item not in platforms:
            platforms.append(item)
    if not platforms:
        raise SchemaError(f"table {table} has no platforms")
    return tuple(platforms)


def _tables_from_payload(payload: Any) -> dict[str, tuple[str, ...]]:
    raw_tables: Any
    if isinstance(payload, dict) and isinstance(payload.get("tables"), dict):
        raw_tables = payload["tables"]
    elif isinstance(payload, dict) and all(isinstance(key, str) for key in payload):
        if "tables" in payload and not isinstance(payload["tables"], dict):
            raise SchemaError("schema tables must be a mapping")
        raw_tables = {key: value for key, value in payload.items() if key != "source"}
    elif isinstance(payload, list):
        raw_tables = {}
        for item in payload:
            if not isinstance(item, dict) or not item.get("name"):
                raise SchemaError("schema list entries must include a name")
            raw_tables[str(item["name"])] = item.get("platforms")
    else:
        raise SchemaError("schema JSON must be a mapping or a list of tables")

    tables: dict[str, tuple[str, ...]] = {}
    for name, platforms in raw_tables.items():
        table = str(name).strip().lower()
        if not table:
            continue
        tables[table] = _normalize_platforms(platforms, table)
    if not tables:
        raise SchemaError("schema does not contain any tables")
    return tables


def load_schema(path: str | Path | None = None) -> dict[str, tuple[str, ...]]:
    """Return table name to supported platforms."""
    if path is None:
        payload = json.loads(files("osquery_ci").joinpath("osquery_tables.json").read_text(encoding="utf-8"))
        return _tables_from_payload(payload)

    schema_path = Path(path)
    if not schema_path.is_file():
        raise SchemaError(f"schema file not found: {schema_path}")
    try:
        payload = json.loads(schema_path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise SchemaError(f"schema file is not valid JSON: {schema_path}: {exc}") from exc
    return _tables_from_payload(payload)


def table_count(schema: dict[str, tuple[str, ...]] | None = None) -> int:
    catalog = schema if schema is not None else load_schema()
    return len(catalog)
