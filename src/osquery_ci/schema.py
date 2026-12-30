"""Typed loader for the embedded or custom osquery table catalog."""

from __future__ import annotations

import json
from collections.abc import Mapping
from dataclasses import dataclass
from importlib.resources import files
from pathlib import Path
from typing import Any

from osquery_ci.models import KNOWN_PLATFORMS


class SchemaError(ValueError):
    """Raised when a schema file cannot be loaded."""


@dataclass(frozen=True)
class TableInfo:
    """One osquery table and the platforms that publish it."""

    name: str
    platforms: tuple[str, ...]
    description: str = ""
    evented: bool = False
    columns: tuple[str, ...] = ()


@dataclass(frozen=True)
class SchemaCatalog:
    """Pinned osquery table catalog used by the validator."""

    osquery_version: str
    source: str
    tables: dict[str, TableInfo]

    @property
    def table_count(self) -> int:
        return len(self.tables)

    def platforms_for(self, table: str) -> tuple[str, ...] | None:
        info = self.tables.get(table)
        if info is None:
            return None
        return info.platforms

    def __contains__(self, table: object) -> bool:
        return isinstance(table, str) and table in self.tables


def _normalize_platforms(value: Any, table: str) -> tuple[str, ...]:
    if isinstance(value, str):
        items = [part.strip().lower() for part in value.split(",") if part.strip()]
    elif isinstance(value, (list, tuple)):
        items = [str(part).strip().lower() for part in value if str(part).strip()]
    else:
        raise SchemaError(f"table {table} platforms must be a list or comma-separated string")
    platforms: list[str] = []
    for item in items:
        if item not in KNOWN_PLATFORMS:
            raise SchemaError(f"table {table} has unknown platform {item}")
        if item not in platforms:
            platforms.append(item)
    if not platforms:
        raise SchemaError(f"table {table} has no supported platforms")
    return tuple(platform for platform in KNOWN_PLATFORMS if platform in platforms)


def _column_names(value: Any) -> tuple[str, ...]:
    if not isinstance(value, list):
        return ()
    names: list[str] = []
    for item in value:
        if isinstance(item, str) and item.strip():
            names.append(item.strip())
        elif isinstance(item, Mapping) and item.get("name"):
            names.append(str(item["name"]).strip())
    return tuple(names)


def _table_info(name: str, value: Any) -> TableInfo:
    table = name.strip().lower()
    if isinstance(value, Mapping):
        platforms = _normalize_platforms(value.get("platforms"), table)
        description = str(value.get("description") or "")
        evented = bool(value.get("evented"))
        columns = _column_names(value.get("columns"))
    else:
        platforms = _normalize_platforms(value, table)
        description = ""
        evented = False
        columns = ()
    return TableInfo(
        name=table,
        platforms=platforms,
        description=description,
        evented=evented,
        columns=columns,
    )


def catalog_from_payload(payload: Any, default_source: str = "custom") -> SchemaCatalog:
    raw_tables: Any
    osquery_version = ""
    source = default_source
    if isinstance(payload, dict) and isinstance(payload.get("tables"), dict):
        raw_tables = payload["tables"]
        osquery_version = str(payload.get("osquery_version") or "")
        source = str(payload.get("source") or default_source)
        declared_count = payload.get("table_count")
        if declared_count is not None and int(declared_count) != len(raw_tables):
            raise SchemaError(
                f"table_count {declared_count} does not match {len(raw_tables)} tables"
            )
    elif isinstance(payload, dict) and all(isinstance(key, str) for key in payload):
        if "tables" in payload and not isinstance(payload["tables"], dict):
            raise SchemaError("schema tables must be a mapping")
        raw_tables = {
            key: value
            for key, value in payload.items()
            if key not in {"source", "osquery_version", "table_count"}
        }
        source = str(payload.get("source") or default_source)
        osquery_version = str(payload.get("osquery_version") or "")
    elif isinstance(payload, list):
        raw_tables = {}
        for item in payload:
            if not isinstance(item, dict) or not item.get("name"):
                raise SchemaError("schema list entries must include a name")
            raw_tables[str(item["name"])] = item
    else:
        raise SchemaError("schema JSON must be a mapping or a list of tables")

    tables: dict[str, TableInfo] = {}
    for name, value in raw_tables.items():
        table = str(name).strip().lower()
        if not table:
            continue
        platforms_value = value.get("platforms") if isinstance(value, Mapping) else value
        if isinstance(platforms_value, (list, tuple)):
            known = [
                str(part).strip().lower()
                for part in platforms_value
                if str(part).strip().lower() in KNOWN_PLATFORMS
            ]
            if not known:
                continue
        tables[table] = _table_info(table, value)
    if not tables:
        raise SchemaError("schema does not contain any tables")
    return SchemaCatalog(osquery_version=osquery_version, source=source, tables=tables)


def _read_json(path: Path) -> Any:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise SchemaError(f"schema file is not valid JSON: {path}: {exc}") from exc


def load_schema(path: str | Path | None = None) -> SchemaCatalog:
    """Return the typed osquery table catalog."""
    if path is None:
        payload = json.loads(
            files("osquery_ci").joinpath("osquery_tables.json").read_text(encoding="utf-8")
        )
        catalog = catalog_from_payload(payload, default_source="osquery/osquery specs")
        if catalog.table_count < 100:
            raise SchemaError(
                f"embedded schema has {catalog.table_count} tables; expected at least 100"
            )
        return catalog

    schema_path = Path(path)
    if not schema_path.is_file():
        raise SchemaError(f"schema file not found: {schema_path}")
    return catalog_from_payload(_read_json(schema_path), default_source=str(schema_path))


def table_count(schema: SchemaCatalog | None = None) -> int:
    catalog = schema if schema is not None else load_schema()
    return catalog.table_count
