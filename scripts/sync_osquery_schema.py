#!/usr/bin/env python3
"""Generate osquery_tables.json from official osquery 5.14.1 table specs."""

from __future__ import annotations

import argparse
import json
import re
import sys
import tarfile
import tempfile
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Mapping, Sequence


OSQUERY_VERSION = "5.14.1"
SOURCE = "osquery/osquery specs"
CORE_PLATFORMS = ("linux", "darwin", "windows")
GITHUB_ARCHIVE = (
    "https://github.com/osquery/osquery/archive/refs/tags/{version}.tar.gz"
)
DEFAULT_OUTPUT = (
    Path(__file__).resolve().parent.parent / "src" / "osquery_ci" / "osquery_tables.json"
)

PLATFORM_DIRECTORIES: dict[str, tuple[str, ...]] = {
    "linux": ("linux",),
    "darwin": ("darwin",),
    "windows": ("windows",),
    "posix": ("linux", "darwin"),
    "macwin": ("darwin", "windows"),
    "linwin": ("linux", "windows"),
    "utility": CORE_PLATFORMS,
    "sleuthkit": CORE_PLATFORMS,
    "yara": CORE_PLATFORMS,
    "freebsd": (),
}

CMAKE_PLATFORM_NAMES = {
    "linux": "linux",
    "macos": "darwin",
    "darwin": "darwin",
    "windows": "windows",
}
CMAKE_TABLE_RE = re.compile(r"([A-Za-z0-9_./-]+\.table)(?::([A-Za-z0-9_,]+))?")

SKIP_TABLE_FILES = {"example.table"}


class TableParseError(ValueError):
    """Raised when a .table DSL file cannot be parsed."""


@dataclass
class ColumnSpec:
    name: str
    type: str
    description: str = ""

    def to_dict(self) -> dict[str, str]:
        return {"name": self.name, "type": self.type, "description": self.description}


@dataclass
class TableSpec:
    name: str
    description: str = ""
    platforms: tuple[str, ...] = ()
    evented: bool = False
    columns: list[ColumnSpec] = field(default_factory=list)

    def merge(self, other: TableSpec) -> TableSpec:
        platforms = tuple(
            platform
            for platform in CORE_PLATFORMS
            if platform in self.platforms or platform in other.platforms
        )
        columns = self.columns if len(self.columns) >= len(other.columns) else other.columns
        description = self.description or other.description
        return TableSpec(
            name=self.name,
            description=description,
            platforms=platforms,
            evented=self.evented or other.evented,
            columns=list(columns),
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "platforms": list(self.platforms),
            "description": self.description,
            "evented": self.evented,
            "columns": [column.to_dict() for column in self.columns],
        }


def _strip_comments(text: str) -> str:
    result: list[str] = []
    index = 0
    length = len(text)
    while index < length:
        char = text[index]
        nxt = text[index + 1] if index + 1 < length else ""
        if char in {"'", '"'}:
            quote = char
            result.append(char)
            index += 1
            while index < length:
                current = text[index]
                result.append(current)
                if current == "\\" and index + 1 < length:
                    result.append(text[index + 1])
                    index += 2
                    continue
                if current == quote:
                    index += 1
                    break
                index += 1
            continue
        if char == "#" or (char == "/" and nxt == "/"):
            index += 1 if char == "#" else 2
            while index < length and text[index] != "\n":
                index += 1
            continue
        if char == "/" and nxt == "*":
            index += 2
            while index + 1 < length and not (text[index] == "*" and text[index + 1] == "/"):
                index += 1
            index = min(length, index + 2)
            result.append(" ")
            continue
        result.append(char)
        index += 1
    return "".join(result)


def _skip_ws(text: str, index: int) -> int:
    while index < len(text) and text[index].isspace():
        index += 1
    return index


def _parse_string(text: str, index: int) -> tuple[str, int]:
    index = _skip_ws(text, index)
    if index >= len(text) or text[index] not in {"'", '"'}:
        raise TableParseError(f"expected string at offset {index}")
    parts: list[str] = []
    while True:
        index = _skip_ws(text, index)
        if index >= len(text) or text[index] not in {"'", '"'}:
            break
        quote = text[index]
        index += 1
        chars: list[str] = []
        while index < len(text):
            char = text[index]
            if char == "\\" and index + 1 < len(text):
                chars.append(text[index + 1])
                index += 2
                continue
            if char == quote:
                index += 1
                break
            chars.append(char)
            index += 1
        else:
            raise TableParseError("unterminated string in table spec")
        parts.append("".join(chars))
    if not parts:
        raise TableParseError(f"expected string at offset {index}")
    return "".join(parts), index


def _expect(text: str, index: int, token: str) -> int:
    index = _skip_ws(text, index)
    if not text.startswith(token, index):
        raise TableParseError(f"expected {token!r} at offset {index}")
    return index + len(token)


def _skip_balanced(text: str, index: int, open_ch: str, close_ch: str) -> int:
    index = _expect(text, index, open_ch)
    depth = 1
    while index < len(text) and depth:
        char = text[index]
        if char in {"'", '"'}:
            _, index = _parse_string(text, index)
            continue
        if char == open_ch:
            depth += 1
        elif char == close_ch:
            depth -= 1
        index += 1
    if depth:
        raise TableParseError(f"unbalanced {open_ch}{close_ch}")
    return index


def _split_top_level(body: str, separator: str = ",") -> list[str]:
    parts: list[str] = []
    current: list[str] = []
    depth = 0
    index = 0
    while index < len(body):
        char = body[index]
        if char in {"'", '"'}:
            _, next_index = _parse_string(body, index)
            current.append(body[index:next_index])
            index = next_index
            continue
        if char in {"(", "[", "{"}:
            depth += 1
        elif char in {")", "]", "}"}:
            depth -= 1
        if char == separator and depth == 0:
            part = "".join(current).strip()
            if part:
                parts.append(part)
            current = []
            index += 1
            continue
        current.append(char)
        index += 1
    tail = "".join(current).strip()
    if tail:
        parts.append(tail)
    return parts


def _iter_call_bodies(text: str, name: str) -> list[str]:
    bodies: list[str] = []
    start = 0
    while True:
        index = text.find(name, start)
        if index < 0:
            return bodies
        before_ok = index == 0 or not (text[index - 1].isalnum() or text[index - 1] == "_")
        after = _skip_ws(text, index + len(name))
        if not before_ok or after >= len(text) or text[after] != "(":
            start = index + 1
            continue
        end = _skip_balanced(text, after, "(", ")")
        bodies.append(text[after + 1 : end - 1])
        start = end


def _call_body(text: str, name: str) -> str | None:
    bodies = _iter_call_bodies(text, name)
    if not bodies:
        return None
    return bodies[0]


def _parse_column(entry: str) -> ColumnSpec | None:
    stripped = entry.strip()
    if not stripped.startswith("Column"):
        return None
    body = _call_body(stripped, "Column")
    if body is None:
        raise TableParseError(f"invalid Column entry: {entry}")
    args = _split_top_level(body)
    positional = [item for item in args if "=" not in item.split("(")[0]]
    if len(positional) < 2:
        raise TableParseError(f"Column requires name and type: {entry}")
    name, _ = _parse_string(positional[0], 0)
    type_name = positional[1].strip()
    description = ""
    if len(positional) >= 3:
        description, _ = _parse_string(positional[2], 0)
    return ColumnSpec(name=name, type=type_name, description=description)


def _parse_columns(schema_body: str) -> list[ColumnSpec]:
    body = schema_body.strip()
    if body.startswith("[") and body.endswith("]"):
        body = body[1:-1]
    columns: list[ColumnSpec] = []
    for entry in _split_top_level(body):
        column = _parse_column(entry)
        if column is not None:
            columns.append(column)
    return columns


def _parse_evented(attributes_body: str | None) -> bool:
    if not attributes_body:
        return False
    for item in _split_top_level(attributes_body):
        if "=" not in item:
            continue
        key, value = item.split("=", 1)
        if key.strip() in {"evented", "event_subscriber"} and value.strip() in {
            "True",
            "true",
            "1",
        }:
            return True
    return False


def parse_table_dsl(text: str, platforms: Sequence[str] = CORE_PLATFORMS) -> TableSpec:
    """Parse an osquery .table DSL document into a TableSpec."""
    cleaned = _strip_comments(text)
    name_body = _call_body(cleaned, "table_name")
    if name_body is None:
        raise TableParseError("missing table_name(...)")
    name, _ = _parse_string(name_body, 0)
    description = ""
    description_body = _call_body(cleaned, "description")
    if description_body is not None:
        description, _ = _parse_string(description_body, 0)
    schema_body = _call_body(cleaned, "schema")
    if schema_body is None:
        raise TableParseError(f"table {name} is missing schema([...])")
    columns = _parse_columns(schema_body)
    for extra in _iter_call_bodies(cleaned, "extended_schema"):
        parts = _split_top_level(extra)
        if len(parts) >= 2:
            columns.extend(_parse_columns(parts[1]))
    if not columns:
        raise TableParseError(f"table {name} schema has no Column entries")
    evented = _parse_evented(_call_body(cleaned, "attributes"))
    normalized = tuple(
        platform for platform in CORE_PLATFORMS if platform in {item.lower() for item in platforms}
    )
    return TableSpec(
        name=name.strip().lower(),
        description=description,
        platforms=normalized,
        evented=evented,
        columns=columns,
    )


def _cmake_platforms(raw: str) -> tuple[str, ...]:
    items = []
    for part in raw.split(","):
        mapped = CMAKE_PLATFORM_NAMES.get(part.strip().lower())
        if mapped and mapped not in items:
            items.append(mapped)
    return tuple(platform for platform in CORE_PLATFORMS if platform in items)


def parse_cmake_platforms(cmake_text: str) -> dict[str, tuple[str, ...]]:
    """Parse specs/CMakeLists.txt into relative .table path to platforms."""
    mapping: dict[str, tuple[str, ...]] = {}
    for raw_line in cmake_text.splitlines():
        line = raw_line.split("#", 1)[0]
        for match in CMAKE_TABLE_RE.finditer(line):
            path_part = match.group(1)
            platform_part = match.group(2)
            if platform_part:
                mapping[path_part] = _cmake_platforms(platform_part)
            else:
                mapping[path_part] = CORE_PLATFORMS
    return mapping


def platforms_for_spec_path(
    path: Path,
    specs_root: Path,
    cmake_platforms: dict[str, tuple[str, ...]] | None = None,
) -> tuple[str, ...]:
    """Infer linux/darwin/windows support from CMake metadata or directory layout."""
    relative = path.resolve().relative_to(specs_root.resolve()).as_posix()
    if cmake_platforms:
        if relative in cmake_platforms:
            return cmake_platforms[relative]
        return ()
    if path.name in SKIP_TABLE_FILES:
        return ()
    parts = Path(relative).parts
    if len(parts) == 1:
        return CORE_PLATFORMS
    folder = parts[0].lower()
    if folder not in PLATFORM_DIRECTORIES:
        return CORE_PLATFORMS
    return PLATFORM_DIRECTORIES[folder]


def parse_table_file(
    path: Path,
    specs_root: Path,
    cmake_platforms: dict[str, tuple[str, ...]] | None = None,
) -> TableSpec | None:
    if path.name in SKIP_TABLE_FILES:
        return None
    platforms = platforms_for_spec_path(path, specs_root, cmake_platforms)
    if not platforms:
        return None
    return parse_table_dsl(path.read_text(encoding="utf-8"), platforms)


def parse_specs_directory(specs_root: Path) -> dict[str, TableSpec]:
    if not specs_root.is_dir():
        raise FileNotFoundError(f"specs directory not found: {specs_root}")
    cmake_path = specs_root / "CMakeLists.txt"
    cmake_platforms = (
        parse_cmake_platforms(cmake_path.read_text(encoding="utf-8"))
        if cmake_path.is_file()
        else None
    )
    tables: dict[str, TableSpec] = {}
    errors: list[str] = []
    for path in sorted(specs_root.rglob("*.table")):
        try:
            spec = parse_table_file(path, specs_root, cmake_platforms)
        except TableParseError as exc:
            errors.append(f"{path}: {exc}")
            continue
        if spec is None:
            continue
        existing = tables.get(spec.name)
        tables[spec.name] = spec if existing is None else existing.merge(spec)
    if errors:
        raise TableParseError("failed to parse table specs:\n" + "\n".join(errors))
    if not tables:
        raise TableParseError(f"no .table files found under {specs_root}")
    return tables


def _normalize_platforms(value: Any, table: str) -> tuple[str, ...]:
    if isinstance(value, str):
        items = [part.strip().lower() for part in value.split(",") if part.strip()]
    elif isinstance(value, (list, tuple)):
        items = [str(part).strip().lower() for part in value if str(part).strip()]
    else:
        raise TableParseError(f"table {table} platforms must be a list or string")
    platforms = tuple(platform for platform in CORE_PLATFORMS if platform in items)
    if not platforms:
        return ()
    return platforms


def _columns_from_json(raw: Any) -> list[ColumnSpec]:
    columns: list[ColumnSpec] = []
    if not isinstance(raw, list):
        return columns
    for item in raw:
        if isinstance(item, str):
            columns.append(ColumnSpec(name=item, type="", description=""))
            continue
        if not isinstance(item, Mapping):
            continue
        name = str(item.get("name") or "").strip()
        if not name:
            continue
        columns.append(
            ColumnSpec(
                name=name,
                type=str(item.get("type") or ""),
                description=str(item.get("description") or ""),
            )
        )
    return columns


def parse_schema_json(payload: Any) -> dict[str, TableSpec]:
    """Parse official osquery schema JSON or a previously generated catalog."""
    raw_tables: Any
    if isinstance(payload, list):
        entries = payload
        tables: dict[str, TableSpec] = {}
        for item in entries:
            if not isinstance(item, Mapping) or not item.get("name"):
                raise TableParseError("schema list entries must include a name")
            name = str(item["name"]).strip().lower()
            platforms = _normalize_platforms(item.get("platforms"), name)
            if not platforms:
                continue
            tables[name] = TableSpec(
                name=name,
                description=str(item.get("description") or ""),
                platforms=platforms,
                evented=bool(item.get("evented")),
                columns=_columns_from_json(item.get("columns")),
            )
        if not tables:
            raise TableParseError("schema JSON does not contain any core tables")
        return tables

    if isinstance(payload, Mapping) and isinstance(payload.get("tables"), Mapping):
        raw_tables = payload["tables"]
    elif isinstance(payload, Mapping):
        raw_tables = {
            key: value
            for key, value in payload.items()
            if key not in {"source", "osquery_version", "table_count"}
        }
    else:
        raise TableParseError("schema JSON must be a mapping or a list of tables")

    tables = {}
    for name, value in raw_tables.items():
        table = str(name).strip().lower()
        if not table:
            continue
        if isinstance(value, Mapping):
            platforms = _normalize_platforms(value.get("platforms"), table)
            description = str(value.get("description") or "")
            evented = bool(value.get("evented"))
            columns = _columns_from_json(value.get("columns"))
        else:
            platforms = _normalize_platforms(value, table)
            description = ""
            evented = False
            columns = []
        if not platforms:
            continue
        tables[table] = TableSpec(
            name=table,
            description=description,
            platforms=platforms,
            evented=evented,
            columns=columns,
        )
    if not tables:
        raise TableParseError("schema JSON does not contain any core tables")
    return tables


def build_catalog(
    tables: Mapping[str, TableSpec],
    osquery_version: str = OSQUERY_VERSION,
    source: str = SOURCE,
) -> dict[str, Any]:
    ordered = {
        name: tables[name].to_dict()
        for name in sorted(tables)
        if tables[name].platforms
    }
    present = {
        platform
        for record in ordered.values()
        for platform in record["platforms"]
    }
    missing = [platform for platform in CORE_PLATFORMS if platform not in present]
    if missing:
        raise TableParseError(f"catalog is missing core platforms: {', '.join(missing)}")
    if len(ordered) < 100:
        raise TableParseError(
            f"catalog has {len(ordered)} tables; expected at least 100 official core tables"
        )
    return {
        "osquery_version": osquery_version,
        "source": source,
        "table_count": len(ordered),
        "tables": ordered,
    }


def write_catalog(catalog: Mapping[str, Any], output: Path) -> None:
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(catalog, indent=2, sort_keys=False) + "\n", encoding="utf-8")


def _download(url: str, destination: Path) -> None:
    request = urllib.request.Request(url, headers={"User-Agent": "osquery-ci-schema-sync"})
    with urllib.request.urlopen(request, timeout=60) as response:
        destination.write_bytes(response.read())


def fetch_specs_archive(version: str, workdir: Path) -> Path:
    archive = workdir / f"osquery-{version}.tar.gz"
    _download(GITHUB_ARCHIVE.format(version=version), archive)
    with tarfile.open(archive, "r:gz") as handle:
        handle.extractall(workdir)
    candidates = list(workdir.glob(f"osquery-{version}/specs"))
    if not candidates:
        candidates = list(workdir.glob("*/specs"))
    if not candidates:
        raise FileNotFoundError("downloaded archive does not contain a specs directory")
    return candidates[0]


def load_tables(
    specs_dir: Path | None = None,
    schema_json: Path | None = None,
    version: str = OSQUERY_VERSION,
    download: bool = True,
) -> dict[str, TableSpec]:
    if schema_json is not None:
        payload = json.loads(schema_json.read_text(encoding="utf-8"))
        return parse_schema_json(payload)
    if specs_dir is not None:
        return parse_specs_directory(specs_dir)
    if not download:
        raise TableParseError("either --specs-dir, --schema-json, or download is required")
    with tempfile.TemporaryDirectory(prefix="osquery-specs-") as tmp:
        specs_root = fetch_specs_archive(version, Path(tmp))
        return parse_specs_directory(specs_root)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Generate osquery_tables.json from official osquery table specs."
    )
    parser.add_argument("--osquery-version", default=OSQUERY_VERSION)
    parser.add_argument("--specs-dir", default=None, help="Directory of osquery .table files")
    parser.add_argument("--schema-json", default=None, help="Official osquery schema JSON file")
    parser.add_argument("--output", default=str(DEFAULT_OUTPUT))
    parser.add_argument(
        "--no-download",
        action="store_true",
        help="Do not download specs; requires --specs-dir or --schema-json",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(list(argv) if argv is not None else None)
    specs_dir = Path(args.specs_dir) if args.specs_dir else None
    schema_json = Path(args.schema_json) if args.schema_json else None
    try:
        tables = load_tables(
            specs_dir=specs_dir,
            schema_json=schema_json,
            version=args.osquery_version,
            download=not args.no_download,
        )
        catalog = build_catalog(tables, osquery_version=args.osquery_version, source=SOURCE)
        write_catalog(catalog, Path(args.output))
    except (OSError, TableParseError, json.JSONDecodeError, urllib.error.URLError) as exc:
        print(str(exc), file=sys.stderr)
        return 1
    print(
        f"wrote {args.output} tables={catalog['table_count']} "
        f"osquery_version={catalog['osquery_version']}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
