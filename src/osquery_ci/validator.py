"""Parse FleetDM YAML and validate osquery SQL against a table schema."""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterable

import yaml

from osquery_ci.schema import KNOWN_PLATFORMS, load_schema


SPEC_KINDS = {"query", "policy", "label"}
YAML_SUFFIXES = {".yml", ".yaml"}
SELECT_PREFIX = re.compile(r"^(?:with\b[\s\S]+)?select\b", re.IGNORECASE)
SQL_KEYWORDS = {
    "select",
    "from",
    "where",
    "join",
    "inner",
    "left",
    "right",
    "full",
    "outer",
    "cross",
    "natural",
    "on",
    "and",
    "or",
    "not",
    "in",
    "as",
    "group",
    "by",
    "order",
    "having",
    "limit",
    "offset",
    "union",
    "all",
    "distinct",
    "case",
    "when",
    "then",
    "else",
    "end",
    "exists",
    "between",
    "like",
    "glob",
    "escape",
    "is",
    "null",
    "true",
    "false",
    "with",
    "recursive",
    "insert",
    "update",
    "delete",
    "into",
    "values",
    "set",
    "create",
    "drop",
    "table",
    "index",
    "using",
    "except",
    "intersect",
    "asc",
    "desc",
    "cast",
    "collate",
    "indexed",
    "constraint",
    "primary",
    "key",
    "unique",
    "check",
    "default",
    "references",
    "match",
    "over",
    "partition",
    "window",
    "filter",
    "rows",
    "range",
    "unbounded",
    "preceding",
    "following",
    "current",
    "row",
}
FUNCTION_FROM = {"extract", "substring", "trim", "overlay"}


@dataclass
class Finding:
    rule: str
    severity: str
    message: str
    path: str
    line: int
    spec_name: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "rule": self.rule,
            "severity": self.severity,
            "message": self.message,
            "path": self.path,
            "line": self.line,
            "spec_name": self.spec_name,
        }


@dataclass
class QueryTiming:
    name: str
    path: str
    status: str
    runtime_ms: float | None = None
    rows: int | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "path": self.path,
            "status": self.status,
            "runtime_ms": self.runtime_ms,
            "rows": self.rows,
        }


@dataclass
class ParsedSpec:
    path: str
    line: int
    query_line: int
    document: dict[str, Any]
    kind: str
    name: str
    query: str
    platform: str
    interval: Any
    critical: Any


@dataclass
class Report:
    findings: list[Finding] = field(default_factory=list)
    timings: list[QueryTiming] = field(default_factory=list)
    specs_checked: int = 0
    files_checked: int = 0
    schema_tables: int = 0
    osqueryi: str | None = None
    executed: bool = False

    @property
    def error_count(self) -> int:
        return sum(1 for item in self.findings if item.severity == "error")

    @property
    def warning_count(self) -> int:
        return sum(1 for item in self.findings if item.severity == "warning")

    def summary(self) -> dict[str, Any]:
        return {
            "specs_checked": self.specs_checked,
            "files_checked": self.files_checked,
            "schema_tables": self.schema_tables,
            "findings": len(self.findings),
            "errors": self.error_count,
            "warnings": self.warning_count,
            "executed": self.executed,
            "osqueryi": self.osqueryi,
        }


def strip_sql_comments(sql: str) -> str:
    result: list[str] = []
    index = 0
    length = len(sql)
    while index < length:
        char = sql[index]
        nxt = sql[index + 1] if index + 1 < length else ""
        if char in {"'", '"'}:
            quote = char
            result.append(char)
            index += 1
            while index < length:
                current = sql[index]
                result.append(current)
                if current == quote:
                    if quote == "'" and index + 1 < length and sql[index + 1] == "'":
                        result.append(sql[index + 1])
                        index += 2
                        continue
                    index += 1
                    break
                index += 1
            continue
        if char == "-" and nxt == "-":
            index += 2
            while index < length and sql[index] != "\n":
                index += 1
            result.append(" ")
            continue
        if char == "/" and nxt == "*":
            index += 2
            while index + 1 < length and not (sql[index] == "*" and sql[index + 1] == "/"):
                index += 1
            index = min(length, index + 2)
            result.append(" ")
            continue
        result.append(char)
        index += 1
    return "".join(result)


def tokenize_sql(sql: str) -> list[str]:
    tokens: list[str] = []
    index = 0
    length = len(sql)
    while index < length:
        char = sql[index]
        if char.isspace():
            index += 1
            continue
        if char in {"'", '"'}:
            quote = char
            index += 1
            while index < length:
                if sql[index] == quote:
                    if quote == "'" and index + 1 < length and sql[index + 1] == "'":
                        index += 2
                        continue
                    index += 1
                    break
                index += 1
            tokens.append("''")
            continue
        if char == "`":
            index += 1
            ident = []
            while index < length and sql[index] != "`":
                ident.append(sql[index])
                index += 1
            if index < length:
                index += 1
            tokens.append("".join(ident) or "``")
            continue
        if char == "[":
            index += 1
            ident = []
            while index < length and sql[index] != "]":
                ident.append(sql[index])
                index += 1
            if index < length:
                index += 1
            tokens.append("".join(ident) or "[]")
            continue
        if char.isalnum() or char == "_":
            start = index
            index += 1
            while index < length and (sql[index].isalnum() or sql[index] == "_"):
                index += 1
            tokens.append(sql[start:index])
            continue
        if char in {",", ".", "(", ")", ";"}:
            tokens.append(char)
            index += 1
            continue
        index += 1
    return tokens


def _skip_balanced(tokens: list[str], index: int) -> int:
    depth = 0
    while index < len(tokens):
        if tokens[index] == "(":
            depth += 1
        elif tokens[index] == ")":
            depth -= 1
            if depth == 0:
                return index + 1
        index += 1
    return index


def _consume_alias(tokens: list[str], index: int) -> int:
    if index < len(tokens) and tokens[index].lower() == "as":
        index += 1
        ident, index = _read_table_name(tokens, index)
        return index
    if index < len(tokens):
        lowered = tokens[index].lower()
        if lowered not in SQL_KEYWORDS and tokens[index] not in {",", ".", "(", ")", ";"}:
            return index + 1
    return index


def _read_table_name(tokens: list[str], index: int) -> tuple[str | None, int]:
    if index >= len(tokens):
        return None, index
    token = tokens[index]
    if token in {",", ".", "(", ")", ";"}:
        return None, index
    if token.lower() in SQL_KEYWORDS and token.lower() not in {
        "file",
        "hash",
        "groups",
        "users",
        "time",
        "last",
    }:
        return None, index
    name = token
    index += 1
    while index + 1 < len(tokens) and tokens[index] == ".":
        next_name, next_index = _read_table_name(tokens, index + 1)
        if next_name is None:
            break
        name = next_name
        index = next_index
    return name, index


def _parse_table_ref(tokens: list[str], index: int) -> tuple[str | None, int]:
    if index >= len(tokens):
        return None, index
    if tokens[index] == "(":
        index = _skip_balanced(tokens, index)
        index = _consume_alias(tokens, index)
        return None, index
    name, index = _read_table_name(tokens, index)
    if name is None:
        return None, index
    index = _consume_alias(tokens, index)
    return name.lower(), index


def _parse_from_list(tokens: list[str], index: int) -> tuple[list[str], int]:
    tables: list[str] = []
    while index < len(tokens):
        name, index = _parse_table_ref(tokens, index)
        if name:
            tables.append(name)
        if index < len(tokens) and tokens[index] == ",":
            index += 1
            continue
        break
    return tables, index


def _extract_cte_names(tokens: list[str]) -> set[str]:
    names: set[str] = set()
    if not tokens or tokens[0].lower() != "with":
        return names
    index = 1
    if index < len(tokens) and tokens[index].lower() == "recursive":
        index += 1
    while index < len(tokens):
        name, next_index = _read_table_name(tokens, index)
        if name is None:
            break
        names.add(name.lower())
        index = next_index
        if index < len(tokens) and tokens[index] == "(":
            index = _skip_balanced(tokens, index)
        if index < len(tokens) and tokens[index].lower() == "as":
            index += 1
        if index < len(tokens) and tokens[index] == "(":
            index = _skip_balanced(tokens, index)
        if index < len(tokens) and tokens[index] == ",":
            index += 1
            continue
        break
    return names


def extract_tables(sql: str) -> list[str]:
    """Return osquery table names referenced in FROM and JOIN clauses."""
    cleaned = strip_sql_comments(sql)
    tokens = tokenize_sql(cleaned)
    cte_names = _extract_cte_names(tokens)
    found: list[str] = []
    seen: set[str] = set()
    index = 0
    while index < len(tokens):
        token = tokens[index]
        lowered = token.lower()
        previous = tokens[index - 1].lower() if index else ""
        if lowered == "from":
            if previous in FUNCTION_FROM:
                index += 1
                continue
            # Parse table names here, then keep scanning so FROM inside
            # subqueries is still visited by this loop.
            tables, _ = _parse_from_list(tokens, index + 1)
            for name in tables:
                if name not in cte_names and name not in seen:
                    seen.add(name)
                    found.append(name)
            index += 1
            continue
        if lowered == "join":
            name, _ = _parse_table_ref(tokens, index + 1)
            if name and name not in cte_names and name not in seen:
                seen.add(name)
                found.append(name)
            index += 1
            continue
        index += 1
    return found


def declared_platforms(value: Any) -> set[str]:
    if value is None:
        return set(KNOWN_PLATFORMS)
    if isinstance(value, (list, tuple)):
        text = ",".join(str(item) for item in value)
    else:
        text = str(value).strip()
    if text == "" or text.lower() in {"all", "*"}:
        return set(KNOWN_PLATFORMS)
    platforms: set[str] = set()
    for part in text.split(","):
        item = part.strip().lower()
        if not item:
            continue
        if item == "posix":
            platforms.update({"linux", "darwin"})
        elif item in KNOWN_PLATFORMS:
            platforms.add(item)
    return platforms or set(KNOWN_PLATFORMS)


def linux_compatible(value: Any) -> bool:
    return "linux" in declared_platforms(value)


def query_starts_with_select(query: str) -> bool:
    cleaned = strip_sql_comments(query).strip()
    if cleaned.endswith(";"):
        cleaned = cleaned[:-1].strip()
    return bool(SELECT_PREFIX.match(cleaned))


def _node_line(node: yaml.Node | None, default: int = 1) -> int:
    if node is None or node.start_mark is None:
        return default
    return int(node.start_mark.line) + 1


def _mapping_value_node(node: yaml.MappingNode, key: str) -> yaml.Node | None:
    for key_node, value_node in node.value:
        if getattr(key_node, "value", None) == key:
            return value_node
    return None


def _as_bool(value: Any) -> bool | None:
    if isinstance(value, bool):
        return value
    if isinstance(value, str) and value.strip().lower() in {"true", "false"}:
        return value.strip().lower() == "true"
    return None


def _spec_from_mapping(
    path: str,
    mapping: dict[str, Any],
    node: yaml.MappingNode | None,
) -> ParsedSpec:
    spec = mapping.get("spec") if isinstance(mapping.get("spec"), dict) else {}
    kind = str(mapping.get("kind") or "").strip().lower()
    name = str(spec.get("name") or "").strip() if isinstance(spec, dict) else ""
    query = spec.get("query") if isinstance(spec, dict) else None
    query_text = query if isinstance(query, str) else ("" if query is None else str(query))
    line = _node_line(node)
    query_line = line
    if isinstance(node, yaml.MappingNode):
        spec_node = _mapping_value_node(node, "spec")
        if isinstance(spec_node, yaml.MappingNode):
            query_node = _mapping_value_node(spec_node, "query")
            name_node = _mapping_value_node(spec_node, "name")
            if query_node is not None:
                query_line = _node_line(query_node, line)
            elif name_node is not None:
                query_line = _node_line(name_node, line)
            else:
                query_line = _node_line(spec_node, line)
    platform = spec.get("platform", "") if isinstance(spec, dict) else ""
    interval = spec.get("interval") if isinstance(spec, dict) else None
    critical = spec.get("critical") if isinstance(spec, dict) else None
    return ParsedSpec(
        path=path,
        line=line,
        query_line=query_line,
        document=mapping,
        kind=kind,
        name=name,
        query=query_text,
        platform="" if platform is None else platform,
        interval=interval,
        critical=critical,
    )


def _looks_like_spec(document: Any) -> bool:
    if not isinstance(document, dict):
        return False
    return "apiVersion" in document or "kind" in document or "spec" in document


def parse_yaml_file(path: Path, skip_non_specs: bool = False) -> tuple[list[ParsedSpec], list[Finding]]:
    findings: list[Finding] = []
    specs: list[ParsedSpec] = []
    relative = str(path)
    try:
        text = path.read_text(encoding="utf-8")
    except OSError as exc:
        findings.append(
            Finding(
                rule="YAML_SCHEMA_INVALID",
                severity="error",
                message=f"unable to read {path}: {exc}",
                path=relative,
                line=1,
            )
        )
        return specs, findings

    try:
        nodes = list(yaml.compose_all(text, Loader=yaml.SafeLoader))
        documents = list(yaml.safe_load_all(text))
    except yaml.YAMLError as exc:
        line = 1
        mark = getattr(exc, "problem_mark", None)
        if mark is not None:
            line = int(mark.line) + 1
        findings.append(
            Finding(
                rule="YAML_SCHEMA_INVALID",
                severity="error",
                message=f"YAML parse error: {exc}",
                path=relative,
                line=line,
            )
        )
        return specs, findings

    if not documents or all(document is None for document in documents):
        if skip_non_specs:
            return specs, findings
        findings.append(
            Finding(
                rule="YAML_SCHEMA_INVALID",
                severity="error",
                message="YAML file is empty",
                path=relative,
                line=1,
            )
        )
        return specs, findings

    for document, node in zip(documents, nodes):
        if document is None:
            continue
        items: list[tuple[Any, yaml.Node | None]]
        if isinstance(document, list):
            seq_nodes = node.value if isinstance(node, yaml.SequenceNode) else []
            items = []
            for index, item in enumerate(document):
                item_node = seq_nodes[index] if index < len(seq_nodes) else None
                items.append((item, item_node))
        elif isinstance(document, dict):
            if skip_non_specs and not _looks_like_spec(document):
                continue
            items = [(document, node)]
        else:
            if skip_non_specs:
                continue
            findings.append(
                Finding(
                    rule="YAML_SCHEMA_INVALID",
                    severity="error",
                    message="YAML document must be a mapping or a list of mappings",
                    path=relative,
                    line=_node_line(node),
                )
            )
            continue

        for item, item_node in items:
            if not isinstance(item, dict):
                findings.append(
                    Finding(
                        rule="YAML_SCHEMA_INVALID",
                        severity="error",
                        message="spec entry must be a mapping",
                        path=relative,
                        line=_node_line(item_node),
                    )
                )
                continue
            if skip_non_specs and not _looks_like_spec(item):
                continue
            mapping_node = item_node if isinstance(item_node, yaml.MappingNode) else None
            specs.append(_spec_from_mapping(relative, item, mapping_node))
    return specs, findings


def collect_yaml_files(paths: Iterable[str | Path]) -> list[Path]:
    files: list[Path] = []
    seen: set[Path] = set()
    for raw in paths:
        path = Path(raw)
        if path.is_file():
            resolved = path.resolve()
            if resolved not in seen:
                seen.add(resolved)
                files.append(path)
            continue
        if path.is_dir():
            for candidate in sorted(path.rglob("*")):
                if not candidate.is_file():
                    continue
                if candidate.suffix.lower() not in YAML_SUFFIXES:
                    continue
                if any(part.startswith(".") for part in candidate.relative_to(path).parts):
                    continue
                resolved = candidate.resolve()
                if resolved not in seen:
                    seen.add(resolved)
                    files.append(candidate)
            continue
        raise FileNotFoundError(f"path not found: {path}")
    return files


def _interval_is_negative(value: Any) -> bool:
    if value is None or value == "":
        return False
    try:
        return float(value) < 0
    except (TypeError, ValueError):
        return False


def validate_spec_schema(
    spec: ParsedSpec,
    oss_only: bool,
    seen_names: dict[tuple[str, str], ParsedSpec],
) -> list[Finding]:
    findings: list[Finding] = []
    document = spec.document
    api_version = document.get("apiVersion")
    kind_raw = document.get("kind")
    spec_block = document.get("spec")

    def add(message: str, line: int | None = None) -> None:
        findings.append(
            Finding(
                rule="YAML_SCHEMA_INVALID",
                severity="error",
                message=message,
                path=spec.path,
                line=line or spec.line,
                spec_name=spec.name,
            )
        )

    if not api_version:
        add("missing apiVersion")
    elif str(api_version) != "v1":
        add(f"unsupported apiVersion {api_version}")
    if not kind_raw:
        add("missing kind")
    elif spec.kind not in SPEC_KINDS:
        add(f"unsupported kind {kind_raw}")
    if not isinstance(spec_block, dict):
        add("missing spec")
        return findings
    if not spec.name:
        add("missing spec.name")
    query_value = spec_block.get("query")
    if query_value is None or (isinstance(query_value, str) and not query_value.strip()):
        add("missing spec.query", spec.query_line)
    elif not isinstance(query_value, str):
        add("spec.query must be a string", spec.query_line)
    elif not query_starts_with_select(spec.query):
        add("query must be a SELECT statement", spec.query_line)
    if _interval_is_negative(spec.interval):
        add("interval must not be negative")
    if oss_only and _as_bool(spec.critical) is True:
        add("critical: true is a premium-only Fleet policy field")
    if spec.name and spec.kind:
        key = (spec.kind, spec.name)
        previous = seen_names.get(key)
        if previous is not None:
            add(
                f"duplicate {spec.kind} name {spec.name} already defined in {previous.path}:{previous.line}"
            )
        else:
            seen_names[key] = spec
    return findings


def validate_tables(
    spec: ParsedSpec,
    schema: dict[str, tuple[str, ...]],
) -> list[Finding]:
    findings: list[Finding] = []
    if not spec.query.strip():
        return findings
    tables = extract_tables(spec.query)
    platforms = declared_platforms(spec.platform)
    for table in tables:
        supported = schema.get(table)
        if supported is None:
            findings.append(
                Finding(
                    rule="UNKNOWN_TABLE",
                    severity="error",
                    message=f"query references unknown osquery table {table}",
                    path=spec.path,
                    line=spec.query_line,
                    spec_name=spec.name,
                )
            )
            continue
        missing = [platform for platform in sorted(platforms) if platform not in supported]
        if missing:
            findings.append(
                Finding(
                    rule="PLATFORM_MISMATCH",
                    severity="error",
                    message=(
                        f"table {table} supports {','.join(supported)} "
                        f"and does not cover declared platform(s) {','.join(sorted(platforms))}"
                    ),
                    path=spec.path,
                    line=spec.query_line,
                    spec_name=spec.name,
                )
            )
    return findings


def find_osqueryi(explicit: str | None = None) -> str | None:
    if explicit:
        path = Path(explicit)
        if path.is_file() and os.access(path, os.X_OK):
            return str(path)
        found = shutil.which(explicit)
        return found
    return shutil.which("osqueryi")


def default_run_osqueryi(explicit: str | None, no_exec: bool) -> bool:
    if no_exec:
        return False
    if explicit:
        return find_osqueryi(explicit) is not None
    return find_osqueryi() is not None and sys.platform.startswith("linux")


def run_osqueryi_query(
    binary: str,
    query: str,
    timeout: float,
) -> tuple[bool, int | None, float, str]:
    started = time.perf_counter()
    try:
        completed = subprocess.run(
            [binary, "--json", query],
            check=False,
            capture_output=True,
            text=True,
            timeout=timeout,
        )
    except subprocess.TimeoutExpired:
        elapsed_ms = (time.perf_counter() - started) * 1000
        return False, None, elapsed_ms, f"osqueryi timed out after {timeout:.0f}s"
    except OSError as exc:
        elapsed_ms = (time.perf_counter() - started) * 1000
        return False, None, elapsed_ms, f"failed to run osqueryi: {exc}"
    elapsed_ms = (time.perf_counter() - started) * 1000
    stderr = (completed.stderr or "").strip()
    stdout = (completed.stdout or "").strip()
    if completed.returncode != 0:
        detail = stderr or stdout or f"osqueryi exited {completed.returncode}"
        return False, None, elapsed_ms, detail
    if not stdout:
        return True, 0, elapsed_ms, ""
    try:
        payload = json.loads(stdout)
    except json.JSONDecodeError:
        detail = stderr or stdout
        return False, None, elapsed_ms, f"osqueryi returned non-JSON output: {detail}"
    if not isinstance(payload, list):
        return False, None, elapsed_ms, "osqueryi JSON output must be a list of rows"
    return True, len(payload), elapsed_ms, ""


def validate_paths(
    paths: Iterable[str | Path],
    schema_path: str | Path | None = None,
    oss_only: bool = True,
    run_osqueryi: bool = False,
    osqueryi: str | None = None,
    max_ms: float = 500,
    timeout: float = 30,
) -> Report:
    schema = load_schema(schema_path)
    report = Report(schema_tables=len(schema))
    path_list = [str(item) for item in paths]
    files = collect_yaml_files(path_list)
    explicit_files = {str(Path(item).resolve()) for item in path_list if Path(item).is_file()}
    report.files_checked = len(files)

    parsed: list[ParsedSpec] = []
    for file_path in files:
        skip_non_specs = str(file_path.resolve()) not in explicit_files
        specs, findings = parse_yaml_file(file_path, skip_non_specs=skip_non_specs)
        report.findings.extend(findings)
        parsed.extend(specs)

    report.specs_checked = len(parsed)
    seen_names: dict[tuple[str, str], ParsedSpec] = {}
    binary = find_osqueryi(osqueryi) if run_osqueryi else None
    report.osqueryi = binary
    report.executed = bool(run_osqueryi and binary)

    for spec in parsed:
        schema_findings = validate_spec_schema(spec, oss_only=oss_only, seen_names=seen_names)
        report.findings.extend(schema_findings)
        report.findings.extend(validate_tables(spec, schema))

        can_execute = (
            report.executed
            and spec.query.strip()
            and query_starts_with_select(spec.query)
            and linux_compatible(spec.platform)
        )
        if not report.executed:
            report.timings.append(
                QueryTiming(name=spec.name or spec.path, path=spec.path, status="skipped")
            )
            continue
        if not can_execute:
            report.timings.append(
                QueryTiming(name=spec.name or spec.path, path=spec.path, status="skipped")
            )
            continue

        ok, rows, runtime_ms, error = run_osqueryi_query(binary or "osqueryi", spec.query, timeout)
        status = "ok" if ok else "error"
        report.timings.append(
            QueryTiming(
                name=spec.name or spec.path,
                path=spec.path,
                status=status,
                runtime_ms=round(runtime_ms, 3),
                rows=rows,
            )
        )
        if not ok:
            report.findings.append(
                Finding(
                    rule="OSQUERY_EXEC_ERROR",
                    severity="error",
                    message=error,
                    path=spec.path,
                    line=spec.query_line,
                    spec_name=spec.name,
                )
            )
            continue
        if runtime_ms > max_ms:
            report.findings.append(
                Finding(
                    rule="SLOW_QUERY",
                    severity="warning",
                    message=f"query ran in {runtime_ms:.1f}ms, above --max-ms {max_ms:g}",
                    path=spec.path,
                    line=spec.query_line,
                    spec_name=spec.name,
                )
            )
    return report
