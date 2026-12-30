"""Validate Fleet specs, extract SQL tables, and run osqueryi on the current OS."""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
import time
from collections.abc import Iterable
from pathlib import Path
from typing import Any

from osquery_ci.models import (
    KNOWN_PLATFORMS,
    Finding,
    QuerySpec,
    RuntimeResult,
    ValidationReport,
)
from osquery_ci.parser import SPEC_KINDS, parse_paths
from osquery_ci.schema import SchemaCatalog, load_schema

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
            ident: list[str] = []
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


def _consume_alias(tokens: list[str], index: int) -> int:
    if index < len(tokens) and tokens[index].lower() == "as":
        index += 1
        _, index = _read_table_name(tokens, index)
        return index
    if index < len(tokens):
        lowered = tokens[index].lower()
        if lowered not in SQL_KEYWORDS and tokens[index] not in {",", ".", "(", ")", ";"}:
            return index + 1
    return index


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
            tables, _ = _parse_from_list(tokens, index + 1)
            for name in tables:
                if name not in cte_names and name not in seen:
                    seen.add(name)
                    found.append(name)
            index += 1
            continue
        if lowered == "join":
            join_name, _ = _parse_table_ref(tokens, index + 1)
            if join_name and join_name not in cte_names and join_name not in seen:
                seen.add(join_name)
                found.append(join_name)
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


def query_starts_with_select(query: str) -> bool:
    cleaned = strip_sql_comments(query).strip()
    if cleaned.endswith(";"):
        cleaned = cleaned[:-1].strip()
    return bool(SELECT_PREFIX.match(cleaned))


def current_runner_os() -> str:
    if sys.platform.startswith("linux"):
        return "linux"
    if sys.platform == "darwin":
        return "darwin"
    if sys.platform.startswith("win"):
        return "windows"
    return sys.platform


def runner_compatible(spec: QuerySpec, schema: SchemaCatalog, runner_os: str) -> bool:
    if runner_os not in KNOWN_PLATFORMS:
        return False
    if runner_os not in declared_platforms(spec.platform):
        return False
    for table in extract_tables(spec.query):
        supported = schema.platforms_for(table)
        if supported is None or runner_os not in supported:
            return False
    return True


def _as_bool(value: Any) -> bool | None:
    if isinstance(value, bool):
        return value
    if isinstance(value, str) and value.strip().lower() in {"true", "false"}:
        return value.strip().lower() == "true"
    return None


def _interval_is_negative(value: Any) -> bool:
    if value is None or value == "":
        return False
    try:
        return float(value) < 0
    except (TypeError, ValueError):
        return False


def validate_spec_schema(
    spec: QuerySpec,
    oss_only: bool,
    seen_names: dict[tuple[str, str], QuerySpec],
) -> list[Finding]:
    findings: list[Finding] = []
    document = spec.document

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

    if spec.source_format == "v1":
        api_version = document.get("apiVersion")
        kind_raw = document.get("kind")
        spec_block = document.get("spec")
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
        query_value = spec_block.get("query")
    else:
        if spec.kind not in SPEC_KINDS:
            add(f"unsupported kind {spec.kind}")
        query_value = document.get("query")

    if not spec.name:
        add("missing spec.name" if spec.source_format == "v1" else "missing name")
    if query_value is None or (isinstance(query_value, str) and not query_value.strip()):
        add("missing spec.query" if spec.source_format == "v1" else "missing query", spec.query_line)
    elif not isinstance(query_value, str):
        add(
            "spec.query must be a string" if spec.source_format == "v1" else "query must be a string",
            spec.query_line,
        )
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


def validate_tables(spec: QuerySpec, schema: SchemaCatalog) -> list[Finding]:
    findings: list[Finding] = []
    if not spec.query.strip():
        return findings
    tables = extract_tables(spec.query)
    platforms = declared_platforms(spec.platform)
    for table in tables:
        supported = schema.platforms_for(table)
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
        if path.is_file():
            return str(path)
        return shutil.which(explicit)
    found = shutil.which("osqueryi")
    if found:
        return found
    if current_runner_os() == "windows":
        program_files = Path(os.environ.get("ProgramFiles", r"C:\Program Files"))
        chocolatey = Path(os.environ.get("ChocolateyInstall", r"C:\ProgramData\chocolatey"))
        for candidate in (
            program_files / "osquery" / "osqueryi.exe",
            chocolatey / "bin" / "osqueryi.exe",
        ):
            if candidate.is_file():
                return str(candidate)
    return None


def default_run_osqueryi(explicit: str | None, no_exec: bool) -> bool:
    if no_exec:
        return False
    if find_osqueryi(explicit) is None:
        return False
    return current_runner_os() in KNOWN_PLATFORMS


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
) -> ValidationReport:
    schema = load_schema(schema_path)
    runner_os = current_runner_os()
    report = ValidationReport(schema_tables=schema.table_count, runner_os=runner_os)
    parsed, parse_findings, files_checked = parse_paths(paths)
    report.findings.extend(parse_findings)
    report.files_checked = files_checked
    report.specs_checked = len(parsed)

    seen_names: dict[tuple[str, str], QuerySpec] = {}
    binary = find_osqueryi(osqueryi) if run_osqueryi else None
    report.osqueryi = binary
    report.executed = bool(run_osqueryi and binary)

    for spec in parsed:
        report.findings.extend(validate_spec_schema(spec, oss_only=oss_only, seen_names=seen_names))
        report.findings.extend(validate_tables(spec, schema))

        can_execute = (
            report.executed
            and spec.query.strip()
            and query_starts_with_select(spec.query)
            and runner_compatible(spec, schema, runner_os)
        )
        if not report.executed or not can_execute:
            report.timings.append(
                RuntimeResult(name=spec.name or spec.path, path=spec.path, status="skipped")
            )
            continue

        ok, rows, runtime_ms, error = run_osqueryi_query(binary or "osqueryi", spec.query, timeout)
        status = "ok" if ok else "error"
        report.timings.append(
            RuntimeResult(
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
