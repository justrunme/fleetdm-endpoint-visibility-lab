"""Typed models for Fleet specs, findings, runtime results, and reports."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

KNOWN_PLATFORMS = ("linux", "darwin", "windows")


@dataclass(frozen=True)
class QuerySpec:
    """A query, policy, or label parsed from Fleet YAML."""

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
    source_format: str = "v1"
    api_version: str = ""


@dataclass(frozen=True)
class Finding:
    """A validation finding with a source location."""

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


@dataclass(frozen=True)
class RuntimeResult:
    """Wall-clock result from a live osqueryi execution."""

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
class ValidationReport:
    """Aggregated results from a validation run."""

    findings: list[Finding] = field(default_factory=list)
    timings: list[RuntimeResult] = field(default_factory=list)
    specs_checked: int = 0
    files_checked: int = 0
    schema_tables: int = 0
    osqueryi: str | None = None
    executed: bool = False
    runner_os: str = ""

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
            "runner_os": self.runner_os,
        }
