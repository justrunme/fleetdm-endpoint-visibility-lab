"""Render validation reports as a table, JSON, or SARIF."""

from __future__ import annotations

import json
from collections.abc import Callable
from typing import Any

from osquery_ci import __version__
from osquery_ci.models import Finding, ValidationReport

SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
RULE_HELP = {
    "YAML_SCHEMA_INVALID": "Fleet YAML is missing required fields or uses an invalid query shape.",
    "UNKNOWN_TABLE": "The SQL references a table that is not in the osquery schema.",
    "PLATFORM_MISMATCH": "A referenced table does not support every declared platform.",
    "OSQUERY_EXEC_ERROR": "osqueryi failed to execute the query.",
    "SLOW_QUERY": "The query exceeded the configured wall-clock threshold.",
}


def _column_widths(headers: list[str], rows: list[list[str]]) -> list[int]:
    widths = [len(header) for header in headers]
    for row in rows:
        for index, cell in enumerate(row):
            widths[index] = max(widths[index], len(cell))
    return widths


def _render_aligned(headers: list[str], rows: list[list[str]]) -> str:
    widths = _column_widths(headers, rows)
    line = "  ".join(header.ljust(widths[index]) for index, header in enumerate(headers))
    divider = "  ".join("-" * widths[index] for index in range(len(headers)))
    body = [
        "  ".join(cell.ljust(widths[index]) for index, cell in enumerate(row))
        for row in rows
    ]
    return "\n".join([line, divider, *body]) if rows else "\n".join([line, divider])


def _fmt_ms(value: float | None) -> str:
    if value is None:
        return "-"
    return f"{value:.1f}"


def _fmt_rows(value: int | None) -> str:
    if value is None:
        return "-"
    return str(value)


def format_table(report: ValidationReport) -> str:
    summary = report.summary()
    lines = [
        "osquery-ci findings",
        (
            "specs={specs} files={files} errors={errors} warnings={warnings} "
            "findings={findings}"
        ).format(
            specs=summary["specs_checked"],
            files=summary["files_checked"],
            errors=summary["errors"],
            warnings=summary["warnings"],
            findings=summary["findings"],
        ),
        "",
    ]
    finding_rows = [
        [
            item.severity,
            item.rule,
            item.path,
            str(item.line),
            item.spec_name or "-",
            item.message.replace("\n", " "),
        ]
        for item in report.findings
    ]
    if finding_rows:
        lines.append(
            _render_aligned(
                ["severity", "rule", "path", "line", "name", "message"],
                finding_rows,
            )
        )
    else:
        lines.append("no findings")

    lines.extend(["", "query runtime", ""])
    timing_rows = [
        [
            item.name or "-",
            item.status,
            _fmt_ms(item.runtime_ms),
            _fmt_rows(item.rows),
            item.path,
        ]
        for item in report.timings
    ]
    lines.append(
        _render_aligned(
            ["name", "status", "runtime_ms", "rows", "path"],
            timing_rows,
        )
    )
    lines.append("")
    return "\n".join(lines)


def format_json(report: ValidationReport) -> str:
    payload: dict[str, Any] = {
        "summary": report.summary(),
        "timings": [item.to_dict() for item in report.timings],
        "findings": [item.to_dict() for item in report.findings],
    }
    return json.dumps(payload, indent=2, sort_keys=True) + "\n"


def _sarif_level(severity: str) -> str:
    if severity == "error":
        return "error"
    if severity == "warning":
        return "warning"
    return "note"


def _rule_index(findings: list[Finding]) -> list[dict[str, Any]]:
    rules: list[dict[str, Any]] = []
    seen: set[str] = set()
    for rule_id, help_text in RULE_HELP.items():
        seen.add(rule_id)
        default_level = "warning" if rule_id == "SLOW_QUERY" else "error"
        rules.append(
            {
                "id": rule_id,
                "name": rule_id,
                "shortDescription": {"text": help_text},
                "fullDescription": {"text": help_text},
                "defaultConfiguration": {"level": default_level},
                "help": {"text": help_text},
            }
        )
    for finding in findings:
        if finding.rule in seen:
            continue
        seen.add(finding.rule)
        rules.append(
            {
                "id": finding.rule,
                "name": finding.rule,
                "shortDescription": {"text": finding.rule},
                "defaultConfiguration": {"level": _sarif_level(finding.severity)},
            }
        )
    return rules


def format_sarif(report: ValidationReport) -> str:
    results = []
    for finding in report.findings:
        results.append(
            {
                "ruleId": finding.rule,
                "level": _sarif_level(finding.severity),
                "message": {"text": finding.message},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": finding.path.replace("\\", "/")},
                            "region": {"startLine": max(1, int(finding.line))},
                        }
                    }
                ],
            }
        )
    payload = {
        "$schema": SARIF_SCHEMA,
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "osquery-ci",
                        "version": __version__,
                        "informationUri": "https://github.com/justrunme/fleetdm-endpoint-visibility-lab",
                        "rules": _rule_index(report.findings),
                    }
                },
                "invocations": [
                    {
                        "executionSuccessful": report.error_count == 0,
                        "toolExecutionNotifications": [],
                    }
                ],
                "results": results,
            }
        ],
    }
    return json.dumps(payload, indent=2) + "\n"


FORMATTERS: dict[str, Callable[[ValidationReport], str]] = {
    "table": format_table,
    "json": format_json,
    "sarif": format_sarif,
}
