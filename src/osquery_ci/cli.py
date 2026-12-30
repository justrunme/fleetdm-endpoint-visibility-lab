"""Command line interface for osquery-ci."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from osquery_ci import __version__
from osquery_ci.formatters import FORMATTERS
from osquery_ci.models import ValidationReport
from osquery_ci.schema import SchemaError
from osquery_ci.validator import default_run_osqueryi, validate_paths


def _split_paths(values: list[str] | None) -> list[str]:
    if not values:
        return ["fleet"]
    paths: list[str] = []
    for value in values:
        for part in value.split(","):
            item = part.strip()
            if item:
                paths.append(item)
    return paths or ["fleet"]


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="osquery-ci",
        description="Validate FleetDM query, policy, and label YAML against osquery.",
    )
    parser.add_argument("--version", action="version", version=f"osquery-ci {__version__}")
    parser.add_argument(
        "--paths",
        action="append",
        default=None,
        help="File or directory to scan. Repeat the flag or pass a comma-separated list. Default: fleet",
    )
    parser.add_argument(
        "--osqueryi",
        default=None,
        help="Path to the osqueryi binary. Auto-detected on PATH when omitted.",
    )
    parser.add_argument(
        "--no-exec",
        action="store_true",
        help="Skip live osqueryi execution.",
    )
    parser.add_argument(
        "--max-ms",
        type=float,
        default=500,
        help="Warn when a query exceeds this wall-clock time in milliseconds. Default: 500",
    )
    parser.add_argument(
        "--oss-only",
        default=True,
        action=argparse.BooleanOptionalAction,
        help="Reject premium-only Fleet fields such as critical: true. Default: true",
    )
    parser.add_argument(
        "--schema",
        default=None,
        help="Path to a custom osquery table schema JSON file.",
    )
    parser.add_argument(
        "--format",
        choices=("table", "json", "sarif"),
        default="table",
        help="Output format. Default: table",
    )
    parser.add_argument(
        "--output",
        default=None,
        help="Write the report to this file instead of stdout.",
    )
    parser.add_argument(
        "--fail-on",
        choices=("error", "warning"),
        default="error",
        help="Exit non-zero on errors, or on errors and warnings. Default: error",
    )
    parser.add_argument(
        "--timeout",
        type=float,
        default=30,
        help=argparse.SUPPRESS,
    )
    return parser


def _should_fail(report: ValidationReport, fail_on: str) -> bool:
    if report.error_count:
        return True
    return fail_on == "warning" and report.warning_count > 0


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    paths = _split_paths(args.paths)
    run_exec = default_run_osqueryi(args.osqueryi, args.no_exec)
    try:
        report = validate_paths(
            paths,
            schema_path=args.schema,
            oss_only=args.oss_only,
            run_osqueryi=run_exec,
            osqueryi=args.osqueryi,
            max_ms=args.max_ms,
            timeout=args.timeout,
        )
    except FileNotFoundError as exc:
        print(str(exc), file=sys.stderr)
        return 2
    except SchemaError as exc:
        print(str(exc), file=sys.stderr)
        return 2

    rendered = FORMATTERS[args.format](report)
    if args.output:
        output_path = Path(args.output)
        output_path.parent.mkdir(parents=True, exist_ok=True)
        output_path.write_text(rendered, encoding="utf-8")
        if args.format != "table":
            print(f"wrote {args.output}", file=sys.stderr)
    else:
        sys.stdout.write(rendered)
    return 1 if _should_fail(report, args.fail_on) else 0


if __name__ == "__main__":
    raise SystemExit(main())
