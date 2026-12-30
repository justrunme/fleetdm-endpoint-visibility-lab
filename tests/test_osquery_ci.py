"""Unit and CLI tests for osquery-ci."""

from __future__ import annotations

import json
import shutil
import stat
from pathlib import Path

import pytest

from osquery_ci.cli import main
from osquery_ci.formatters import format_json, format_sarif, format_table
from osquery_ci.schema import load_schema, table_count
from osquery_ci.validator import extract_tables, validate_paths

ROOT = Path(__file__).resolve().parent.parent
FLEET_DIR = ROOT / "fleet"
LAB_SPECS = [
    FLEET_DIR / "queries.yml",
    FLEET_DIR / "policies.yml",
    FLEET_DIR / "labels.yml",
]
BAD_QUERIES = ROOT / "tests" / "fixtures" / "bad_queries.yml"
ALL_PLATFORMS = "linux,darwin,windows"


def write_osqueryi(path: Path, body: str) -> Path:
    path.write_text(body, encoding="utf-8")
    path.chmod(path.stat().st_mode | stat.S_IEXEC)
    return path


def test_embedded_schema_has_core_tables() -> None:
    schema = load_schema()
    assert table_count(schema) >= 100
    for name in (
        "os_version",
        "system_info",
        "listening_ports",
        "processes",
        "deb_packages",
        "rpm_packages",
        "homebrew_packages",
        "programs",
        "users",
        "groups",
        "file",
        "hash",
        "kernel_info",
        "kernel_modules",
        "mounts",
        "block_devices",
        "interface_addresses",
        "interface_details",
        "routes",
        "iptables",
        "etc_hosts",
        "crontab",
        "systemd_units",
        "launchd",
        "apps",
        "alf",
        "disk_encryption",
        "windows_security_products",
        "services",
        "registry",
        "uptime",
        "memory_info",
        "cpu_info",
        "logged_in_users",
        "last",
        "authorized_keys",
        "ssh_configs",
        "sudoers",
        "shadow",
        "apt_sources",
        "yum_sources",
        "python_packages",
        "npm_packages",
        "docker_containers",
        "docker_images",
    ):
        assert name in schema, name
    assert schema.platforms_for("launchd") == ("darwin",)
    assert schema.platforms_for("registry") == ("windows",)
    deb = schema.platforms_for("deb_packages")
    assert deb is not None and "linux" in deb


def test_custom_schema_file(tmp_path: Path) -> None:
    schema_path = tmp_path / "custom.json"
    schema_path.write_text(
        json.dumps({"tables": {"os_version": ["linux", "darwin", "windows"]}}),
        encoding="utf-8",
    )
    schema = load_schema(schema_path)
    assert set(schema.tables) == {"os_version"}


def test_extract_tables_handles_joins_aliases_and_ctes() -> None:
    joined = (
        "SELECT DISTINCT lp.port, p.name FROM listening_ports lp "
        "LEFT JOIN processes p ON lp.pid = p.pid WHERE lp.port != 0;"
    )
    assert extract_tables(joined) == ["listening_ports", "processes"]

    cte = """
        WITH listening AS (
            SELECT pid, port FROM listening_ports WHERE port != 0
        )
        SELECT listening.port, users.username
        FROM listening
        JOIN users ON users.uid = listening.pid
    """
    assert extract_tables(cte) == ["listening_ports", "users"]

    subquery = "SELECT 1 WHERE NOT EXISTS (SELECT 1 FROM processes WHERE name = 'sshd');"
    assert extract_tables(subquery) == ["processes"]

    commented = """
        SELECT name FROM os_version -- FROM launchd
        /* JOIN registry */
    """
    assert extract_tables(commented) == ["os_version"]

    nested = "SELECT * FROM (SELECT pid FROM processes) p, users u;"
    assert extract_tables(nested) == ["users", "processes"]

    join_subquery = "SELECT * FROM users JOIN (SELECT pid FROM processes) p ON users.uid = p.pid;"
    assert extract_tables(join_subquery) == ["users", "processes"]


def test_lab_fleet_specs_pass_without_exec() -> None:
    report = validate_paths(LAB_SPECS, run_osqueryi=False, oss_only=True)
    assert report.specs_checked == 12
    assert report.error_count == 0
    assert report.findings == []


def test_fleet_directory_includes_gitops_and_platform_examples() -> None:
    report = validate_paths([FLEET_DIR], run_osqueryi=False, oss_only=True)
    assert report.error_count == 0
    assert report.specs_checked > 12


def test_bad_queries_report_expected_rules() -> None:
    report = validate_paths([BAD_QUERIES], run_osqueryi=False)
    rules = {item.rule for item in report.findings}
    assert "YAML_SCHEMA_INVALID" in rules
    assert "UNKNOWN_TABLE" in rules
    assert "PLATFORM_MISMATCH" in rules
    messages = " ".join(item.message for item in report.findings)
    assert "missing spec.query" in messages
    assert "definitely_not_an_osquery_table" in messages
    assert "launchd" in messages
    for finding in report.findings:
        assert finding.line >= 1
        assert finding.path.endswith("bad_queries.yml")


def test_platform_mismatch_for_empty_platform(tmp_path: Path) -> None:
    path = tmp_path / "all_platforms.yml"
    path.write_text(
        "\n".join(
            [
                "- apiVersion: v1",
                "  kind: query",
                "  spec:",
                "    name: launchd_everywhere",
                "    query: SELECT name FROM launchd;",
                "    platform: ''",
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    report = validate_paths([path], run_osqueryi=False)
    assert any(item.rule == "PLATFORM_MISMATCH" for item in report.findings)


def test_yaml_validation_duplicates_and_premium_flag(tmp_path: Path) -> None:
    first = tmp_path / "one.yml"
    second = tmp_path / "two.yml"
    payload = "\n".join(
        [
            "- apiVersion: v1",
            "  kind: policy",
            "  spec:",
            "    name: shared_policy",
            "    query: SELECT 1 FROM os_version;",
            "    platform: linux",
            "    critical: true",
        ]
    )
    first.write_text(payload + "\n", encoding="utf-8")
    second.write_text(payload.replace("critical: true", "interval: -5") + "\n", encoding="utf-8")
    report = validate_paths([first, second], run_osqueryi=False, oss_only=True)
    messages = [item.message for item in report.findings]
    assert any("duplicate policy name shared_policy" in message for message in messages)
    assert any("critical: true" in message for message in messages)
    assert any("interval must not be negative" in message for message in messages)

    non_select = tmp_path / "delete.yml"
    non_select.write_text(
        "\n".join(
            [
                "apiVersion: v1",
                "kind: query",
                "spec:",
                "  name: not_select",
                "  query: DELETE FROM processes;",
                "  platform: linux",
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    report = validate_paths([non_select], run_osqueryi=False)
    assert any("SELECT" in item.message for item in report.findings)


def test_multidoc_yaml_line_numbers(tmp_path: Path) -> None:
    path = tmp_path / "multi.yml"
    path.write_text(
        "\n".join(
            [
                "apiVersion: v1",
                "kind: query",
                "spec:",
                "  name: first_doc",
                "  query: SELECT name FROM os_version;",
                "  platform: linux",
                "---",
                "apiVersion: v1",
                "kind: query",
                "spec:",
                "  name: second_doc",
                "  query: SELECT name FROM missing_table;",
                "  platform: linux",
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    report = validate_paths([path], run_osqueryi=False)
    unknown = [item for item in report.findings if item.rule == "UNKNOWN_TABLE"]
    assert len(unknown) == 1
    assert unknown[0].spec_name == "second_doc"
    assert unknown[0].line == 12


def test_slow_query_threshold_and_exec_error(tmp_path: Path) -> None:
    spec = tmp_path / "one.yml"
    spec.write_text(
        "\n".join(
            [
                "- apiVersion: v1",
                "  kind: query",
                "  spec:",
                "    name: os_inventory",
                "    query: SELECT name FROM os_version;",
                f"    platform: {ALL_PLATFORMS}",
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    slow_bin = write_osqueryi(
        tmp_path / "osqueryi-slow",
        "\n".join(
            [
                "#!/usr/bin/env python3",
                "import json, sys, time",
                "time.sleep(0.05)",
                "print(json.dumps([{'name': 'Ubuntu'}]))",
            ]
        )
        + "\n",
    )
    report = validate_paths(
        [spec],
        run_osqueryi=True,
        osqueryi=str(slow_bin),
        max_ms=1,
    )
    assert report.executed is True
    assert report.timings[0].runtime_ms is not None
    assert report.timings[0].runtime_ms >= 50
    assert report.timings[0].rows == 1
    assert any(item.rule == "SLOW_QUERY" and item.severity == "warning" for item in report.findings)

    fail_bin = write_osqueryi(
        tmp_path / "osqueryi-fail",
        "\n".join(
            [
                "#!/usr/bin/env python3",
                "import sys",
                "sys.stderr.write('syntax error near SELECT\\n')",
                "sys.exit(1)",
            ]
        )
        + "\n",
    )
    report = validate_paths([spec], run_osqueryi=True, osqueryi=str(fail_bin), max_ms=500)
    assert any(item.rule == "OSQUERY_EXEC_ERROR" for item in report.findings)
    assert report.timings[0].status == "error"


def test_formatters_include_sarif_locations() -> None:
    report = validate_paths([BAD_QUERIES], run_osqueryi=False)
    table = format_table(report)
    assert "UNKNOWN_TABLE" in table
    assert "PLATFORM_MISMATCH" in table
    assert "query runtime" in table

    payload = json.loads(format_json(report))
    assert payload["summary"]["errors"] >= 3
    assert payload["findings"]
    assert "timings" in payload

    sarif = json.loads(format_sarif(report))
    assert sarif["version"] == "2.1.0"
    results = sarif["runs"][0]["results"]
    assert results
    location = results[0]["locations"][0]["physicalLocation"]
    assert location["artifactLocation"]["uri"]
    assert location["region"]["startLine"] >= 1
    rule_ids = {item["ruleId"] for item in results}
    assert "UNKNOWN_TABLE" in rule_ids
    assert "PLATFORM_MISMATCH" in rule_ids


def test_cli_exit_codes(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["--paths", str(FLEET_DIR), "--no-exec", "--format", "table"]) == 0
    captured = capsys.readouterr()
    assert "osquery-ci findings" in captured.out

    json_path = tmp_path / "report.json"
    sarif_path = tmp_path / "report.sarif"
    assert (
        main(
            [
                "--paths",
                str(BAD_QUERIES),
                "--no-exec",
                "--format",
                "json",
                "--output",
                str(json_path),
            ]
        )
        == 1
    )
    payload = json.loads(json_path.read_text(encoding="utf-8"))
    rules = {item["rule"] for item in payload["findings"]}
    assert {"UNKNOWN_TABLE", "PLATFORM_MISMATCH", "YAML_SCHEMA_INVALID"} <= rules

    assert (
        main(
            [
                "--paths",
                f"{FLEET_DIR},{BAD_QUERIES}",
                "--no-exec",
                "--format",
                "sarif",
                "--output",
                str(sarif_path),
            ]
        )
        == 1
    )
    sarif = json.loads(sarif_path.read_text(encoding="utf-8"))
    assert sarif["version"] == "2.1.0"

    slow_bin = write_osqueryi(
        tmp_path / "osqueryi",
        "#!/usr/bin/env python3\nimport json, time\ntime.sleep(0.02)\nprint(json.dumps([{'n': 1}]))\n",
    )
    spec = tmp_path / "ok.yml"
    spec.write_text(
        "\n".join(
            [
                "- apiVersion: v1",
                "  kind: query",
                "  spec:",
                "    name: os_inventory",
                "    query: SELECT 1 FROM os_version;",
                "    platform: linux,darwin,windows",
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    assert (
        main(
            [
                "--paths",
                str(spec),
                "--osqueryi",
                str(slow_bin),
                "--max-ms",
                "1",
                "--fail-on",
                "warning",
                "--format",
                "json",
            ]
        )
        == 1
    )
    assert (
        main(
            [
                "--paths",
                str(spec),
                "--osqueryi",
                str(slow_bin),
                "--max-ms",
                "1",
                "--fail-on",
                "error",
                "--format",
                "json",
            ]
        )
        == 0
    )


@pytest.mark.skipif(shutil.which("osqueryi") is None, reason="osqueryi is not installed")
def test_real_osqueryi_execution(tmp_path: Path) -> None:
    spec = tmp_path / "live.yml"
    spec.write_text(
        "\n".join(
            [
                "- apiVersion: v1",
                "  kind: query",
                "  spec:",
                "    name: live_os_version",
                "    query: SELECT name, version FROM os_version;",
                "    platform: linux,darwin,windows",
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    report = validate_paths([spec], run_osqueryi=True, max_ms=5000)
    assert report.executed is True
    assert report.timings[0].status == "ok"
    assert report.timings[0].rows is not None
    assert report.timings[0].rows >= 1
    assert report.error_count == 0
