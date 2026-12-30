"""Tests for FleetDM v1 and GitOps YAML parsing."""

from __future__ import annotations

from pathlib import Path

from osquery_ci.parser import parse_paths, parse_yaml_file
from osquery_ci.validator import validate_paths

ROOT = Path(__file__).resolve().parent.parent
GITOPS_DIR = ROOT / "fleet" / "gitops-example"
MACOS_SPECS = ROOT / "fleet" / "platform-examples" / "macos.yml"
WINDOWS_SPECS = ROOT / "fleet" / "platform-examples" / "windows.yml"


def test_parse_gitops_default_and_path_include() -> None:
    specs, findings, files_checked = parse_paths([GITOPS_DIR])
    assert findings == []
    assert files_checked >= 3
    names = {spec.name for spec in specs}
    assert "gitops_os_inventory" in names
    assert "gitops_listening_ports" in names
    assert "gitops_osquery_running" in names
    assert "gitops_linux_hosts" in names
    assert "gitops_workstation_uptime" in names
    included = [spec for spec in specs if spec.name == "gitops_listening_ports"]
    assert included
    assert included[0].source_format == "gitops"
    assert "listening_ports" in included[0].query
    kinds = {spec.kind for spec in specs}
    assert kinds == {"query", "policy", "label"}


def test_gitops_missing_include_is_reported(tmp_path: Path) -> None:
    path = tmp_path / "default.yml"
    path.write_text(
        "queries:\n  - path: missing.yml\n",
        encoding="utf-8",
    )
    specs, findings, _ = parse_yaml_file(path)
    assert specs == []
    assert any("path include not found" in item.message for item in findings)


def test_platform_examples_parse_as_v1() -> None:
    macos_specs, macos_findings, _ = parse_yaml_file(MACOS_SPECS)
    windows_specs, windows_findings, _ = parse_yaml_file(WINDOWS_SPECS)
    assert macos_findings == []
    assert windows_findings == []
    assert {spec.platform for spec in macos_specs} == {"darwin"}
    assert {spec.platform for spec in windows_specs} == {"windows"}
    assert any("launchd" in spec.query for spec in macos_specs)
    assert any("os_version" in spec.query for spec in macos_specs)
    assert any("services" in spec.query for spec in windows_specs)
    assert any("os_version" in spec.query for spec in windows_specs)


def test_gitops_and_platform_examples_validate_without_exec() -> None:
    gitops = validate_paths([GITOPS_DIR], run_osqueryi=False)
    macos = validate_paths([MACOS_SPECS], run_osqueryi=False)
    windows = validate_paths([WINDOWS_SPECS], run_osqueryi=False)
    assert gitops.error_count == 0
    assert macos.error_count == 0
    assert windows.error_count == 0
    assert gitops.specs_checked >= 7
    assert macos.specs_checked == 2
    assert windows.specs_checked == 2
