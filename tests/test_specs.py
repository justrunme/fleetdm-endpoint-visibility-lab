"""Validate lab specs, compose structure, and inventory export logic."""

from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parent.parent
FLEET_DIR = ROOT / "fleet"
SCRIPTS_DIR = ROOT / "scripts"
MOCK_DIR = ROOT / "tests" / "fixtures" / "mock"

sys.path.insert(0, str(SCRIPTS_DIR))

import bootstrap  # noqa: E402
import export_inventory  # noqa: E402


SPEC_FILES = {
    "queries.yml": "query",
    "policies.yml": "policy",
    "labels.yml": "label",
}

REQUIRED_OWNERSHIP_FIELDS = (
    "owner_team",
    "service_tier",
    "cluster_domain",
    "escalation_channel",
)


def load_yaml(path: Path):
    with path.open(encoding="utf-8") as handle:
        return yaml.safe_load(handle)


def sql_starts_with_select(query: str) -> bool:
    return query.lstrip().upper().startswith("SELECT")


@pytest.mark.parametrize("filename,expected_kind", list(SPEC_FILES.items()))
def test_fleet_spec_documents(filename: str, expected_kind: str) -> None:
    documents = load_yaml(FLEET_DIR / filename)
    assert isinstance(documents, list) and documents, f"{filename} must be a non-empty list"

    names = []
    for document in documents:
        assert document.get("apiVersion") == "v1"
        assert str(document.get("kind", "")).lower() == expected_kind
        spec = document.get("spec")
        assert isinstance(spec, dict)
        assert spec.get("name"), f"{filename} spec is missing name"
        names.append(spec["name"])
        query = spec.get("query")
        assert isinstance(query, str) and query.strip(), f"{spec.get('name')} is missing query"
        assert sql_starts_with_select(query), f"{spec.get('name')} query must start with SELECT"
        if expected_kind == "policy":
            assert spec.get("description")
            assert spec.get("resolution")
            assert spec.get("critical") in {None, False}
        if expected_kind == "query":
            assert spec.get("description")
            assert isinstance(spec.get("interval"), int)
        if expected_kind == "label":
            assert spec.get("description")

    assert len(names) == len(set(names)), f"duplicate names in {filename}"


def test_required_spec_names() -> None:
    queries = {item["spec"]["name"] for item in load_yaml(FLEET_DIR / "queries.yml")}
    policies = {item["spec"]["name"] for item in load_yaml(FLEET_DIR / "policies.yml")}
    labels = {item["spec"]["name"] for item in load_yaml(FLEET_DIR / "labels.yml")}

    assert queries == {
        "os_inventory",
        "listening_ports_inventory",
        "installed_packages_sample",
        "ssh_config_posture",
        "running_processes_summary",
    }
    assert policies == {
        "root_ssh_disabled",
        "kernel_version_check",
        "tmp_noexec_or_permissions",
        "unattended_upgrades_or_pkg_manager",
    }
    assert labels == {"linux_hosts", "lab_endpoints", "owner_platform_infra"}


def test_ownership_map_schema() -> None:
    data = load_yaml(FLEET_DIR / "ownership-map.yaml")
    assert isinstance(data, dict)
    for section in ("defaults", "hosts", "labels"):
        assert section in data
        assert isinstance(data[section], dict)

    for field in REQUIRED_OWNERSHIP_FIELDS:
        assert data["defaults"].get(field), f"defaults missing {field}"

    assert "lab-osquery-agent" in data["hosts"]
    for hostname, record in data["hosts"].items():
        assert hostname
        assert isinstance(record, dict)
        for field in REQUIRED_OWNERSHIP_FIELDS:
            assert record.get(field), f"host {hostname} missing {field}"

    for label_name in ("linux_hosts", "lab_endpoints", "owner_platform_infra"):
        assert label_name in data["labels"]
    for label_name, record in data["labels"].items():
        assert isinstance(record, dict)
        for field in REQUIRED_OWNERSHIP_FIELDS:
            assert record.get(field), f"label {label_name} missing {field}"


def test_stdlib_yaml_parser_matches_pyyaml_for_lab_files() -> None:
    for path in sorted(FLEET_DIR.glob("*.yml")) + sorted(FLEET_DIR.glob("*.yaml")):
        parsed = bootstrap.parse_simple_yaml(path.read_text(encoding="utf-8"))
        expected = load_yaml(path)
        assert parsed == expected, f"stdlib parser mismatch for {path.name}"
        parsed_export = export_inventory.parse_simple_yaml(path.read_text(encoding="utf-8"))
        assert parsed_export == expected, f"export parser mismatch for {path.name}"


def test_docker_compose_structure() -> None:
    compose = load_yaml(ROOT / "docker-compose.yml")
    services = compose["services"]
    for name in ("mysql", "redis", "fleet", "fleet-init", "osquery"):
        assert name in services, f"missing compose service {name}"

    assert services["mysql"]["image"].startswith("mysql:8.0")
    assert services["redis"]["image"].startswith("redis:7")
    assert "fleetdm/fleet:" in services["fleet"]["image"]
    assert services["fleet"]["environment"]["FLEET_SERVER_TLS"] in {"true", True, "True"}
    assert services["fleet"]["environment"]["FLEET_SERVER_CERT"] == "/secrets/fleet.crt"
    assert services["fleet"]["environment"]["FLEET_SERVER_KEY"] == "/secrets/fleet.key"
    fleet_volumes = services["fleet"]["volumes"]
    assert any("secrets" in str(item) for item in fleet_volumes)
    assert services["fleet-init"]["command"] == ["prepare", "db"] or services["fleet-init"][
        "command"
    ] == ["fleet", "prepare", "db"]
    assert services["osquery"]["build"]["context"] in {"./agent", "agent"}
    volumes = services["osquery"]["volumes"]
    assert any("secrets" in str(item) for item in volumes)
    assert services["osquery"]["hostname"] == "lab-osquery-agent"


def test_export_join_and_formatting(tmp_path: Path) -> None:
    ownership_map = export_inventory.load_ownership_map(FLEET_DIR / "ownership-map.yaml")
    hosts = json.loads((MOCK_DIR / "hosts.json").read_text(encoding="utf-8"))
    policies = json.loads((MOCK_DIR / "policies.json").read_text(encoding="utf-8"))
    queries = json.loads((MOCK_DIR / "queries.json").read_text(encoding="utf-8"))

    inventory = export_inventory.build_inventory(
        hosts,
        policies,
        queries,
        ownership_map,
        generated_at="2026-01-15T12:00:00+00:00",
    )

    assert inventory["counts"] == {"hosts": 2, "policies": 2, "queries": 2}
    mapped = inventory["hosts"][0]
    assert mapped["hostname"] == "lab-osquery-agent"
    assert mapped["ownership"]["owner_team"] == "platform-infra"
    assert mapped["ownership"]["matched_by"] == "hostname"
    assert mapped["ownership"]["cluster_domain"] == "infra-lab.local"

    fallback = inventory["hosts"][1]
    assert fallback["hostname"] == "unmapped-host"
    assert fallback["ownership"]["matched_by"] == "label:linux_hosts"
    assert fallback["ownership"]["service_tier"] == "lab"

    markdown = export_inventory.render_markdown(inventory)
    assert markdown.startswith("# Fleet inventory")
    assert "Hosts: 2" in markdown
    assert "Policies: 2" in markdown
    assert "lab-osquery-agent" in markdown
    assert "platform-infra" in markdown
    assert "root_ssh_disabled" in markdown
    assert "os_inventory" in markdown

    json_path, md_path = export_inventory.write_outputs(inventory, tmp_path)
    written = json.loads(json_path.read_text(encoding="utf-8"))
    assert written["counts"]["hosts"] == 2
    assert md_path.read_text(encoding="utf-8") == markdown


def test_export_cli_mock_dir(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    output_dir = tmp_path / "output"
    monkeypatch.setattr(
        sys,
        "argv",
        [
            "export_inventory.py",
            "--mock-dir",
            str(MOCK_DIR),
            "--output-dir",
            str(output_dir),
            "--ownership-map",
            str(FLEET_DIR / "ownership-map.yaml"),
        ],
    )
    assert export_inventory.main() == 0
    inventory = json.loads((output_dir / "inventory.json").read_text(encoding="utf-8"))
    assert inventory["counts"]["hosts"] == 2
    assert inventory["counts"]["policies"] == 2
    assert (output_dir / "inventory.md").is_file()


def test_bootstrap_omits_premium_policy_flag_and_uses_query_api() -> None:
    source = (SCRIPTS_DIR / "bootstrap.py").read_text(encoding="utf-8")
    assert '"critical"' not in source
    assert "/api/v1/fleet/spec/queries" not in source
    assert "/api/v1/fleet/queries" in source
    assert "/api/v1/fleet/labels" in source


def test_extract_enroll_secret_shapes() -> None:
    assert (
        bootstrap.extract_enroll_secret({"spec": {"secrets": [{"secret": "abc123"}]}}) == "abc123"
    )
    assert bootstrap.extract_enroll_secret({"secrets": [{"secret": "xyz"}]}) == "xyz"


def test_agent_entrypoint_contains_required_flags() -> None:
    entrypoint = (ROOT / "agent" / "entrypoint.sh").read_text(encoding="utf-8")
    required = [
        "--enroll_secret_path",
        "--tls_hostname",
        "--enroll_tls_endpoint=/api/osquery/enroll",
        "--config_plugin=tls",
        "--config_tls_endpoint=/api/osquery/config",
        "--logger_plugin=tls",
        "--logger_tls_endpoint=/api/osquery/log",
        "--distributed_plugin=tls",
        "--distributed_tls_read_endpoint=/api/osquery/distributed/read",
        "--distributed_tls_write_endpoint=/api/osquery/distributed/write",
        "--tls_server_certs",
        "--allow_unsafe",
    ]
    for flag in required:
        assert flag in entrypoint
    assert "--insecure" not in entrypoint
    assert "fleet.crt" in entrypoint
