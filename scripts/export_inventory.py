#!/usr/bin/env python3
"""Export Fleet hosts, policies, and queries joined with the ownership map."""

from __future__ import annotations

import argparse
import json
import os
import ssl
import sys
import urllib.error
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


ROOT = Path(__file__).resolve().parent.parent
DEFAULT_FLEET_URL = os.environ.get("FLEET_URL", "https://127.0.0.1:8080")
DEFAULT_CA_CERT = ROOT / "secrets" / "fleet.crt"
DEFAULT_ADMIN_EMAIL = os.environ.get("FLEET_ADMIN_EMAIL", "admin@lab.local")
DEFAULT_ADMIN_PASSWORD = os.environ.get("FLEET_ADMIN_PASSWORD", "LabPassword123!")
OWNERSHIP_FIELDS = (
    "owner_team",
    "service_tier",
    "cluster_domain",
    "escalation_channel",
)


def parse_scalar(raw: str) -> Any:
    value = raw.strip()
    if value == "" or value in {"null", "~"}:
        return None
    if value in {"true", "True"}:
        return True
    if value in {"false", "False"}:
        return False
    if (value.startswith('"') and value.endswith('"')) or (
        value.startswith("'") and value.endswith("'")
    ):
        return value[1:-1]
    if value.isdigit() or (value.startswith("-") and value[1:].isdigit()):
        return int(value)
    return value


def strip_comment(line: str) -> str:
    in_single = False
    in_double = False
    for index, char in enumerate(line):
        if char == "'" and not in_double:
            in_single = not in_single
        elif char == '"' and not in_single:
            in_double = not in_double
        elif char == "#" and not in_single and not in_double:
            return line[:index].rstrip()
    return line.rstrip()


def parse_simple_yaml(text: str) -> Any:
    lines: list[tuple[int, str]] = []
    for raw in text.splitlines():
        cleaned = strip_comment(raw)
        if not cleaned.strip():
            continue
        indent = len(cleaned) - len(cleaned.lstrip(" "))
        lines.append((indent, cleaned.strip()))

    def parse_block(index: int, indent: int) -> tuple[Any, int]:
        if index >= len(lines):
            return None, index
        current_indent, content = lines[index]
        if current_indent < indent:
            return None, index
        if content.startswith("- "):
            items: list[Any] = []
            while index < len(lines):
                item_indent, item_content = lines[index]
                if item_indent < indent or not item_content.startswith("- "):
                    break
                if item_indent > indent:
                    break
                remainder = item_content[2:].strip()
                index += 1
                if remainder == "":
                    nested, index = parse_block(index, indent + 2)
                    items.append(nested)
                    continue
                if ":" in remainder:
                    key, _, rest = remainder.partition(":")
                    mapping: dict[str, Any] = {
                        key.strip(): parse_scalar(rest) if rest.strip() else None
                    }
                    if index < len(lines) and lines[index][0] > item_indent:
                        nested, index = parse_block(index, item_indent + 2)
                        if isinstance(nested, dict):
                            if mapping[key.strip()] is None:
                                mapping[key.strip()] = nested
                            else:
                                mapping.update(nested)
                        elif mapping[key.strip()] is None:
                            mapping[key.strip()] = nested
                    items.append(mapping)
                    continue
                items.append(parse_scalar(remainder))
            return items, index

        mapping: dict[str, Any] = {}
        while index < len(lines):
            item_indent, item_content = lines[index]
            if item_indent < indent or item_content.startswith("- "):
                break
            if item_indent > indent:
                break
            if ":" not in item_content:
                raise ValueError(f"invalid YAML line: {item_content}")
            key, _, rest = item_content.partition(":")
            key = key.strip()
            index += 1
            if rest.strip():
                mapping[key] = parse_scalar(rest)
                continue
            if index < len(lines) and lines[index][0] > item_indent:
                nested, index = parse_block(index, item_indent + 2)
                mapping[key] = nested
            else:
                mapping[key] = None
        return mapping, index

    if not lines:
        return None
    parsed, next_index = parse_block(0, lines[0][0])
    if next_index != len(lines):
        raise ValueError("unable to parse full YAML document")
    return parsed


def load_ownership_map(path: Path) -> dict[str, Any]:
    data = parse_simple_yaml(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError(f"ownership map must be a mapping: {path}")
    defaults = data.get("defaults") or {}
    hosts = data.get("hosts") or {}
    labels = data.get("labels") or {}
    if not isinstance(defaults, dict) or not isinstance(hosts, dict) or not isinstance(labels, dict):
        raise ValueError("ownership map defaults, hosts, and labels must be mappings")
    for field in OWNERSHIP_FIELDS:
        if field not in defaults:
            raise ValueError(f"ownership map defaults missing {field}")
    return {"defaults": defaults, "hosts": hosts, "labels": labels}


def resolve_ca_cert() -> Path | None:
    env_path = os.environ.get("FLEET_CA_CERT")
    if env_path:
        return Path(env_path)
    if DEFAULT_CA_CERT.is_file():
        return DEFAULT_CA_CERT
    return None


def ssl_context() -> ssl.SSLContext:
    if os.environ.get("FLEET_INSECURE_TLS") == "1":
        return ssl._create_unverified_context()
    ca_cert = resolve_ca_cert()
    if ca_cert is not None:
        return ssl.create_default_context(cafile=str(ca_cert))
    return ssl.create_default_context()


def http_request(
    method: str,
    url: str,
    token: str | None = None,
    body: dict[str, Any] | None = None,
    timeout: int = 30,
) -> tuple[int, Any]:
    data = None
    headers = {"Accept": "application/json"}
    if body is not None:
        data = json.dumps(body).encode("utf-8")
        headers["Content-Type"] = "application/json"
    if token:
        headers["Authorization"] = f"Bearer {token}"
    request = urllib.request.Request(url, data=data, headers=headers, method=method)
    context = ssl_context() if url.lower().startswith("https://") else None
    try:
        with urllib.request.urlopen(request, timeout=timeout, context=context) as response:
            raw = response.read()
            payload = json.loads(raw.decode("utf-8")) if raw else {}
            return response.status, payload
    except urllib.error.HTTPError as exc:
        raw = exc.read()
        try:
            payload = json.loads(raw.decode("utf-8")) if raw else {}
        except json.JSONDecodeError:
            payload = {"message": raw.decode("utf-8", errors="replace")}
        return exc.code, payload


def login(base_url: str, email: str, password: str) -> str:
    status, response = http_request(
        "POST",
        base_url.rstrip("/") + "/api/v1/fleet/login",
        body={"email": email, "password": password},
    )
    if status != 200:
        raise SystemExit(f"fleet login failed ({status}): {response}")
    token = response.get("token") or response.get("auth_token")
    if not token:
        raise SystemExit(f"fleet login response did not include a token: {response}")
    return str(token)


def load_json_file(path: Path) -> Any:
    return json.loads(path.read_text(encoding="utf-8"))


def unwrap_list(payload: Any, key: str) -> list[dict[str, Any]]:
    if isinstance(payload, list):
        return [item for item in payload if isinstance(item, dict)]
    if isinstance(payload, dict):
        value = payload.get(key)
        if isinstance(value, list):
            return [item for item in value if isinstance(item, dict)]
    raise ValueError(f"expected a list under '{key}'")


def fetch_live_payloads(base_url: str, token: str) -> dict[str, Any]:
    endpoints = {
        "hosts": "/api/v1/fleet/hosts?per_page=1000",
        "policies": "/api/v1/fleet/global/policies",
        "queries": "/api/v1/fleet/queries",
    }
    payloads: dict[str, Any] = {}
    for key, path in endpoints.items():
        status, response = http_request("GET", base_url.rstrip("/") + path, token=token)
        if status != 200:
            raise SystemExit(f"failed to fetch {path} ({status}): {response}")
        payloads[key] = response
    return payloads


def load_mock_payloads(mock_dir: Path) -> dict[str, Any]:
    required = {
        "hosts": mock_dir / "hosts.json",
        "policies": mock_dir / "policies.json",
        "queries": mock_dir / "queries.json",
    }
    payloads = {}
    for key, path in required.items():
        if not path.is_file():
            raise SystemExit(f"mock file missing: {path}")
        payloads[key] = load_json_file(path)
    return payloads


def host_label_names(host: dict[str, Any]) -> list[str]:
    labels = host.get("labels") or []
    names: list[str] = []
    for label in labels:
        if isinstance(label, dict) and label.get("name"):
            names.append(str(label["name"]))
        elif isinstance(label, str) and label:
            names.append(label)
    return names


def resolve_ownership(
    hostname: str,
    labels: list[str],
    ownership_map: dict[str, Any],
) -> dict[str, str]:
    hosts = ownership_map["hosts"]
    label_map = ownership_map["labels"]
    defaults = ownership_map["defaults"]
    source = "defaults"
    record = dict(defaults)
    if hostname in hosts and isinstance(hosts[hostname], dict):
        record.update(hosts[hostname])
        source = "hostname"
    else:
        for label in labels:
            if label in label_map and isinstance(label_map[label], dict):
                record.update(label_map[label])
                source = f"label:{label}"
                break
    ownership = {field: str(record.get(field, defaults[field])) for field in OWNERSHIP_FIELDS}
    ownership["matched_by"] = source
    return ownership


def normalize_host(host: dict[str, Any], ownership_map: dict[str, Any]) -> dict[str, Any]:
    hostname = str(host.get("hostname") or host.get("computer_name") or host.get("display_name") or "")
    labels = host_label_names(host)
    return {
        "id": host.get("id"),
        "hostname": hostname,
        "uuid": host.get("uuid") or "",
        "platform": host.get("platform") or "",
        "os_version": host.get("os_version") or host.get("osquery_version") or "",
        "hardware_serial": host.get("hardware_serial") or "",
        "status": host.get("status") or "",
        "seen_time": host.get("seen_time") or host.get("last_seen") or "",
        "labels": labels,
        "ownership": resolve_ownership(hostname, labels, ownership_map),
    }


def normalize_policy(policy: dict[str, Any]) -> dict[str, Any]:
    return {
        "id": policy.get("id"),
        "name": policy.get("name") or "",
        "query": policy.get("query") or "",
        "description": policy.get("description") or "",
        "resolution": policy.get("resolution") or "",
        "platform": policy.get("platform") or "",
        "critical": bool(policy.get("critical", False)),
        "passing_host_count": policy.get("passing_host_count"),
        "failing_host_count": policy.get("failing_host_count"),
    }


def normalize_query(query: dict[str, Any]) -> dict[str, Any]:
    return {
        "id": query.get("id"),
        "name": query.get("name") or "",
        "query": query.get("query") or "",
        "description": query.get("description") or "",
        "platform": query.get("platform") or "",
        "interval": query.get("interval"),
    }


def build_inventory(
    hosts_payload: Any,
    policies_payload: Any,
    queries_payload: Any,
    ownership_map: dict[str, Any],
    generated_at: str | None = None,
) -> dict[str, Any]:
    hosts = [normalize_host(host, ownership_map) for host in unwrap_list(hosts_payload, "hosts")]
    policies = [normalize_policy(policy) for policy in unwrap_list(policies_payload, "policies")]
    queries = [normalize_query(query) for query in unwrap_list(queries_payload, "queries")]
    return {
        "generated_at": generated_at
        or datetime.now(timezone.utc).replace(microsecond=0).isoformat(),
        "counts": {
            "hosts": len(hosts),
            "policies": len(policies),
            "queries": len(queries),
        },
        "hosts": hosts,
        "policies": policies,
        "queries": queries,
    }


def render_markdown(inventory: dict[str, Any]) -> str:
    counts = inventory["counts"]
    lines = [
        "# Fleet inventory",
        "",
        f"Generated at: {inventory['generated_at']}",
        "",
        f"Hosts: {counts['hosts']}",
        f"Policies: {counts['policies']}",
        f"Queries: {counts['queries']}",
        "",
        "## Hosts",
        "",
        "| hostname | platform | os_version | owner_team | service_tier | cluster_domain | escalation_channel | labels |",
        "| --- | --- | --- | --- | --- | --- | --- | --- |",
    ]
    for host in inventory["hosts"]:
        ownership = host["ownership"]
        lines.append(
            "| {hostname} | {platform} | {os_version} | {owner_team} | {service_tier} | {cluster_domain} | {escalation_channel} | {labels} |".format(
                hostname=host["hostname"] or "-",
                platform=host["platform"] or "-",
                os_version=host["os_version"] or "-",
                owner_team=ownership["owner_team"],
                service_tier=ownership["service_tier"],
                cluster_domain=ownership["cluster_domain"],
                escalation_channel=ownership["escalation_channel"],
                labels=", ".join(host["labels"]) or "-",
            )
        )
    if not inventory["hosts"]:
        lines.append("| - | - | - | - | - | - | - | - |")

    lines.extend(
        [
            "",
            "## Policies",
            "",
            "| name | platform | critical | description |",
            "| --- | --- | --- | --- |",
        ]
    )
    for policy in inventory["policies"]:
        lines.append(
            "| {name} | {platform} | {critical} | {description} |".format(
                name=policy["name"] or "-",
                platform=policy["platform"] or "-",
                critical=str(policy["critical"]).lower(),
                description=(policy["description"] or "-").replace("|", "/"),
            )
        )
    if not inventory["policies"]:
        lines.append("| - | - | - | - |")

    lines.extend(
        [
            "",
            "## Queries",
            "",
            "| name | platform | interval | description |",
            "| --- | --- | --- | --- |",
        ]
    )
    for query in inventory["queries"]:
        interval = query["interval"] if query["interval"] is not None else "-"
        lines.append(
            "| {name} | {platform} | {interval} | {description} |".format(
                name=query["name"] or "-",
                platform=query["platform"] or "-",
                interval=interval,
                description=(query["description"] or "-").replace("|", "/"),
            )
        )
    if not inventory["queries"]:
        lines.append("| - | - | - | - |")
    lines.append("")
    return "\n".join(lines)


def write_outputs(inventory: dict[str, Any], output_dir: Path) -> tuple[Path, Path]:
    output_dir.mkdir(parents=True, exist_ok=True)
    json_path = output_dir / "inventory.json"
    md_path = output_dir / "inventory.md"
    json_path.write_text(json.dumps(inventory, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    md_path.write_text(render_markdown(inventory), encoding="utf-8")
    return json_path, md_path


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Export Fleet inventory")
    parser.add_argument("--fleet-url", default=DEFAULT_FLEET_URL)
    parser.add_argument("--email", default=DEFAULT_ADMIN_EMAIL)
    parser.add_argument("--password", default=DEFAULT_ADMIN_PASSWORD)
    parser.add_argument("--ownership-map", default=str(ROOT / "fleet" / "ownership-map.yaml"))
    parser.add_argument("--output-dir", default=str(ROOT / "output"))
    parser.add_argument(
        "--mock-dir",
        default=None,
        help="Read hosts.json, policies.json, and queries.json from this directory",
    )
    return parser.parse_args()


def main() -> int:
    args = parse_args()
    ownership_map = load_ownership_map(Path(args.ownership_map))
    if args.mock_dir:
        payloads = load_mock_payloads(Path(args.mock_dir))
    else:
        token = login(args.fleet_url, args.email, args.password)
        payloads = fetch_live_payloads(args.fleet_url, token)
    inventory = build_inventory(
        payloads["hosts"],
        payloads["policies"],
        payloads["queries"],
        ownership_map,
    )
    json_path, md_path = write_outputs(inventory, Path(args.output_dir))
    print(
        "exported hosts={hosts} policies={policies} queries={queries} -> {json_path} {md_path}".format(
            hosts=inventory["counts"]["hosts"],
            policies=inventory["counts"]["policies"],
            queries=inventory["counts"]["queries"],
            json_path=json_path,
            md_path=md_path,
        )
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
