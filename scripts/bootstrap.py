#!/usr/bin/env python3
"""Set up a local Fleet lab, write the enroll secret, and apply fleet specs."""

from __future__ import annotations

import argparse
import json
import os
import ssl
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any


ROOT = Path(__file__).resolve().parent.parent
DEFAULT_FLEET_URL = os.environ.get("FLEET_URL", "https://127.0.0.1:8080")
DEFAULT_CA_CERT = ROOT / "secrets" / "fleet.crt"
DEFAULT_ADMIN_EMAIL = os.environ.get("FLEET_ADMIN_EMAIL", "admin@lab.local")
DEFAULT_ADMIN_PASSWORD = os.environ.get("FLEET_ADMIN_PASSWORD", "LabPassword123!")
DEFAULT_ORG_NAME = os.environ.get("FLEET_ORG_NAME", "InfraLab")
DEFAULT_SECRET_PATH = Path(
    os.environ.get("FLEET_ENROLL_SECRET_PATH", str(ROOT / "secrets" / "enroll_secret"))
)
HEALTH_TIMEOUT_SECONDS = int(os.environ.get("FLEET_HEALTH_TIMEOUT", "180"))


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
    """Parse the constrained YAML subset used by this lab."""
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
                if ":" in remainder and not remainder.startswith("http"):
                    key, _, rest = remainder.partition(":")
                    mapping: dict[str, Any] = {key.strip(): parse_scalar(rest) if rest.strip() else None}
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

        mapping = {}
        while index < len(lines):
            item_indent, item_content = lines[index]
            if item_indent < indent:
                break
            if item_indent > indent:
                break
            if item_content.startswith("- "):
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


def load_yaml_file(path: Path) -> Any:
    return parse_simple_yaml(path.read_text(encoding="utf-8"))


def resolve_ca_cert() -> Path | None:
    env_path = os.environ.get("FLEET_CA_CERT")
    if env_path:
        return Path(env_path)
    if DEFAULT_CA_CERT.is_file():
        return DEFAULT_CA_CERT
    return None


def ssl_context() -> ssl.SSLContext:
    if os.environ.get("FLEET_INSECURE_TLS") == "1":
        context = ssl._create_unverified_context()
        return context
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


def wait_for_health(base_url: str, timeout: int = HEALTH_TIMEOUT_SECONDS) -> None:
    deadline = time.time() + timeout
    health_url = base_url.rstrip("/") + "/healthz"
    last_error = "no response"
    while time.time() < deadline:
        try:
            status, _ = http_request("GET", health_url, timeout=5)
            if status == 200:
                print(f"fleet is healthy at {health_url}")
                return
            last_error = f"status {status}"
        except Exception as exc:  # noqa: BLE001 - wait loop must survive connection errors
            last_error = str(exc)
        time.sleep(2)
    raise SystemExit(f"fleet did not become healthy at {health_url}: {last_error}")


def setup_admin(base_url: str, email: str, password: str, org_name: str) -> None:
    payload = {
        "admin": {
            "email": email,
            "name": "Lab Admin",
            "password": password,
            "password_confirmation": password,
        },
        "org_info": {"org_name": org_name},
        "server_url": base_url,
    }
    status, response = http_request("POST", base_url.rstrip("/") + "/api/v1/setup", body=payload)
    if status in {200, 201}:
        print("created initial fleet admin")
        return

    login_status, _ = http_request(
        "POST",
        base_url.rstrip("/") + "/api/v1/fleet/login",
        body={"email": email, "password": password},
    )
    if login_status == 200:
        print("fleet setup already completed")
        return
    raise SystemExit(f"fleet setup failed ({status}): {response}")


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


def extract_enroll_secret(payload: Any) -> str:
    if not isinstance(payload, dict):
        raise SystemExit(f"unexpected enroll secret payload: {payload}")
    spec = payload.get("spec", payload)
    if isinstance(spec, dict):
        secrets = spec.get("secrets") or spec.get("enroll_secrets")
        if isinstance(secrets, list) and secrets:
            first = secrets[0]
            if isinstance(first, dict) and first.get("secret"):
                return str(first["secret"]).strip()
            if isinstance(first, str) and first.strip():
                return first.strip()
        if spec.get("secret"):
            return str(spec["secret"]).strip()
    secrets = payload.get("secrets")
    if isinstance(secrets, list) and secrets:
        first = secrets[0]
        if isinstance(first, dict) and first.get("secret"):
            return str(first["secret"]).strip()
    raise SystemExit(f"unable to read enroll secret from payload: {payload}")


def fetch_enroll_secret(base_url: str, token: str) -> str:
    status, response = http_request(
        "GET",
        base_url.rstrip("/") + "/api/v1/fleet/spec/enroll_secret",
        token=token,
    )
    if status == 200:
        return extract_enroll_secret(response)

    fallback_status, fallback_response = http_request(
        "GET",
        base_url.rstrip("/") + "/api/v1/fleet/config",
        token=token,
    )
    if fallback_status == 200:
        try:
            return extract_enroll_secret(fallback_response)
        except SystemExit:
            secret = fallback_response.get("enroll_secret")
            if secret:
                return str(secret).strip()
    raise SystemExit(
        f"failed to fetch enroll secret (spec {status}: {response}; "
        f"config {fallback_status}: {fallback_response})"
    )


def write_enroll_secret(path: Path, secret: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(secret.strip() + "\n", encoding="utf-8")
    os.chmod(path, 0o644)
    print(f"wrote enroll secret to {path}")


def spec_items(documents: Any, expected_kind: str) -> list[dict[str, Any]]:
    if not isinstance(documents, list):
        raise SystemExit(f"{expected_kind} spec must be a YAML list")
    items = []
    for document in documents:
        if not isinstance(document, dict):
            raise SystemExit(f"invalid {expected_kind} document: {document}")
        kind = str(document.get("kind", "")).lower()
        if kind != expected_kind:
            raise SystemExit(f"expected kind {expected_kind}, got {document.get('kind')}")
        spec = document.get("spec")
        if not isinstance(spec, dict):
            raise SystemExit(f"{expected_kind} document is missing spec: {document}")
        items.append(spec)
    return items


def post_first_success(
    url: str,
    token: str,
    payloads: list[dict[str, Any]],
) -> tuple[int, Any]:
    last_status = 0
    last_response: Any = {}
    for payload in payloads:
        last_status, last_response = http_request("POST", url, token=token, body=payload)
        if last_status in {200, 201, 202}:
            return last_status, last_response
    return last_status, last_response


def list_named_resources(
    base_url: str,
    token: str,
    path: str,
    key: str,
) -> dict[str, dict[str, Any]]:
    url = base_url.rstrip("/") + path
    if "?" not in path:
        url += "?per_page=1000"
    status, response = http_request("GET", url, token=token)
    if status != 200:
        raise SystemExit(f"failed to list {key} ({status}): {response}")
    items: list[Any]
    if isinstance(response, dict):
        items = response.get(key) or []
    elif isinstance(response, list):
        items = response
    else:
        items = []
    return {
        str(item.get("name")): item
        for item in items
        if isinstance(item, dict) and item.get("name")
    }


def apply_queries(base_url: str, token: str, queries: list[dict[str, Any]]) -> None:
    current = list_named_resources(base_url, token, "/api/v1/fleet/queries", "queries")
    created = 0
    skipped = 0
    for query in queries:
        name = str(query["name"])
        if name in current:
            print(f"query {name} already exists")
            skipped += 1
            continue
        body = {
            "name": name,
            "description": query.get("description", ""),
            "query": query["query"],
            "observer_can_run": False,
            "interval": query.get("interval", 0),
            "platform": query.get("platform", ""),
        }
        status, response = http_request(
            "POST",
            base_url.rstrip("/") + "/api/v1/fleet/queries",
            token=token,
            body=body,
        )
        if status in {200, 201}:
            print(f"created query {name}")
            created += 1
            continue
        if status == 409:
            print(f"query {name} already exists")
            skipped += 1
            continue
        raise SystemExit(f"failed to create query {name} ({status}): {response}")
    print(f"applied queries created={created} skipped={skipped}")


def create_label(base_url: str, token: str, label: dict[str, Any]) -> None:
    name = str(label["name"])
    body = {
        "name": name,
        "description": label.get("description", ""),
        "query": label.get("query", ""),
        "platform": label.get("platform", ""),
        "label_membership_type": label.get("label_membership_type", "dynamic"),
    }
    status, response = http_request(
        "POST",
        base_url.rstrip("/") + "/api/v1/fleet/labels",
        token=token,
        body=body,
    )
    if status in {200, 201, 409}:
        if status == 409:
            print(f"label {name} already exists")
        else:
            print(f"created label {name}")
        return
    raise SystemExit(f"failed to create label {name} ({status}): {response}")


def apply_labels(base_url: str, token: str, labels: list[dict[str, Any]]) -> None:
    current = list_named_resources(base_url, token, "/api/v1/fleet/labels", "labels")
    status, response = post_first_success(
        base_url.rstrip("/") + "/api/v1/fleet/spec/labels",
        token,
        [
            {"spec": {"labels": labels}},
            {"specs": labels},
            {"spec": labels},
            {"labels": labels},
        ],
    )
    if status in {200, 201, 202}:
        print(f"applied {len(labels)} labels")
        return
    if status not in {400, 403}:
        raise SystemExit(f"failed to apply labels ({status}): {response}")
    print(f"spec labels endpoint returned {status}, creating labels individually")
    for label in labels:
        name = str(label["name"])
        if name in current:
            print(f"label {name} already exists")
            continue
        create_label(base_url, token, label)
    print(f"applied {len(labels)} labels")


def existing_policies(base_url: str, token: str) -> dict[str, dict[str, Any]]:
    status, response = http_request(
        "GET",
        base_url.rstrip("/") + "/api/v1/fleet/global/policies",
        token=token,
    )
    if status != 200:
        raise SystemExit(f"failed to list policies ({status}): {response}")
    policies = response.get("policies") or []
    return {str(item.get("name")): item for item in policies if item.get("name")}


def apply_policies(base_url: str, token: str, policies: list[dict[str, Any]]) -> None:
    current = existing_policies(base_url, token)
    for policy in policies:
        name = str(policy["name"])
        body = {
            "name": name,
            "query": policy["query"],
            "description": policy.get("description", ""),
            "resolution": policy.get("resolution", ""),
            "platform": policy.get("platform", ""),
        }
        if name in current:
            policy_id = current[name]["id"]
            status, response = http_request(
                "PATCH",
                base_url.rstrip("/") + f"/api/v1/fleet/global/policies/{policy_id}",
                token=token,
                body=body,
            )
            if status not in {200, 201}:
                raise SystemExit(f"failed to update policy {name} ({status}): {response}")
            print(f"updated policy {name}")
            continue
        status, response = http_request(
            "POST",
            base_url.rstrip("/") + "/api/v1/fleet/global/policies",
            token=token,
            body=body,
        )
        if status not in {200, 201}:
            raise SystemExit(f"failed to create policy {name} ({status}): {response}")
        print(f"created policy {name}")


def apply_specs(base_url: str, token: str, fleet_dir: Path) -> None:
    queries = spec_items(load_yaml_file(fleet_dir / "queries.yml"), "query")
    labels = spec_items(load_yaml_file(fleet_dir / "labels.yml"), "label")
    policies = spec_items(load_yaml_file(fleet_dir / "policies.yml"), "policy")
    apply_queries(base_url, token, queries)
    apply_labels(base_url, token, labels)
    apply_policies(base_url, token, policies)


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Bootstrap the local Fleet lab")
    parser.add_argument("--fleet-url", default=DEFAULT_FLEET_URL)
    parser.add_argument("--email", default=DEFAULT_ADMIN_EMAIL)
    parser.add_argument("--password", default=DEFAULT_ADMIN_PASSWORD)
    parser.add_argument("--org-name", default=DEFAULT_ORG_NAME)
    parser.add_argument("--secret-path", default=str(DEFAULT_SECRET_PATH))
    parser.add_argument("--fleet-dir", default=str(ROOT / "fleet"))
    parser.add_argument(
        "--apply-only",
        action="store_true",
        help="Skip setup and enroll secret export, apply specs only",
    )
    parser.add_argument(
        "--health-timeout",
        type=int,
        default=HEALTH_TIMEOUT_SECONDS,
    )
    return parser.parse_args()


def main() -> int:
    args = parse_args()
    wait_for_health(args.fleet_url, timeout=args.health_timeout)
    if not args.apply_only:
        setup_admin(args.fleet_url, args.email, args.password, args.org_name)
    token = login(args.fleet_url, args.email, args.password)
    if not args.apply_only:
        secret = fetch_enroll_secret(args.fleet_url, token)
        write_enroll_secret(Path(args.secret_path), secret)
    apply_specs(args.fleet_url, token, Path(args.fleet_dir))
    print("bootstrap complete")
    return 0


if __name__ == "__main__":
    sys.exit(main())
