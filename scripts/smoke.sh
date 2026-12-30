#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "${ROOT}"

PYTHON="${PYTHON:-python3}"
COMPOSE="${COMPOSE:-docker compose}"
FLEET_URL="${FLEET_URL:-http://127.0.0.1:8080}"
WAIT_SECONDS="${SMOKE_WAIT_SECONDS:-90}"

cleanup() {
  ${COMPOSE} down -v --remove-orphans >/dev/null 2>&1 || true
}
trap cleanup EXIT

mkdir -p secrets output
${COMPOSE} up -d --build
"${PYTHON}" scripts/bootstrap.py --fleet-url "${FLEET_URL}"

deadline=$((SECONDS + WAIT_SECONDS))
host_count=0
while (( SECONDS < deadline )); do
  if host_count="$("${PYTHON}" - "${FLEET_URL}" <<'PY'
import json
import os
import sys
import urllib.error
import urllib.request

base = sys.argv[1].rstrip("/")
email = os.environ.get("FLEET_ADMIN_EMAIL", "admin@lab.local")
password = os.environ.get("FLEET_ADMIN_PASSWORD", "LabPassword123!")

def request(method, url, token=None, body=None):
    data = None
    headers = {"Accept": "application/json"}
    if body is not None:
        data = json.dumps(body).encode("utf-8")
        headers["Content-Type"] = "application/json"
    if token:
        headers["Authorization"] = f"Bearer {token}"
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    with urllib.request.urlopen(req, timeout=10) as response:
        raw = response.read()
        return json.loads(raw.decode("utf-8")) if raw else {}

try:
    login = request("POST", base + "/api/v1/fleet/login", body={"email": email, "password": password})
    token = login.get("token") or login.get("auth_token")
    hosts = request("GET", base + "/api/v1/fleet/hosts?per_page=1000", token=token)
    print(len(hosts.get("hosts") or []))
except Exception:
    print(0)
PY
)"; then
    if [[ "${host_count}" -ge 1 ]]; then
      break
    fi
  fi
  sleep 3
done

if [[ "${host_count}" -lt 1 ]]; then
  echo "no enrolled hosts appeared within ${WAIT_SECONDS}s" >&2
  ${COMPOSE} logs --no-color osquery fleet || true
  exit 1
fi

"${PYTHON}" scripts/export_inventory.py --fleet-url "${FLEET_URL}"

"${PYTHON}" - <<'PY'
import json
from pathlib import Path

inventory = json.loads(Path("output/inventory.json").read_text(encoding="utf-8"))
hosts = inventory.get("counts", {}).get("hosts", 0)
policies = inventory.get("counts", {}).get("policies", 0)
queries = inventory.get("counts", {}).get("queries", 0)
print(f"smoke counts hosts={hosts} policies={policies} queries={queries}")
if hosts < 1:
    raise SystemExit("expected at least one enrolled host in output/inventory.json")
if policies < 1:
    raise SystemExit("expected at least one policy in output/inventory.json")
PY

echo "smoke test passed"
