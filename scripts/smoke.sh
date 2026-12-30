#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "${ROOT}"

PYTHON="${PYTHON:-python3}"
COMPOSE="${COMPOSE:-docker compose}"
FLEET_URL="${FLEET_URL:-https://127.0.0.1:8080}"
FLEET_CA_CERT="${FLEET_CA_CERT:-${ROOT}/secrets/fleet.crt}"
WAIT_SECONDS="${SMOKE_WAIT_SECONDS:-120}"
HEALTH_WAIT_SECONDS="${SMOKE_HEALTH_WAIT_SECONDS:-180}"

dump_logs() {
  echo "smoke test failed, printing container logs" >&2
  ${COMPOSE} logs --no-color || true
}

cleanup() {
  status=$?
  if [[ "${status}" -ne 0 ]]; then
    dump_logs
  fi
  ${COMPOSE} down -v --remove-orphans >/dev/null 2>&1 || true
  exit "${status}"
}
trap cleanup EXIT

generate_tls_material() {
  mkdir -p secrets
  if [[ -s secrets/fleet.crt && -s secrets/fleet.key ]]; then
    return 0
  fi
  if ! command -v openssl >/dev/null 2>&1; then
    echo "openssl is required to generate lab TLS material" >&2
    exit 1
  fi
  openssl req -x509 -newkey rsa:2048 -sha256 -days 365 -nodes \
    -keyout secrets/fleet.key \
    -out secrets/fleet.crt \
    -subj "/CN=fleet" \
    -addext "subjectAltName=DNS:fleet,DNS:localhost,IP:127.0.0.1" \
    -addext "basicConstraints=CA:TRUE" \
    -addext "keyUsage=digitalSignature,keyEncipherment,keyCertSign"
  chmod 0644 secrets/fleet.crt secrets/fleet.key
}

wait_for_health() {
  deadline=$((SECONDS + HEALTH_WAIT_SECONDS))
  while (( SECONDS < deadline )); do
    if curl -fsS --cacert "${FLEET_CA_CERT}" "${FLEET_URL%/}/healthz" >/dev/null; then
      echo "fleet is healthy at ${FLEET_URL%/}/healthz"
      return 0
    fi
    sleep 2
  done
  echo "fleet did not become healthy at ${FLEET_URL%/}/healthz" >&2
  exit 1
}

mkdir -p secrets output
generate_tls_material
export FLEET_URL FLEET_CA_CERT
${COMPOSE} up -d --build
wait_for_health
"${PYTHON}" scripts/bootstrap.py --fleet-url "${FLEET_URL}"

deadline=$((SECONDS + WAIT_SECONDS))
host_count=0
while (( SECONDS < deadline )); do
  if host_count="$("${PYTHON}" - "${FLEET_URL}" <<'PY'
import json
import os
import ssl
import sys
import urllib.error
import urllib.request
from pathlib import Path

base = sys.argv[1].rstrip("/")
email = os.environ.get("FLEET_ADMIN_EMAIL", "admin@lab.local")
password = os.environ.get("FLEET_ADMIN_PASSWORD", "LabPassword123!")
ca_cert = os.environ.get("FLEET_CA_CERT")
default_ca = Path("secrets/fleet.crt")

def ssl_context():
    if os.environ.get("FLEET_INSECURE_TLS") == "1":
        return ssl._create_unverified_context()
    path = ca_cert or (str(default_ca) if default_ca.is_file() else None)
    if path:
        return ssl.create_default_context(cafile=path)
    return ssl.create_default_context()

def request(method, url, token=None, body=None):
    data = None
    headers = {"Accept": "application/json"}
    if body is not None:
        data = json.dumps(body).encode("utf-8")
        headers["Content-Type"] = "application/json"
    if token:
        headers["Authorization"] = f"Bearer {token}"
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    context = ssl_context() if url.lower().startswith("https://") else None
    with urllib.request.urlopen(req, timeout=10, context=context) as response:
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
