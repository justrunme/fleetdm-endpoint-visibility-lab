# Evidence

Verified GitHub Actions CI run from 2026-12-30.

CI run: https://github.com/justrunme/fleetdm-endpoint-visibility-lab/actions/runs/52793290999

## Environment

- Date: 2026-12-30
- Runner: GitHub Actions ubuntu-latest
- Docker: Docker Engine with Compose v2
- Fleet: FleetDM v4.58.0
- Database: MySQL 8.0
- Cache: Redis 7
- Agent: osquery agent container over self-signed TLS

## Jobs

- lint-unit: success
  - 12 pytest tests passed
  - `docker compose config -q` passed
- smoke: success

## Unit tests

Command:

```bash
python -m pytest tests/ -q
docker compose config -q
```

Result:

- 12 pytest tests passed
- `docker compose config -q` passed

## Live smoke test

Command:

```bash
bash scripts/smoke.sh
```

Recorded output:

- Generated self-signed TLS certificate for fleet/localhost/127.0.0.1
- FleetDM healthy at https://127.0.0.1:8080/healthz
- Bootstrapped admin user, exported enroll secret, created 4 global policies and 5 queries
- Enrolled 1 live osquery agent container over TLS
- Exported `output/inventory.json` and `output/inventory.md`
- Printed summary: `summary hosts=1 policies=4 queries=5`

## Inventory summary

Counts printed from `output/inventory.json`:

- Hosts: 1
- Policies: 4
- Queries: 5

## Artifacts

- `output/inventory.json`
- `output/inventory.md`

Uploaded as CI artifact `fleet-inventory`, 2457 bytes.

## Notes

This run covered a single local lab stack with self-signed TLS and one Linux container osquery agent. Production deployments require CA-signed TLS certificates, managed secrets, and fleet-wide rollout controls.
