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

## v0.1.0 verification

Verified GitHub Actions CI results for release v0.1.0 from 2026-12-30.

- Release / PR: v0.1.0 (PR #1: https://github.com/justrunme/fleetdm-endpoint-visibility-lab/pull/1)
- Date: 2026-12-30
- CI run: https://github.com/justrunme/fleetdm-endpoint-visibility-lab/actions/runs/52810118546

### Environment

- GitHub Actions ubuntu-latest
- Python 3.12
- osquery (Linux)
- Docker Compose v2
- FleetDM v4.58.0

### Jobs

- `lint-unit-and-osquery-ci`: success. 24 passed in 0.56s, including a live `osqueryi` execution test.
- `smoke`: success in 1m9s. FleetDM and osquery TLS enrollment completed. Summary: `hosts=1 policies=4 queries=5`

### Live osquery-ci output

The composite GitHub Action ran against `fleet/`.

- `specs=12 files=4 errors=0 warnings=0 findings=0`
- Measured runtimes with real `osqueryi` on ubuntu-latest:
  - `root_ssh_disabled`: ok, 237.5 ms, 0 rows
  - `os_inventory`: ok, 216.7 ms, 1 row
- SARIF v2.1.0 artifact `osquery-ci-sarif` uploaded (812 bytes)

### Negative verification

`osquery-ci` ran against `tests/fixtures/bad_queries.yml` and failed as expected. Reported rules:

- `OSQUERY_EXEC_ERROR`
- `PLATFORM_MISMATCH`
- `UNKNOWN_TABLE`
- `YAML_SCHEMA_INVALID`

### Scope

Live `osqueryi` execution runs on Linux (ubuntu-latest). macOS and Windows table references are validated statically against the embedded osquery platform schema.

## v0.2.0 verification

Verified GitHub Actions CI results for release v0.2.0 from 2026-12-30.

- Release / PR: v0.2.0 (PR #3: https://github.com/justrunme/fleetdm-endpoint-visibility-lab/pull/3)
- Date: 2026-12-30
- Environment: GitHub Actions 3-OS matrix (ubuntu-latest, macos-latest, windows-latest) with native osqueryi, pinned osquery v5.14.1 synced table schema, plus Docker Compose FleetDM v4.58.0 lab
- CI run: https://github.com/justrunme/fleetdm-endpoint-visibility-lab/actions/runs/52842856793

### Environment

- GitHub Actions 3-OS matrix: ubuntu-latest, macos-latest, windows-latest
- Native osqueryi on each runner
- Pinned osquery v5.14.1 synced table schema
- Docker Compose FleetDM v4.58.0 lab

### Jobs

- `quality-and-unit`: success. Ruff passed, mypy passed across 8 source files, 34 pytest passed, wheel `osquery_ci-0.2.0-py3-none-any.whl` built.
- `osquery-matrix` (ubuntu-latest): success in 33s.
- `osquery-matrix` (macos-latest): success in 27s.
- `osquery-matrix` (windows-latest): success in 39s.
- `smoke`: success in 1m14s. Live FleetDM and osquery TLS enrollment completed.

### Cross-platform native osqueryi execution

- macOS runner executed `fleet/gitops-example/default.yml` (`gitops_os_inventory` ok, 311.0 ms, 1 row) and `fleet/platform-examples/macos.yml` (`macos_launchd_inventory` ok, 637.1 ms, 25 rows, triggered a `SLOW_QUERY` warning above `--max-ms 500`).
- Windows runner executed `fleet/gitops-example/default.yml` (`gitops_os_inventory` ok, 255.5 ms, 1 row) and skipped macOS/Linux-only queries cleanly.
- All 3 OS runners verified that `tests/fixtures/bad_queries.yml` failed with `PLATFORM_MISMATCH`, `UNKNOWN_TABLE`, and `YAML_SCHEMA_INVALID`.

### Scope

Table schema is generated from osquery v5.14.1 specs via `scripts/sync_osquery_schema.py`. Custom osquery extensions or newer osquery tables require passing `--schema` or re-running the sync script.
