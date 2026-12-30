# osquery and FleetDM query CI

`osquery-ci` checks FleetDM query, policy, and label YAML before those specs reach a fleet. It validates document shape, extracts osquery tables from SQL, compares those tables with declared platforms, and can run Linux-compatible queries through `osqueryi`. The same repository still contains the Docker Compose FleetDM and osquery lab as an integration example.

## Why

Broken SQL, tables that do not exist on the target platform, and slow queries usually show up after a pack is already applied. A query that selects from `launchd` on Linux hosts fails at schedule time. A typo in a table name fails the same way. Wall-clock cost stays hidden until many hosts run the query together. Checking the YAML and the SQL in CI catches those failures while the change is still a pull request.

## Quickstart

Python 3.10 or newer is required.

```bash
python3 -m pip install -e .
osquery-ci --paths fleet --no-exec
```

GitHub Actions can run the same checks with the composite action in this repository:

```yaml
- uses: justrunme/fleetdm-endpoint-visibility-lab@v0.1.0
  with:
    paths: fleet
    max-ms: "500"
    fail-on: error
    sarif-output: osquery-ci.sarif
```

The action installs osquery on Ubuntu runners when `osqueryi` is missing, installs this package, prints the table report, and writes SARIF for GitHub code scanning.

## CLI

```bash
osquery-ci --paths fleet --format table
osquery-ci --paths fleet/queries.yml,fleet/policies.yml --format json --output osquery-ci.json
osquery-ci --paths tests/fixtures/bad_queries.yml --no-exec --format sarif --output osquery-ci.sarif
```

Flags:

- `--paths` accepts files or directories. Repeat the flag or pass a comma-separated list. Default is `fleet`.
- `--osqueryi` sets the `osqueryi` binary. The CLI auto-detects `osqueryi` on `PATH` when the flag is omitted.
- `--no-exec` skips live `osqueryi` execution.
- `--max-ms` sets the slow-query warning threshold. Default is `500`.
- `--oss-only` rejects premium-only fields such as `critical: true`. Default is true. Use `--no-oss-only` to allow them.
- `--schema` loads a custom JSON table catalog.
- `--format` is `table`, `json`, or `sarif`. Default is `table`.
- `--output` writes the report to a file.
- `--fail-on` is `error` or `warning`. Default is `error`.

On Linux, live execution is enabled when `osqueryi` is on `PATH`. Each Linux-compatible query runs as `osqueryi --json` with a timeout. SQL or runtime failures become `OSQUERY_EXEC_ERROR`. Queries slower than `--max-ms` become `SLOW_QUERY` warnings.

## Example output

This table is from `osquery-ci --paths fleet --no-exec` against the lab specs in `fleet/`:

```
osquery-ci findings
specs=12 files=4 errors=0 warnings=0 findings=0

no findings

query runtime

name                                status   runtime_ms  rows  path
----------------------------------  -------  ----------  ----  ------------------
linux_hosts                         skipped  -           -     fleet/labels.yml
lab_endpoints                       skipped  -           -     fleet/labels.yml
owner_platform_infra                skipped  -           -     fleet/labels.yml
root_ssh_disabled                   skipped  -           -     fleet/policies.yml
kernel_version_check                skipped  -           -     fleet/policies.yml
tmp_noexec_or_permissions           skipped  -           -     fleet/policies.yml
unattended_upgrades_or_pkg_manager  skipped  -           -     fleet/policies.yml
os_inventory                        skipped  -           -     fleet/queries.yml
listening_ports_inventory           skipped  -           -     fleet/queries.yml
installed_packages_sample           skipped  -           -     fleet/queries.yml
ssh_config_posture                  skipped  -           -     fleet/queries.yml
running_processes_summary           skipped  -           -     fleet/queries.yml
```

`tests/fixtures/bad_queries.yml` is a fixture with a missing query, an unknown table, and a macOS table declared for Linux. The same command against that file exits 1 and reports `YAML_SCHEMA_INVALID`, `UNKNOWN_TABLE`, and `PLATFORM_MISMATCH`.

SARIF output uses version 2.1.0. Each finding includes `artifactLocation.uri` and `region.startLine` so GitHub Code Scanning can annotate the source file.

## Checks

`osquery-ci` reports these rules:

- `YAML_SCHEMA_INVALID` for missing `apiVersion`, `kind`, `spec.name`, or `spec.query`, duplicate names, empty or non-SELECT SQL, negative intervals, and `critical: true` when `--oss-only` is set.
- `UNKNOWN_TABLE` when SQL `FROM` or `JOIN` clauses reference a table that is not in the catalog. The extractor handles aliases, CTEs, subqueries, and comments.
- `PLATFORM_MISMATCH` when a referenced table does not support every platform in `spec.platform`. An empty platform value means Linux, macOS, and Windows.
- `OSQUERY_EXEC_ERROR` when live `osqueryi` execution fails.
- `SLOW_QUERY` when measured runtime exceeds `--max-ms`.

The embedded catalog in `src/osquery_ci/osquery_tables.json` maps core osquery tables to `linux`, `darwin`, and `windows`. Pass `--schema` to load a different JSON file.

## Architecture

```mermaid
flowchart LR
  Specs[Fleet YAML] --> Checker[osquery-ci]
  Catalog[osquery table catalog] --> Checker
  Binary[osqueryi] --> Checker
  Checker --> TableOut[table report]
  Checker --> JsonOut[JSON report]
  Checker --> SarifOut[SARIF report]
  Specs --> Bootstrap[bootstrap.py]
  Bootstrap --> Fleet[FleetDM]
  Fleet --> MySQL[(MySQL 8.0)]
  Fleet --> Redis[(Redis 7)]
  Agent[osquery agent] --> Fleet
  Bootstrap --> Secret[secrets/enroll_secret]
  Secret --> Agent
  Export[export_inventory.py] --> Fleet
  Export --> Map[fleet/ownership-map.yaml]
  Export --> Inventory[output/inventory.json]
```

`osquery-ci` reads the same YAML that `scripts/bootstrap.py` applies to Fleet. The Compose lab enrolls one Linux osquery agent, applies the specs, and exports inventory joined with `fleet/ownership-map.yaml`.

## Integration lab

The Compose stack is unchanged. It runs FleetDM v4.58.0 with MySQL, Redis, and one enrolled osquery agent. Fleet serves HTTPS with a local self-signed certificate generated into `secrets/fleet.crt` and `secrets/fleet.key`.

Prerequisites for the lab:

- Docker Engine with Compose v2
- Python 3.10 or newer
- OpenSSL
- Network access to pull `mysql:8.0`, `redis:7`, `fleetdm/fleet:v4.58.0`, `alpine:3.20`, `ubuntu:22.04`, and the osquery apt packages

```bash
make up
make bootstrap
make export
```

`make up` generates the lab certificate when it is missing, builds the osquery image, and starts the stack. The agent waits until bootstrap writes `secrets/enroll_secret`.

`make bootstrap` waits for `GET /healthz` over HTTPS, creates the lab admin, stores the enroll secret, and applies `fleet/queries.yml`, `fleet/policies.yml`, and `fleet/labels.yml`. The scripts trust `secrets/fleet.crt` unless `FLEET_CA_CERT` points at another file. Set `FLEET_INSECURE_TLS=1` only when certificate checks must be skipped.

Default lab credentials live in `scripts/bootstrap.py` and can be overridden with `FLEET_ADMIN_EMAIL`, `FLEET_ADMIN_PASSWORD`, and `FLEET_ORG_NAME`.

Open the Fleet UI at `https://127.0.0.1:8080` after bootstrap. The browser will warn about the self-signed certificate.

```bash
make apply
make down
```

## Tests

```bash
python3 -m pip install -r requirements-dev.txt
python3 -m pip install -e .
python3 -m pytest -v
docker compose config -q
```

Unit tests cover Fleet spec shape, compose structure, inventory export, SQL table extraction, platform checks, SARIF output, CLI exit codes, and live `osqueryi` execution when the binary is installed.

A full lab cycle is:

```bash
make smoke
```

`scripts/smoke.sh` generates the certificate, starts Compose, waits for Fleet, bootstraps, waits for one enrolled host, exports inventory, and tears the stack down.

Export can also run against recorded API payloads:

```bash
python3 scripts/export_inventory.py --mock-dir tests/fixtures/mock --output-dir /tmp/fleet-lab-export
```

Mock mode is only for unit testing. Live export talks to the Fleet API.

## Known limits

The table catalog is a curated subset of the published osquery schema. Tables missing from the catalog can be added with `--schema`. The SQL extractor covers the `FROM` and `JOIN` forms used by Fleet packs, including aliases, CTEs, and subqueries.

Live execution uses the local `osqueryi` binary and only runs queries whose declared platforms include Linux. macOS and Windows queries are checked against the catalog and are not executed on a Linux runner. Runtime numbers depend on the machine that runs CI. Container namespaces also change process and socket results in the lab compared with a production VM.

Fleet in the lab listens with TLS on port 8080 using a self-signed certificate. osquery enrolls with `--tls_server_certs=/secrets/fleet.crt` and `--tls_hostname=fleet:8080`. `--allow_unsafe` remains enabled because the agent runs in a container. A shared deployment should use a certificate from a trusted CA, keep enroll secrets off world-readable paths, and review osquery flags for the target platform.

The stack enrolls one Linux container. It does not cover Windows, macOS, MDM, or SSO. Label membership depends on Fleet detail updates after enrollment. Export immediately after first check-in can show a host before every label is attached. Hostname matching in the ownership map still assigns owner metadata for `lab-osquery-agent`.

MySQL data lives in a Compose volume. `make down` deletes that volume. The enroll secret is written to `secrets/enroll_secret`. The TLS key, certificate, and enroll secret are ignored by git.

Policy `root_ssh_disabled` passes when `sshd` is absent. That matches this lab image. A host that runs SSH needs a different query if the goal is to confirm `PermitRootLogin no`.

CI evidence for a given run belongs in `docs/EVIDENCE.md`.

## Roadmap

- Import the full published osquery schema, including evented tables.
- Check selected columns against the table schema.
- Run darwin and windows queries when a matching `osqueryi` is available.
- Upload SARIF to GitHub code scanning from the composite action.
- Add a pack layout mode for nested Fleet GitOps directories.
