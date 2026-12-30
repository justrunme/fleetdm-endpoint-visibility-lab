# osquery-ci 0.2.0

`osquery-ci` checks Fleet query, policy, and label YAML before those specs reach a fleet. Version 0.2.0 loads a pinned osquery 5.14.1 table catalog, accepts FleetDM v1 documents and Fleet GitOps files, and runs compatible queries through the local `osqueryi` binary on Linux, macOS, and Windows. The same repository still contains the Docker Compose FleetDM and osquery lab as an integration example.

## Why

Broken SQL, tables that do not exist on the target platform, and slow queries usually show up after a pack is already applied. A query that selects from `launchd` on Linux hosts fails at schedule time. A typo in a table name fails the same way. Wall-clock cost stays hidden until many hosts run the query together. Checking the YAML and the SQL in CI catches those failures while the change is still a pull request.

## Quickstart

Python 3.10 or newer is required.

```bash
python3 -m pip install -e .
osquery-ci --paths fleet --no-exec
osquery-ci --paths fleet,fleet/gitops-example,fleet/platform-examples
```

The second command runs live `osqueryi` checks when the binary is installed for the current operating system.

## GitHub Action

The composite action in this repository installs osquery on Linux, macOS, or Windows when needed, installs `osquery-ci`, and can upload SARIF:

```yaml
- uses: justrunme/fleetdm-endpoint-visibility-lab@v0.2.0
  with:
    paths: fleet
    max-ms: "500"
    fail-on: error
    sarif-output: osquery-ci.sarif
    install-osquery: "true"
    oss-only: "true"
    upload-sarif: "true"
```

`upload-sarif` defaults to `false`. Set it to `true` to call `github/codeql-action/upload-sarif@v3`. Action outputs are `findings-count`, `sarif-file`, and `specs-checked`.

## CLI

```bash
osquery-ci --paths fleet --format table
osquery-ci --paths fleet/gitops-example --format json --output osquery-ci.json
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

Live execution auto-detects the current OS as `linux`, `darwin`, or `windows`. Queries whose declared platforms and referenced tables include that OS run as `osqueryi --json`. SQL or runtime failures become `OSQUERY_EXEC_ERROR`. Queries slower than `--max-ms` become `SLOW_QUERY` warnings. Queries for another OS are skipped at execution time and still checked against the catalog.

## Spec formats

`osquery-ci` reads two Fleet layouts.

FleetDM v1 multi-document YAML uses `apiVersion: v1` and `kind: query`, `policy`, or `label`. The lab files in `fleet/queries.yml`, `fleet/policies.yml`, and `fleet/labels.yml` use this layout.

Fleet GitOps files use top-level `queries:`, `policies:`, and `labels:` lists. Entries can include a relative `path:` to another YAML file. Examples:

- `fleet/gitops-example/default.yml`
- `fleet/gitops-example/teams/workstations.yml`
- `fleet/platform-examples/macos.yml` with `platform: darwin` and `launchd` / `os_version`
- `fleet/platform-examples/windows.yml` with `platform: windows` and `services` / `os_version`

## Checks

`osquery-ci` reports these rules:

- `YAML_SCHEMA_INVALID` for missing required fields, duplicate names, empty or non-SELECT SQL, negative intervals, missing GitOps includes, and `critical: true` when `--oss-only` is set.
- `UNKNOWN_TABLE` when SQL `FROM` or `JOIN` clauses reference a table that is not in the catalog. The extractor handles aliases, CTEs, subqueries, and comments.
- `PLATFORM_MISMATCH` when a referenced table does not support every platform in `platform`. An empty platform value means Linux, macOS, and Windows.
- `OSQUERY_EXEC_ERROR` when live `osqueryi` execution fails.
- `SLOW_QUERY` when measured runtime exceeds `--max-ms`.

SARIF output uses version 2.1.0. Each finding includes `artifactLocation.uri` and `region.startLine` so GitHub Code Scanning can annotate the source file.

## Schema

`src/osquery_ci/osquery_tables.json` is generated from the osquery 5.14.1 table specs. The catalog records `osquery_version`, `source`, `table_count`, and per-table platforms for Linux, macOS, and Windows.

Regenerate it from a local specs checkout or by downloading the pinned tag:

```bash
python3 scripts/sync_osquery_schema.py
python3 scripts/sync_osquery_schema.py --specs-dir /path/to/osquery/specs --no-download
```

Pass `--schema` to load a different JSON file.

## Architecture

```mermaid
flowchart LR
  V1[Fleet v1 YAML] --> Parser[parser]
  GitOps[Fleet GitOps YAML] --> Parser
  Parser --> Checker[osquery-ci]
  Catalog[osquery 5.14.1 catalog] --> Checker
  Binary[osqueryi on linux darwin windows] --> Checker
  Checker --> TableOut[table report]
  Checker --> JsonOut[JSON report]
  Checker --> SarifOut[SARIF report]
  V1 --> Bootstrap[bootstrap.py]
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

`osquery-ci` reads the same YAML that `scripts/bootstrap.py` applies to Fleet. The Compose lab enrolls one Linux osquery agent, applies the v1 specs, and exports inventory joined with `fleet/ownership-map.yaml`.

## Cross-platform CI

GitHub Actions runs `osquery-ci` on `ubuntu-latest`, `macos-latest`, and `windows-latest`. Each job installs osquery for that OS and executes queries that match the runner:

- Linux runners execute Linux lab queries from `fleet/`.
- macOS runners execute `fleet/platform-examples/macos.yml`, including `launchd` and `os_version`.
- Windows runners execute `fleet/platform-examples/windows.yml`, including `services` and `os_version`.

GitOps examples include queries that run on every supported OS.

## Integration lab

The Compose stack runs FleetDM v4.58.0 with MySQL, Redis, and one enrolled osquery agent. Fleet serves HTTPS with a local self-signed certificate generated into `secrets/fleet.crt` and `secrets/fleet.key`.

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
python3 -m pip install -e ".[dev]"
ruff check src/ tests/
mypy src/
pytest -v
python3 -m build
```

Unit tests cover Fleet spec shape, compose structure, inventory export, the `.table` DSL parser, schema integrity, GitOps includes, SQL table extraction, platform checks, SARIF output, CLI exit codes, and live `osqueryi` execution when the binary is installed.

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

The catalog is pinned to osquery 5.14.1. Tables added in later osquery releases need a regenerated catalog or a custom `--schema` file. The SQL extractor covers the `FROM` and `JOIN` forms used by Fleet packs, including aliases, CTEs, and subqueries. Column names are recorded when the sync script parses `.table` files, and the validator does not yet check selected columns.

Evented tables can be referenced in SQL. A plain `osqueryi --json` run often returns no rows for those tables unless eventing is configured. Runtime numbers depend on the machine that runs CI. GitHub-hosted runners also differ from production laptops and servers, so process, service, and launchd results are environment-specific.

Fleet in the lab listens with TLS on port 8080 using a self-signed certificate. osquery enrolls with `--tls_server_certs=/secrets/fleet.crt` and `--tls_hostname=fleet:8080`. `--allow_unsafe` remains enabled because the agent runs in a container. A shared deployment should use a certificate from a trusted CA, keep enroll secrets off world-readable paths, and review osquery flags for the target platform.

The Compose stack enrolls one Linux container. It does not cover Windows, macOS agents, MDM, or SSO. Label membership depends on Fleet detail updates after enrollment. Export immediately after first check-in can show a host before every label is attached. Hostname matching in the ownership map still assigns owner metadata for `lab-osquery-agent`.

MySQL data lives in a Compose volume. `make down` deletes that volume. The enroll secret is written to `secrets/enroll_secret`. The TLS key, certificate, and enroll secret are ignored by git.

Policy `root_ssh_disabled` passes when `sshd` is absent. That matches this lab image. A host that runs SSH needs a different query if the goal is to confirm `PermitRootLogin no`.

CI evidence for a given run belongs in `docs/EVIDENCE.md`.

## Roadmap

- Check selected columns against the table schema.
- Support additional pinned osquery versions in the catalog sync script.
- Add MDM and SSO coverage to the Compose lab.
