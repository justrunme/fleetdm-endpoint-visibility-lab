# FleetDM endpoint visibility lab

This repository runs a local FleetDM control plane with MySQL, Redis, and one enrolled osquery agent. It applies inventory queries, posture policies, and host labels, then exports a host inventory joined to an ownership map.

The lab is meant for repeatable endpoint visibility work on a single machine. It uses HTTP between Fleet and osquery so enrollment stays simple. TLS hardening notes are in the known limits section.

## Architecture

```mermaid
flowchart LR
  Operator[Lab operator] --> Fleet[FleetDM]
  Fleet --> MySQL[(MySQL 8.0)]
  Fleet --> Redis[(Redis 7)]
  Agent[osquery agent] --> Fleet
  Bootstrap[bootstrap.py] --> Fleet
  Bootstrap --> Secret[secrets/enroll_secret]
  Secret --> Agent
  Export[export_inventory.py] --> Fleet
  Export --> Map[fleet/ownership-map.yaml]
  Export --> Output[output/inventory.json]
```

Fleet stores host state in MySQL and uses Redis for live query coordination. The osquery container waits for the enroll secret, then checks in over the Docker network. The export step joins Fleet host records with `fleet/ownership-map.yaml` so each endpoint carries the same owner team, service tier, cluster domain, and escalation channel used for cluster ownership.

## Prerequisites

- Docker Engine with Compose v2
- Python 3.10 or newer
- Network access to pull `mysql:8.0`, `redis:7`, `fleetdm/fleet:v4.58.0`, `ubuntu:22.04`, and the osquery apt packages

Install Python test dependencies with `python3 -m pip install -r requirements-dev.txt`.

## Quickstart

```bash
make up
make bootstrap
make export
```

`make up` builds the osquery image and starts MySQL, Redis, Fleet schema migration, Fleet, and the agent. The agent waits until bootstrap writes `secrets/enroll_secret`.

`make bootstrap` waits for `GET /healthz`, creates the initial lab admin from environment defaults, logs in, stores the enroll secret, and applies `fleet/queries.yml`, `fleet/policies.yml`, and `fleet/labels.yml`.

Default lab credentials live in `scripts/bootstrap.py` and can be overridden with `FLEET_ADMIN_EMAIL`, `FLEET_ADMIN_PASSWORD`, and `FLEET_ORG_NAME`.

Open the Fleet UI at `http://127.0.0.1:8080` after bootstrap.

Reapply specs without repeating setup:

```bash
make apply
```

Stop the lab and remove volumes:

```bash
make down
```

## How to verify

Run the unit tests and compose validation:

```bash
make test
docker compose config -q
```

After bootstrap, wait for the agent to appear, then export inventory:

```bash
make export
```

Check `output/inventory.json` and `output/inventory.md`. The JSON file includes host count, policy count, query count, and ownership fields joined from the map.

A full local cycle is:

```bash
make smoke
```

`scripts/smoke.sh` starts Compose, bootstraps Fleet, waits up to 90 seconds for at least one enrolled host, exports inventory, asserts host count >= 1 and policy count >= 1, then tears the stack down.

Unit tests cover YAML spec shape, compose structure, and export join logic. Export can run against recorded API payloads:

```bash
python3 scripts/export_inventory.py --mock-dir tests/fixtures/mock --output-dir /tmp/fleet-lab-export
```

Mock mode is only for unit testing. Live export talks to the Fleet API.

## Known limits

Fleet listens with `FLEET_SERVER_TLS=false`, and osquery enrolls with `--insecure` and `--allow_unsafe`. The UI and REST API stay on HTTP at port 8080. osquery still uses its TLS plugin for enrollment, config, logging, and distributed queries. `--insecure` skips certificate checks for this lab. A shared or production deployment should terminate TLS on Fleet or a reverse proxy, distribute a trusted CA to agents, drop `--insecure`, and keep enroll secrets off world-readable paths.

The stack enrolls one Linux container. It does not cover Windows, macOS, MDM, or SSO. Container process and socket tables reflect the container namespace and the host kernel, so some posture results will differ from a production VM.

Label membership depends on Fleet detail updates after enrollment. Export immediately after first check-in can show a host before every label is attached. Hostname matching in the ownership map still assigns owner metadata for `lab-osquery-agent`.

MySQL data lives in a Compose volume. `make down` deletes that volume. The enroll secret is written to `secrets/enroll_secret` and is ignored by git.

Policy `root_ssh_disabled` passes when `sshd` is absent. That matches this lab image. A host that runs SSH needs a different query if the goal is to confirm `PermitRootLogin no`.

CI evidence for a given run belongs in `docs/EVIDENCE.md`.
