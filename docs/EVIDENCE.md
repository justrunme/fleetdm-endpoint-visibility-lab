# Evidence

Pending CI verification run.

This file is a template for command output from the lint/unit job and the live smoke job. Populate it after CI finishes with the recorded logs.

## Environment

- Date:
- Git revision:
- Runner:
- Fleet image:
- Compose project:

## Unit tests

Command:

```bash
python -m pytest tests/ -q
docker compose config -q
```

Output:

```
Pending CI verification run.
```

## Live smoke test

Command:

```bash
bash scripts/smoke.sh
```

Output:

```
Pending CI verification run.
```

## Inventory summary

Record the counts printed from `output/inventory.json`.

- Hosts:
- Policies:
- Queries:

## Artifacts

- `output/inventory.json`
- `output/inventory.md`

## Notes

Pending CI verification run.
