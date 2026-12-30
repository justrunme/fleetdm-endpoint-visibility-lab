.PHONY: up bootstrap apply export test down smoke

PYTHON ?= python3
COMPOSE ?= docker compose

up:
	mkdir -p secrets output
	$(COMPOSE) up -d --build

bootstrap:
	$(PYTHON) scripts/bootstrap.py

apply:
	$(PYTHON) scripts/bootstrap.py --apply-only

export:
	$(PYTHON) scripts/export_inventory.py

test:
	$(PYTHON) -m pytest tests/ -q

down:
	$(COMPOSE) down -v --remove-orphans

smoke:
	bash scripts/smoke.sh
