.PHONY: up bootstrap apply export test down smoke

PYTHON ?= python3
COMPOSE ?= docker compose

up:
	mkdir -p secrets output
	@if [ ! -s secrets/fleet.crt ] || [ ! -s secrets/fleet.key ]; then \
		openssl req -x509 -newkey rsa:2048 -sha256 -days 365 -nodes \
			-keyout secrets/fleet.key \
			-out secrets/fleet.crt \
			-subj "/CN=fleet" \
			-addext "subjectAltName=DNS:fleet,DNS:localhost,IP:127.0.0.1" \
			-addext "basicConstraints=CA:TRUE" \
			-addext "keyUsage=digitalSignature,keyEncipherment,keyCertSign"; \
		chmod 0644 secrets/fleet.crt secrets/fleet.key; \
	fi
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
