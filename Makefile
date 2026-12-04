# SafeLink PH — developer tasks
# Windows users: run these through Git Bash / WSL, or use the PowerShell
# equivalents in the README.

.PHONY: help up down logs build test lint migrate seed promote smoke sync clean

help:
	@echo "up        - build and start the full stack (api + postgres + redis)"
	@echo "down      - stop the stack"
	@echo "logs      - tail api logs"
	@echo "build     - rebuild the api image"
	@echo "test      - run the backend test suite"
	@echo "lint      - ruff check"
	@echo "migrate   - apply alembic migrations"
	@echo "seed      - reconcile the PH allowlist"
	@echo "promote   - promote confirmed community reports into the blocklist"
	@echo "smoke     - run the end-to-end smoke script against the local DB"
	@echo "sync      - regenerate the Dart intel file from shared/ph_intel.json"

up:
	docker compose up --build -d
	@echo "API: http://localhost:8000/docs"

down:
	docker compose down

logs:
	docker compose logs -f api

build:
	docker compose build api

test:
	cd backend && python -m pytest tests -q

lint:
	cd backend && ruff check app tests

migrate:
	cd backend && alembic upgrade head

seed:
	cd backend && python -m app.seed.load

promote:
	cd backend && python -m app.seed.promote --min-reporters 3

smoke:
	cd backend && python smoke_test.py

sync:
	python scripts/sync_intel.py

clean:
	docker compose down -v
