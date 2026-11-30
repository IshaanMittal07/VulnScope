.PHONY: help zap-key up lab lab-reset-dvwa down logs migrate reset-db revision psql seed test lint format

# Load POSTGRES_* from .env so host-side commands can reach the compose database.
-include .env
export

BACKEND := cd backend &&
LAB := docker compose -f docker-compose.yml -f docker-compose.lab.yml
HOST_DB := postgresql+psycopg://$(POSTGRES_USER):$(POSTGRES_PASSWORD)@localhost:5432

help: ## List targets
	@grep -hE '^[a-z-]+:.*## ' $(firstword $(MAKEFILE_LIST)) | awk -F ':.*## ' '{printf "  %-15s %s\n", $$1, $$2}'

.env:
	cp .env.example .env

zap-key: .env
	@python3 scripts/ensure_zap_key.py

up: zap-key ## Build and start the stack, and wait until it is healthy
	@docker compose up -d --build --wait || { \
		echo; echo "The stack did not become healthy. See the error with: docker compose logs api"; \
		echo "If it says 'password authentication failed', run: make reset-db"; exit 1; }

lab: zap-key ## Start the stack plus the lab targets (Juice Shop, DVWA) on an internal network
	@$(LAB) up -d --build --wait || { \
		echo; echo "The stack did not become healthy. See the error with: docker compose logs api"; \
		echo "If it says 'password authentication failed', run: make reset-db"; exit 1; }
	@# DVWA's in-memory database is empty after it starts; set it up from inside the lab network.
	@$(LAB) exec -T worker python - < scripts/lab/init_dvwa.py

lab-reset-dvwa: ## Wipe DVWA's database and recreate it (the lab must be running)
	@$(LAB) exec -T worker python - --reset < scripts/lab/init_dvwa.py

down: ## Stop the stack (and the lab targets, if running)
	$(LAB) down

logs: ## Follow service logs
	docker compose logs -f

migrate: ## Apply database migrations (the api container also does this on start)
	docker compose exec api alembic upgrade head

reset-db: .env ## DELETE the dev database and recreate it (fixes a password mismatch)
	@echo "Postgres only reads POSTGRES_* from .env when its volume is first created."
	@printf 'This permanently deletes ALL data in the dev database. Type "yes" to continue: '
	@read answer && [ "$$answer" = yes ] || (echo "Aborted." && exit 1)
	docker compose down -v
	docker compose up -d --build --wait

psql: ## Open a psql shell on the dev database
	docker compose exec db psql -U $(POSTGRES_USER) -d $(POSTGRES_DB)

seed: ## Insert sample Juice Shop data into the dev database (re-runnable)
	docker compose exec api python -m app.dev_seed

revision: ## Autogenerate a migration: make revision m="add foo"
	@test -n "$(m)" || (echo 'usage: make revision m="message"' && exit 1)
	@# @-prefixed so the DB password in the URL isn't echoed.
	@$(BACKEND) DATABASE_URL=$(HOST_DB)/$(POSTGRES_DB) uv run alembic revision --autogenerate -m "$(m)"

test: .env ## Run backend tests (starts the db container if needed)
	docker compose up -d --wait db
	@echo "pytest against database $(POSTGRES_DB)_test"
	@$(BACKEND) TEST_DATABASE_URL=$(HOST_DB)/$(POSTGRES_DB)_test uv run pytest

lint: ## Ruff lint + format check, mypy
	$(BACKEND) uv run ruff check . ../sandbox ../scripts
	$(BACKEND) uv run ruff format --check . ../sandbox ../scripts
	$(BACKEND) uv run mypy app tests alembic

format: ## Auto-fix lint issues and format
	$(BACKEND) uv run ruff check --fix . ../sandbox ../scripts
	$(BACKEND) uv run ruff format . ../sandbox ../scripts
