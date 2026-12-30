.PHONY: install lint format typecheck test eval migrate up down logs ci

install:
	uv sync --extra dev

lint:
	uv run ruff check src tests
	uv run ruff format --check src tests

format:
	uv run ruff check --fix src tests
	uv run ruff format src tests

typecheck:
	uv run mypy src

test:
	uv run pytest -v

eval:
	uv run shadow-mcp-eval

migrate:
	uv run alembic upgrade head

up:
	docker compose up --build -d

down:
	docker compose down -v

logs:
	docker compose logs -f app mock-mcp

ci: lint typecheck test eval
