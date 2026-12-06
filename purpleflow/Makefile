# PurpleFlow - Makefile (1 clic para levantar el SOAR)
.PHONY: up down test lint build clean shell logs

COMPOSE ?= docker compose

.env:
	cp .env.example .env

up: .env
	$(COMPOSE) up -d

down:
	$(COMPOSE) down

restart: down up

test:
	pytest

lint:
	flake8 src tests dashboard.py

build:
	$(COMPOSE) build

logs:
	$(COMPOSE) logs -f --tail=50

shell:
	$(COMPOSE) run --rm api sh

clean: down
	docker compose down -v 2>/dev/null || true
	rm -rf .env __pycache__ src/__pycache__ tests/__pycache__ *.pyc .pytest_cache
