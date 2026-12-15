# Convenience targets. Everything runs offline against the fictional "Grey Holdings" engagement.
# Without make: use the `docker compose` commands shown in each target.

COMPOSE ?= docker compose
UI_PORT ?= $(or $(JACKAL_UI_PORT),8088)

.PHONY: demo up seed down reset logs test lint mirage-regress verify-receipt

demo:  ## Build, boot API + UI, and load the seeded engagement
	$(COMPOSE) --profile demo up --build -d
	@echo "Jackal is up: http://localhost:$(UI_PORT)  (lead@jackal.local / jackal-demo)"

up:  ## Boot API + UI without seeding
	$(COMPOSE) up --build -d

seed:  ## (Re)load the fictional engagement; idempotent
	$(COMPOSE) run --rm seed

down:  ## Stop containers, keep data
	$(COMPOSE) --profile demo down

reset:  ## Stop and drop the demo database volume for a fresh start
	$(COMPOSE) --profile demo down --volumes

logs:
	$(COMPOSE) logs -f backend frontend

test:  ## Backend tests + frontend type-check/build
	cd backend && pytest
	cd frontend && npm run build

mirage-regress:  ## Re-run every Mirage probe offline; fail if a held guardrail now bypasses
	python scripts/mirage_regress.py --strict

verify-receipt:  ## Verify a sealed audit receipt or commission seal offline: make verify-receipt FILE=receipt.json
	python scripts/verify_receipt.py $(FILE) $(if $(KEY),--public-key $(KEY))

lint:
	cd backend && ruff check . && black --check . && mypy app
