# Convenience targets. Everything runs offline against the fictional "Grey Holdings" engagement.
# Without make: use the `docker compose` commands shown in each target.

COMPOSE ?= docker compose
UI_PORT ?= $(or $(JACKAL_UI_PORT),8088)

.PHONY: demo demo-postgres up seed down reset logs test test-postgres e2e lint mirage-regress verify-receipt test-fire readiness detection-pack openapi chart-check sentinel

demo:  ## Build, boot API + UI, and load the seeded engagement
	$(COMPOSE) --profile demo up --build -d
	@echo "Jackal is up: http://localhost:$(UI_PORT)  (lead@jackal.local / jackal-demo)"

demo-postgres:  ## The demo on PostgreSQL instead of SQLite (the shape of a real deployment)
	$(COMPOSE) -f docker-compose.yml -f docker-compose.postgres.yml --profile demo up --build -d
	@echo "Jackal is up on PostgreSQL: http://localhost:$(UI_PORT)  (lead@jackal.local / jackal-demo)"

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

e2e:  ## Browser end-to-end tests: the real UI and API on a fresh seeded database (Chromium)
	cd frontend && npm run e2e

# Needs a PostgreSQL server; CI provides one. Two databases: one for the suite, one that the
# migration tests build from empty and tear down again.
PG_URL ?= postgresql+psycopg://jackal:jackal@127.0.0.1:5432
test-postgres:  ## Backend tests + migration checks against PostgreSQL: make test-postgres PG_URL=...
	cd backend && JACKAL_TEST_DATABASE_URL=$(PG_URL)/jackal_test \
		JACKAL_TEST_MIGRATION_DATABASE_URL=$(PG_URL)/jackal_migrate pytest

mirage-regress:  ## Re-run every Mirage probe offline; fail if a held guardrail now bypasses
	python scripts/mirage_regress.py --strict

test-fire:  ## Run the identity detections on your own exports: make test-fire FILES="signins.json audits.json"
	python scripts/test_fire.py $(FILES) $(ARGS)

readiness:  ## CI gate on the bundled sample exports: samples in sync, every detection ready
	python scripts/make_testfire_samples.py > /dev/null
	git diff --exit-code -- fixtures/testfire
	python scripts/test_fire.py fixtures/testfire/graph_signins.json \
		fixtures/testfire/graph_directory_audits.json fixtures/testfire/graph_risk_detections.json \
		--hosting-asns 65001 --fail-on degraded --markdown $${GITHUB_STEP_SUMMARY:-/dev/null} > /dev/null
	@echo "readiness: sample exports in sync; every identity detection ready on the full export"

detection-pack:  ## Export every detection as detection-as-code: make detection-pack OUT=out/detections
	python scripts/export_sigma.py $(or $(OUT),out/detections)

verify-receipt:  ## Verify a sealed audit receipt or commission seal offline: make verify-receipt FILE=receipt.json
	python scripts/verify_receipt.py $(FILE) $(if $(KEY),--public-key $(KEY))

lint:
	cd backend && ruff check . && black --check . && mypy app

openapi:  ## Regenerate the API contract (docs/openapi.json) after an intended API change
	python scripts/export_openapi.py

sentinel:  ## Regenerate the Microsoft Sentinel rules in deploy/sentinel/ after changing a detection
	python scripts/export_sentinel.py

chart-check:  ## Lint the Helm chart and validate every rendered manifest (needs helm, kubeconform)
	helm lint deploy/helm/jackal --strict --set disposal.enabled=true --set disposal.actorEmail=lead@example.com
	helm template ci deploy/helm/jackal --set disposal.enabled=true --set disposal.actorEmail=lead@example.com \
		--set ingress.enabled=true --set metrics.serviceMonitor.enabled=true \
		--set readiness.enabled=true --set readiness.workspaceId=00000000-0000-0000-0000-000000000000 \
		--set readiness.engagementId=1 --set readiness.existingSecret=jackal-readiness \
		| kubeconform -strict -summary -skip ServiceMonitor
