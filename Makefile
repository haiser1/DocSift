COMPOSE ?= docker compose

.PHONY: dev down logs migrate test lint fmt gateway-lint gateway-test worker-test

help:
	@echo "Usage: make [target]"
	@echo "Targets:"
	@echo "  dev        - Start the development environment"
	@echo "  down       - Stop the development environment"
	@echo "  logs       - View logs"
	@echo "  migrate    - Run database migrations"
	@echo "  test       - Run tests"
	@echo "  lint       - Run linters"
	@echo "  fmt        - Format code"
	@echo "  gateway-lint - Run gateway linter"
	@echo "  gateway-test - Run gateway tests"
	@echo "  worker-test  - Run worker tests"
	@echo "  help       - Show this help message"

dev:
	$(COMPOSE) up --build

down:
	$(COMPOSE) down

logs:
	$(COMPOSE) logs -f --tail=100

migrate:
	@for f in db/migrations/*.sql; do \
		echo "Applying $$f"; \
		$(COMPOSE) exec -T postgres psql -U docsift -d docsift -v ON_ERROR_STOP=1 < "$$f" || exit 1; \
	done

gateway-lint:
	cd apps/gateway && test -z "$$(gofmt -l .)" && go vet ./...

gateway-test:
	cd apps/gateway && go test ./...

worker-test:
	cd apps/worker && uv run --extra dev pytest -q

lint: gateway-lint

test: gateway-test worker-test

fmt:
	cd apps/gateway && gofmt -w .
