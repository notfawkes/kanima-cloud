.PHONY: build run migrate keygen fmt vet test test-integration docker-up docker-down

APP_BIN := bin/kanima-api
MIGRATE_BIN := bin/kanima-migrate
KEYGEN_BIN := bin/kanima-keygen

build:
	@mkdir -p bin
	go build -o $(APP_BIN) ./cmd/api
	go build -o $(MIGRATE_BIN) ./cmd/migrate
	go build -o $(KEYGEN_BIN) ./cmd/keygen

run:
	go run ./cmd/api

migrate:
	go run ./cmd/migrate

keygen:
	go run ./cmd/keygen

fmt:
	gofmt -w .

vet:
	go vet ./...

test:
	go test -race -count=1 ./...

test-integration:
	@if [ -z "$$TEST_DATABASE_URL" ]; then \
		echo "TEST_DATABASE_URL must be set to run PostgreSQL integration tests"; \
		exit 1; \
	fi
	TEST_DATABASE_URL="$$TEST_DATABASE_URL" go test -race -count=1 -v ./...

docker-up:
	docker compose up --build

docker-down:
	docker compose down
