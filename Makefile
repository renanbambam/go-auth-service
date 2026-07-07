.PHONY: build test run docker-up docker-down migrate

build:
	go build -o bin/server ./cmd/server

test:
	go test ./...

run:
	go run ./cmd/server

docker-up:
	docker compose -f docker/docker-compose.yml up -d

docker-down:
	docker compose -f docker/docker-compose.yml down

migrate:
	psql $(DATABASE_URL) -f internal/adapter/postgres/migrations/001_create_users.sql
