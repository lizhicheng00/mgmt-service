GO ?= go

.PHONY: build test vet check migrate run

build:
	$(GO) build ./cmd/...

test:
	$(GO) test ./...

vet:
	$(GO) vet ./...

check: test vet build

migrate:
	$(GO) run ./cmd/migrate

run:
	$(GO) run ./cmd/mgmt-service
