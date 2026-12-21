BINARY ?= oci-iam-audit

.PHONY: build test

build:
	go build -o $(BINARY) ./cmd/oci-iam-audit

test:
	go vet ./...
	go test -race ./...
