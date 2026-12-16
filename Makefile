PLUGIN   := vault-plugin-secrets-konnect
VERSION  ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo v0.0.0-dev)
LDFLAGS  := -s -w -X github.com/benjamin-lykins/vault-plugin-secrets-konnect.Version=$(VERSION)
GOOS     ?= $(shell go env GOOS)
GOARCH   ?= $(shell go env GOARCH)

.PHONY: build test testacc fmt lint dev-bao dev-vault sha256 clean

build:
	CGO_ENABLED=0 GOOS=$(GOOS) GOARCH=$(GOARCH) go build -trimpath -ldflags '$(LDFLAGS)' -o bin/$(PLUGIN) ./cmd/$(PLUGIN)

test:
	go test -race ./...

# Runs against real Konnect: KONNECT_TOKEN must be able to create system accounts.
testacc:
	KONNECT_ACC=1 go test -run TestAcc -v -count=1 ./...

fmt:
	gofmt -w .

lint:
	go vet ./...
	@test -z "$$(gofmt -l .)" || (echo "gofmt needed:"; gofmt -l .; exit 1)

dev-bao:
	scripts/dev.sh bao

dev-vault:
	scripts/dev.sh vault

sha256: build
	@shasum -a 256 bin/$(PLUGIN) | cut -d' ' -f1

clean:
	rm -rf bin
