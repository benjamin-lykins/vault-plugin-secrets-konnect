PLUGIN   := vault-plugin-secrets-konnect
# Vault and OpenBao reject a plugin whose version is not semver, so never use a
# bare commit hash: tagged builds get the tag (v1.2.3, or v1.2.3-4-gabc1234 past
# it); untagged builds get v0.0.0-dev+<sha>.
VERSION  ?= $(shell git describe --tags --match 'v[0-9]*' --dirty 2>/dev/null || echo "v0.0.0-dev+$$(git rev-parse --short HEAD 2>/dev/null || echo local)")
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
