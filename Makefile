PLUGIN   := vault-plugin-secrets-konnect
# Vault and OpenBao reject a plugin whose version is not semver, so never use a
# bare commit hash: tagged builds get the tag (v1.2.3, or v1.2.3-4-gabc1234 past
# it); untagged builds get v0.0.0-dev+<sha>.
VERSION  ?= $(shell git describe --tags --match 'v[0-9]*' --dirty 2>/dev/null || echo "v0.0.0-dev+$$(git rev-parse --short HEAD 2>/dev/null || echo local)")
LDFLAGS  := -s -w -X github.com/benjamin-lykins/vault-plugin-secrets-konnect.Version=$(VERSION)
GOOS     ?= $(shell go env GOOS)
GOARCH   ?= $(shell go env GOARCH)
SERVER   ?= bao
GOVULNCHECK_VERSION ?= v1.11.0

.PHONY: build test testacc fmt lint vuln dev-bao dev-vault dev-bootstrap dev-down sha256 clean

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

# Scans with go.mod's toolchain, the one releases are built with. A newer local
# Go would hide vulnerabilities in the standard library that releases ship.
vuln:
	GOTOOLCHAIN=$$(awk '$$1 == "toolchain" {print $$2}' go.mod) go run golang.org/x/vuln/cmd/govulncheck@$(GOVULNCHECK_VERSION) ./...

dev-bao:
	scripts/dev.sh bao

dev-vault:
	scripts/dev.sh vault

# Long-running dev server (SERVER=bao|vault) wired to real Konnect, with a
# read-only role. KONNECT_TOKEN must be an Org Admin's kpat_ or spat_.
dev-bootstrap:
	scripts/bootstrap.sh up $(SERVER)

# Revokes leases, deletes the bootstrap admin account (needs KONNECT_TOKEN), stops the server.
dev-down:
	scripts/bootstrap.sh down $(SERVER)

sha256: build
	@shasum -a 256 bin/$(PLUGIN) | cut -d' ' -f1

clean:
	rm -rf bin
