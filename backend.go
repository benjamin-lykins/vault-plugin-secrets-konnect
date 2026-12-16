// Package konnectsecrets is a Vault and OpenBao secrets engine that vends Kong
// Konnect system account access tokens. Each lease is backed by its own
// short-lived system account, which is deleted when the lease is revoked.
package konnectsecrets

import (
	"context"
	"errors"
	"strings"
	"sync"
	"time"

	"github.com/hashicorp/vault/sdk/framework"
	"github.com/hashicorp/vault/sdk/logical"

	"github.com/benjamin-lykins/vault-plugin-secrets-konnect/internal/konnect"
)

const backendHelp = `
The Konnect secrets engine issues Kong Konnect system account access tokens
(SPATs). Each credential is a new system account with the role's role and team
assignments; revoking the lease deletes the account.

Configure the engine with an admin token at "config", define roles at
"roles/<name>", and read credentials from "creds/<name>".
`

// Version is set at build time with -ldflags.
var Version = "v0.0.0-dev"

// ClientFactory builds a Konnect API client from the stored config.
type ClientFactory func(cfg *konnectConfig) (konnect.API, error)

func defaultClientFactory(cfg *konnectConfig) (konnect.API, error) {
	return konnect.New(konnect.Config{BaseURL: cfg.BaseURL, Token: cfg.Token})
}

type backend struct {
	*framework.Backend

	lock      sync.RWMutex
	client    konnect.API
	newClient ClientFactory
}

// Factory is the logical.Factory for the plugin.
func Factory(ctx context.Context, conf *logical.BackendConfig) (logical.Backend, error) {
	b := newBackend(defaultClientFactory)
	if err := b.Setup(ctx, conf); err != nil {
		return nil, err
	}
	return b, nil
}

func newBackend(factory ClientFactory) *backend {
	b := &backend{newClient: factory}
	b.Backend = &framework.Backend{
		Help:        strings.TrimSpace(backendHelp),
		BackendType: logical.TypeLogical,
		PathsSpecial: &logical.Paths{
			SealWrapStorage: []string{configStoragePath},
		},
		Paths: framework.PathAppend(
			[]*framework.Path{pathConfig(b), pathConfigRotateRoot(b)},
			pathRoles(b),
			[]*framework.Path{pathCreds(b)},
		),
		Secrets:           []*framework.Secret{secretSystemAccount(b)},
		WALRollback:       b.walRollback,
		WALRollbackMinAge: walRollbackMinAge,
		Invalidate:        b.invalidate,
		RunningVersion:    Version,
	}
	return b
}

func (b *backend) invalidate(_ context.Context, key string) {
	if key == configStoragePath {
		b.reset()
	}
}

func (b *backend) reset() {
	b.lock.Lock()
	defer b.lock.Unlock()
	b.client = nil
}

var errNotConfigured = errors.New("konnect secrets engine is not configured; write to the config path first")

// getClient returns the cached client, building it from storage if needed.
func (b *backend) getClient(ctx context.Context, s logical.Storage) (konnect.API, error) {
	b.lock.RLock()
	c := b.client
	b.lock.RUnlock()
	if c != nil {
		return c, nil
	}

	b.lock.Lock()
	defer b.lock.Unlock()
	if b.client != nil {
		return b.client, nil
	}
	cfg, err := getConfig(ctx, s)
	if err != nil {
		return nil, err
	}
	if cfg == nil {
		return nil, errNotConfigured
	}
	c, err = b.newClient(cfg)
	if err != nil {
		return nil, err
	}
	b.client = c
	return c, nil
}

// maxSPATLifetime is Konnect's documented upper bound for a system account
// access token.
const maxSPATLifetime = 365 * 24 * time.Hour
