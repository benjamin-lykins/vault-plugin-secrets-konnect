package konnectsecrets

import (
	"context"
	"fmt"
	"time"

	"github.com/hashicorp/vault/sdk/framework"
	"github.com/hashicorp/vault/sdk/logical"

	"github.com/benjamin-lykins/vault-plugin-secrets-konnect/internal/konnect"
)

const defaultRootTokenTTL = 90 * 24 * time.Hour

func pathConfigRotateRoot(b *backend) *framework.Path {
	return &framework.Path{
		Pattern: "config/rotate-root",
		DisplayAttrs: &framework.DisplayAttributes{
			OperationPrefix: "konnect",
			OperationVerb:   "rotate",
			OperationSuffix: "root-credentials",
		},
		Fields: map[string]*framework.FieldSchema{
			"ttl": {
				Type:        framework.TypeDurationSecond,
				Description: "Lifetime of the new admin token. Defaults to 90 days; at most 365 days.",
				Default:     int(defaultRootTokenTTL.Seconds()),
			},
		},
		Operations: map[logical.Operation]framework.OperationHandler{
			logical.UpdateOperation: &framework.PathOperation{
				Callback:                    b.pathRotateRoot,
				ForwardPerformanceStandby:   true,
				ForwardPerformanceSecondary: true,
			},
		},
		HelpSynopsis: "Replace the engine's admin token with a new one only the engine knows.",
		HelpDescription: `Creates a new access token on config's system_account_id, checks it works,
stores it, and deletes the old token if token_id is known. Needs a system
account access token (spat_), not a personal access token.`,
	}
}

func (b *backend) pathRotateRoot(ctx context.Context, req *logical.Request, d *framework.FieldData) (*logical.Response, error) {
	ttl := time.Duration(d.Get("ttl").(int)) * time.Second
	if ttl <= 0 || ttl > maxSPATLifetime {
		return logical.ErrorResponse("ttl must be between 1s and %s", maxSPATLifetime), nil
	}

	// Hold the write lock for the whole rotation so no request uses a token
	// that is being deleted.
	b.lock.Lock()
	defer b.lock.Unlock()

	cfg, err := getConfig(ctx, req.Storage)
	if err != nil {
		return nil, err
	}
	if cfg == nil {
		return logical.ErrorResponse(errNotConfigured.Error()), nil
	}
	if cfg.SystemAccountID == "" {
		return logical.ErrorResponse("system_account_id must be set in config to rotate the admin token"), nil
	}

	oldClient, err := b.newClient(cfg)
	if err != nil {
		return nil, err
	}
	expiresAt := time.Now().UTC().Add(ttl).Truncate(time.Second)
	name := fmt.Sprintf("%s-root-%d", cfg.NamePrefix, time.Now().Unix())
	tok, err := oldClient.CreateAccessToken(ctx, cfg.SystemAccountID, konnect.CreateAccessTokenRequest{Name: name, ExpiresAt: expiresAt})
	if err != nil {
		return nil, fmt.Errorf("creating new admin token: %w", err)
	}

	newCfg := *cfg
	newCfg.Token = tok.Token
	newCfg.TokenID = tok.ID
	newCfg.TokenExpiresAt = tok.ExpiresAt
	newClient, err := b.newClient(&newCfg)
	if err == nil {
		err = newClient.Ping(ctx)
	}
	if err != nil {
		// Do not strand the engine: keep the old token and drop the new one.
		if delErr := oldClient.DeleteAccessToken(ctx, cfg.SystemAccountID, tok.ID); delErr != nil {
			b.Logger().Error("failed to delete unusable new admin token", "token_id", tok.ID, "error", delErr)
		}
		return nil, fmt.Errorf("new admin token failed verification, kept the old one: %w", err)
	}

	if err := putConfig(ctx, req.Storage, &newCfg); err != nil {
		return nil, fmt.Errorf("storing new admin token (new token %s exists in Konnect and should be deleted): %w", tok.ID, err)
	}
	b.client = newClient

	resp := &logical.Response{Data: map[string]any{
		"token_id":         tok.ID,
		"token_expires_at": tok.ExpiresAt.UTC().Format(time.RFC3339),
	}}
	if cfg.TokenID == "" {
		resp.AddWarning("the previous token_id was unknown, so the old admin token was not deleted; delete it in Konnect")
		return resp, nil
	}
	if err := newClient.DeleteAccessToken(ctx, cfg.SystemAccountID, cfg.TokenID); err != nil && !konnect.IsNotFound(err) {
		resp.AddWarning(fmt.Sprintf("rotated, but deleting the old admin token %s failed: %s", cfg.TokenID, err))
	}
	return resp, nil
}
