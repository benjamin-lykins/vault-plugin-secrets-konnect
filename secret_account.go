package konnectsecrets

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/hashicorp/vault/sdk/framework"
	"github.com/hashicorp/vault/sdk/logical"

	"github.com/benjamin-lykins/vault-plugin-secrets-konnect/internal/konnect"
)

const secretSystemAccountType = "konnect_system_account"

func secretSystemAccount(b *backend) *framework.Secret {
	return &framework.Secret{
		Type: secretSystemAccountType,
		Fields: map[string]*framework.FieldSchema{
			"token":               {Type: framework.TypeString, Description: "Konnect system account access token."},
			"token_id":            {Type: framework.TypeString, Description: "ID of the access token."},
			"system_account_id":   {Type: framework.TypeString, Description: "ID of the system account."},
			"system_account_name": {Type: framework.TypeString, Description: "Name of the system account."},
			"expires_at":          {Type: framework.TypeString, Description: "When Konnect expires the token, regardless of the lease."},
		},
		Renew:  b.secretRenew,
		Revoke: b.secretRevoke,
	}
}

// secretRenew extends the lease up to the max TTL fixed at issue time. The
// Konnect token's expiry is that bound and cannot be extended, so the role's
// current settings are not consulted. Vault core still applies the mount's
// current max lease TTL on top.
func (b *backend) secretRenew(ctx context.Context, req *logical.Request, d *framework.FieldData) (*logical.Response, error) {
	ttl, err := internalDuration(req.Secret.InternalData, "ttl")
	if err != nil {
		return nil, err
	}
	maxTTL, err := internalDuration(req.Secret.InternalData, "max_ttl")
	if err != nil {
		return nil, err
	}
	return framework.LeaseExtend(ttl, maxTTL, b.System())(ctx, req, d)
}

func (b *backend) secretRevoke(ctx context.Context, req *logical.Request, _ *framework.FieldData) (*logical.Response, error) {
	id, _ := req.Secret.InternalData["system_account_id"].(string)
	if id == "" {
		return nil, errors.New("lease is missing system_account_id")
	}
	client, err := b.getClient(ctx, req.Storage)
	if err != nil {
		return nil, err
	}
	err = client.DeleteSystemAccount(ctx, id)
	switch {
	case err == nil:
		return nil, nil
	case !konnect.IsNotFound(err):
		return nil, fmt.Errorf("deleting system account %s: %w", id, err)
	}

	// A 404 means "already deleted" only if we asked the org that issued the
	// account. If config now points elsewhere, the account may still be live,
	// and dropping the lease would hide it.
	cfg, err := getConfig(ctx, req.Storage)
	if err != nil {
		return nil, err
	}
	if cfg == nil {
		return nil, errNotConfigured
	}
	if mismatch := issuerMismatch(req.Secret.InternalData, cfg); mismatch != "" {
		return nil, fmt.Errorf("system account %s was not found, but it was issued under a different config (%s); "+
			"it may still exist in the original Konnect org. Delete it there and revoke this lease with -force", id, mismatch)
	}
	b.Logger().Warn("system account already gone at revoke", "system_account_id", id)
	return nil, nil
}

// issuerMismatch describes how the current config differs from the one a
// lease was issued under, or returns "" if it matches. Leases from before
// these fields were recorded match anything.
func issuerMismatch(internal map[string]any, cfg *konnectConfig) string {
	if v, ok := internal["base_url"].(string); ok && v != "" && v != cfg.BaseURL {
		return fmt.Sprintf("base_url was %q, now %q", v, cfg.BaseURL)
	}
	if v, ok := internal["admin_system_account_id"].(string); ok && v != "" && v != cfg.SystemAccountID {
		return fmt.Sprintf("admin system_account_id was %q, now %q", v, cfg.SystemAccountID)
	}
	return ""
}

func internalDuration(m map[string]any, key string) (time.Duration, error) {
	switch v := m[key].(type) {
	case float64: // JSON round-trip through storage
		return time.Duration(v) * time.Second, nil
	case int64:
		return time.Duration(v) * time.Second, nil
	case int:
		return time.Duration(v) * time.Second, nil
	case nil:
		return 0, fmt.Errorf("lease is missing %s", key)
	default:
		return 0, fmt.Errorf("lease has invalid %s of type %T", key, v)
	}
}
