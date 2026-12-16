package konnectsecrets

import (
	"context"
	"fmt"
	"net/url"
	"time"

	"github.com/hashicorp/vault/sdk/framework"
	"github.com/hashicorp/vault/sdk/logical"

	"github.com/benjamin-lykins/vault-plugin-secrets-konnect/internal/konnect"
)

const (
	configStoragePath = "config"
	defaultNamePrefix = "vault"
)

type konnectConfig struct {
	Token           string    `json:"token"`
	BaseURL         string    `json:"base_url"`
	SystemAccountID string    `json:"system_account_id,omitempty"`
	TokenID         string    `json:"token_id,omitempty"`
	TokenExpiresAt  time.Time `json:"token_expires_at,omitempty"`
	NamePrefix      string    `json:"name_prefix"`
}

func getConfig(ctx context.Context, s logical.Storage) (*konnectConfig, error) {
	entry, err := s.Get(ctx, configStoragePath)
	if err != nil || entry == nil {
		return nil, err
	}
	cfg := new(konnectConfig)
	if err := entry.DecodeJSON(cfg); err != nil {
		return nil, fmt.Errorf("decoding config: %w", err)
	}
	return cfg, nil
}

func putConfig(ctx context.Context, s logical.Storage, cfg *konnectConfig) error {
	entry, err := logical.StorageEntryJSON(configStoragePath, cfg)
	if err != nil {
		return err
	}
	return s.Put(ctx, entry)
}

func pathConfig(b *backend) *framework.Path {
	return &framework.Path{
		Pattern: "config",
		DisplayAttrs: &framework.DisplayAttributes{
			OperationPrefix: "konnect",
		},
		Fields: map[string]*framework.FieldSchema{
			"token": {
				Type:        framework.TypeString,
				Description: "Konnect token the engine uses to manage system accounts: a system account access token (spat_) or personal access token (kpat_). It needs permission to create system accounts and assign the roles and teams your roles use. Never returned on read.",
				DisplayAttrs: &framework.DisplayAttributes{
					Sensitive: true,
				},
			},
			"base_url": {
				Type:        framework.TypeString,
				Description: "Konnect API base URL.",
				Default:     konnect.DefaultBaseURL,
			},
			"system_account_id": {
				Type:        framework.TypeString,
				Description: "ID of the system account that owns token. Required for rotate-root.",
			},
			"token_id": {
				Type:        framework.TypeString,
				Description: "ID of the access token in token. When set, rotate-root deletes it after rotating.",
			},
			"name_prefix": {
				Type:        framework.TypeString,
				Description: "Prefix for names of system accounts and tokens the engine creates.",
				Default:     defaultNamePrefix,
			},
			"verify": {
				Type:        framework.TypeBool,
				Description: "Check the token against Konnect before saving.",
				Default:     true,
			},
		},
		Operations: map[logical.Operation]framework.OperationHandler{
			logical.ReadOperation:   &framework.PathOperation{Callback: b.pathConfigRead},
			logical.CreateOperation: &framework.PathOperation{Callback: b.pathConfigWrite},
			logical.UpdateOperation: &framework.PathOperation{Callback: b.pathConfigWrite},
			logical.DeleteOperation: &framework.PathOperation{Callback: b.pathConfigDelete},
		},
		ExistenceCheck:  b.pathConfigExists,
		HelpSynopsis:    "Configure the Konnect API connection.",
		HelpDescription: "Sets the Konnect API URL and the admin token used to create and delete system accounts.",
	}
}

func (b *backend) pathConfigExists(ctx context.Context, req *logical.Request, _ *framework.FieldData) (bool, error) {
	cfg, err := getConfig(ctx, req.Storage)
	return cfg != nil, err
}

func (b *backend) pathConfigRead(ctx context.Context, req *logical.Request, _ *framework.FieldData) (*logical.Response, error) {
	cfg, err := getConfig(ctx, req.Storage)
	if err != nil || cfg == nil {
		return nil, err
	}
	data := map[string]any{
		"base_url":          cfg.BaseURL,
		"system_account_id": cfg.SystemAccountID,
		"token_id":          cfg.TokenID,
		"name_prefix":       cfg.NamePrefix,
	}
	if !cfg.TokenExpiresAt.IsZero() {
		data["token_expires_at"] = cfg.TokenExpiresAt.Format(time.RFC3339)
	}
	return &logical.Response{Data: data}, nil
}

func (b *backend) pathConfigWrite(ctx context.Context, req *logical.Request, d *framework.FieldData) (*logical.Response, error) {
	// Hold the lock from read to write so a concurrent rotate-root cannot
	// have its new token overwritten with the one it just deleted.
	b.lock.Lock()
	defer b.lock.Unlock()

	cfg, err := getConfig(ctx, req.Storage)
	if err != nil {
		return nil, err
	}
	if cfg == nil {
		cfg = &konnectConfig{}
	}

	tokenChanged := false
	if v, ok := d.GetOk("token"); ok {
		if v.(string) != cfg.Token {
			tokenChanged = true
			// A new token makes the stored id and expiry stale unless the
			// caller supplies new ones.
			cfg.TokenID = ""
			cfg.TokenExpiresAt = time.Time{}
		}
		cfg.Token = v.(string)
	}
	if v, ok := d.GetOk("base_url"); ok || cfg.BaseURL == "" {
		if !ok {
			v = d.Get("base_url")
		}
		cfg.BaseURL = v.(string)
	}
	if v, ok := d.GetOk("system_account_id"); ok {
		cfg.SystemAccountID = v.(string)
	}
	if v, ok := d.GetOk("token_id"); ok {
		cfg.TokenID = v.(string)
	}
	if v, ok := d.GetOk("name_prefix"); ok || cfg.NamePrefix == "" {
		if !ok {
			v = d.Get("name_prefix")
		}
		cfg.NamePrefix = v.(string)
	}

	if cfg.Token == "" {
		return logical.ErrorResponse("token is required"), nil
	}
	if u, err := url.Parse(cfg.BaseURL); err != nil || u.Scheme == "" || u.Host == "" {
		return logical.ErrorResponse("base_url must be an absolute URL"), nil
	}
	if !validNamePart.MatchString(cfg.NamePrefix) {
		return logical.ErrorResponse("name_prefix may only contain letters, digits, '-' and '_'"), nil
	}

	if d.Get("verify").(bool) {
		c, err := b.newClient(cfg)
		if err != nil {
			return logical.ErrorResponse(err.Error()), nil
		}
		if err := c.Ping(ctx); err != nil {
			return logical.ErrorResponse("verifying token with Konnect: %s", err), nil
		}
	}

	if err := putConfig(ctx, req.Storage, cfg); err != nil {
		return nil, err
	}
	b.client = nil

	var resp *logical.Response
	if tokenChanged && cfg.SystemAccountID != "" && cfg.TokenID == "" {
		resp = &logical.Response{}
		resp.AddWarning("token_id is not set, so the first rotate-root will not delete this token; delete it in Konnect afterwards")
	}
	return resp, nil
}

func (b *backend) pathConfigDelete(ctx context.Context, req *logical.Request, _ *framework.FieldData) (*logical.Response, error) {
	b.lock.Lock()
	defer b.lock.Unlock()
	if err := req.Storage.Delete(ctx, configStoragePath); err != nil {
		return nil, err
	}
	b.client = nil
	return nil, nil
}
