package konnectsecrets

import (
	"net/http"
	"testing"

	"github.com/hashicorp/vault/sdk/logical"
)

func TestRotateRoot(t *testing.T) {
	e := newTestEnv(t)
	acctID, tokenID := e.fake.SeedAccount("vault-engine", "spat_seed")
	e.req(t, logical.UpdateOperation, "config", map[string]any{
		"token": "spat_seed", "base_url": e.srv.URL, "system_account_id": acctID, "token_id": tokenID,
	})

	resp := e.req(t, logical.UpdateOperation, "config/rotate-root", map[string]any{"ttl": "720h"})
	if len(resp.Warnings) != 0 {
		t.Fatalf("unexpected warnings: %v", resp.Warnings)
	}
	cfg, _ := getConfig(t.Context(), e.storage)
	if cfg.Token == "spat_seed" || cfg.TokenID == tokenID || cfg.TokenExpiresAt.IsZero() {
		t.Fatalf("config not rotated: %+v", cfg)
	}
	if e.fake.TokenValid("spat_seed") {
		t.Fatal("old admin token still valid")
	}
	if !e.fake.TokenValid(cfg.Token) {
		t.Fatal("new admin token is not valid")
	}

	// The engine keeps working with the new token.
	e.writeRole(t, "ci", nil)
	e.req(t, logical.ReadOperation, "creds/ci", nil)

	// Rotate again: the token id is now known, so it is cleaned up too.
	prev := cfg.Token
	e.req(t, logical.UpdateOperation, "config/rotate-root", nil)
	if e.fake.TokenValid(prev) {
		t.Fatal("previous rotated token still valid")
	}
}

func TestRotateRootRequiresAccount(t *testing.T) {
	e := newTestEnv(t)
	e.configure(t)
	resp, err := e.try(logical.UpdateOperation, "config/rotate-root", nil)
	if err != nil || resp == nil || !resp.IsError() {
		t.Fatalf("expected error without system_account_id, got %v %v", resp, err)
	}
}

func TestRotateRootKeepsOldTokenOnFailure(t *testing.T) {
	e := newTestEnv(t)
	acctID, tokenID := e.fake.SeedAccount("vault-engine", "spat_seed")
	e.req(t, logical.UpdateOperation, "config", map[string]any{
		"token": "spat_seed", "base_url": e.srv.URL, "system_account_id": acctID, "token_id": tokenID,
	})
	e.fake.FailOn["POST /v3/system-accounts/"+acctID+"/access-tokens"] = http.StatusForbidden

	if _, err := e.try(logical.UpdateOperation, "config/rotate-root", nil); err == nil {
		t.Fatal("expected rotation to fail")
	}
	cfg, _ := getConfig(t.Context(), e.storage)
	if cfg.Token != "spat_seed" || !e.fake.TokenValid("spat_seed") {
		t.Fatal("old token must be kept after a failed rotation")
	}
}

func TestRotateRootWarnsWithoutTokenID(t *testing.T) {
	e := newTestEnv(t)
	acctID, _ := e.fake.SeedAccount("vault-engine", "spat_seed")
	e.req(t, logical.UpdateOperation, "config", map[string]any{
		"token": "spat_seed", "base_url": e.srv.URL, "system_account_id": acctID,
	})
	resp := e.req(t, logical.UpdateOperation, "config/rotate-root", nil)
	if len(resp.Warnings) == 0 {
		t.Fatal("expected a warning that the old token was not deleted")
	}
	if !e.fake.TokenValid("spat_seed") {
		t.Fatal("old token should be untouched when its id is unknown")
	}
}
