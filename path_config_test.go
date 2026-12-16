package konnectsecrets

import (
	"testing"

	"github.com/hashicorp/vault/sdk/logical"
)

func TestConfig(t *testing.T) {
	e := newTestEnv(t)

	resp, err := e.try(logical.UpdateOperation, "config", map[string]any{"token": "kpat_wrong", "base_url": e.srv.URL})
	if err != nil {
		t.Fatal(err)
	}
	if !resp.IsError() {
		t.Fatal("expected a bad token to be rejected")
	}

	resp, err = e.try(logical.UpdateOperation, "config", map[string]any{"base_url": e.srv.URL})
	if err != nil || !resp.IsError() {
		t.Fatalf("expected missing token to be rejected, got %v %v", resp, err)
	}

	e.configure(t)
	resp = e.req(t, logical.ReadOperation, "config", nil)
	if _, ok := resp.Data["token"]; ok {
		t.Fatal("config read must not return the token")
	}
	if resp.Data["base_url"] != e.srv.URL || resp.Data["name_prefix"] != "vault" {
		t.Fatalf("unexpected config: %v", resp.Data)
	}

	// Partial update keeps the token.
	e.req(t, logical.UpdateOperation, "config", map[string]any{"name_prefix": "ci"})
	cfg, _ := getConfig(t.Context(), e.storage)
	if cfg.Token != testAdminToken || cfg.NamePrefix != "ci" {
		t.Fatalf("partial update lost fields: %+v", cfg)
	}

	resp, _ = e.try(logical.UpdateOperation, "config", map[string]any{"name_prefix": "bad prefix!"})
	if !resp.IsError() {
		t.Fatal("expected invalid name_prefix to be rejected")
	}

	e.req(t, logical.DeleteOperation, "config", nil)
	if resp := e.req(t, logical.ReadOperation, "config", nil); resp != nil {
		t.Fatalf("expected no config after delete, got %v", resp.Data)
	}
}
