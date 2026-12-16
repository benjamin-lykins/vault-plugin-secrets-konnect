package konnectsecrets

import (
	"context"
	"os"
	"testing"
	"time"

	"github.com/hashicorp/vault/sdk/logical"

	"github.com/benjamin-lykins/vault-plugin-secrets-konnect/internal/konnect"
)

// TestAcc runs against real Konnect. It needs:
//
//	KONNECT_ACC=1
//	KONNECT_TOKEN      admin token able to create and delete system accounts
//	KONNECT_BASE_URL   optional, defaults to the global endpoint
//	KONNECT_TEAM_ID    a team to add the issued account to (or set the next two)
//	KONNECT_ROLES_JSON optional assigned_roles JSON
func TestAcc(t *testing.T) {
	if os.Getenv("KONNECT_ACC") == "" {
		t.Skip("set KONNECT_ACC=1 to run acceptance tests against Konnect")
	}
	token := os.Getenv("KONNECT_TOKEN")
	if token == "" {
		t.Fatal("KONNECT_TOKEN is required")
	}
	baseURL := os.Getenv("KONNECT_BASE_URL")
	if baseURL == "" {
		baseURL = konnect.DefaultBaseURL
	}
	role := map[string]any{"ttl": "5m", "max_ttl": "10m"}
	if v := os.Getenv("KONNECT_TEAM_ID"); v != "" {
		role["team_ids"] = v
	}
	if v := os.Getenv("KONNECT_ROLES_JSON"); v != "" {
		role["assigned_roles"] = v
	}
	if role["team_ids"] == nil && role["assigned_roles"] == nil {
		t.Fatal("set KONNECT_TEAM_ID or KONNECT_ROLES_JSON")
	}

	conf := logical.TestBackendConfig()
	conf.StorageView = &logical.InmemStorage{}
	conf.System = &logical.StaticSystemView{DefaultLeaseTTLVal: time.Hour, MaxLeaseTTLVal: 24 * time.Hour}
	b := newBackend(defaultClientFactory)
	if err := b.Setup(context.Background(), conf); err != nil {
		t.Fatal(err)
	}
	e := &testEnv{b: b, storage: conf.StorageView}

	e.req(t, logical.UpdateOperation, "config", map[string]any{"token": token, "base_url": baseURL, "name_prefix": "vault-acc"})
	e.req(t, logical.CreateOperation, "roles/acc", role)
	resp := e.req(t, logical.ReadOperation, "creds/acc", nil)
	acctID := resp.Data["system_account_id"].(string)
	t.Logf("issued system account %s (%s)", resp.Data["system_account_name"], acctID)

	revoked := false
	t.Cleanup(func() {
		if !revoked {
			c, _ := konnect.New(konnect.Config{BaseURL: baseURL, Token: token})
			_ = c.DeleteSystemAccount(context.Background(), acctID)
		}
	})

	// The issued token authenticates to Konnect.
	issued, err := konnect.New(konnect.Config{BaseURL: baseURL, Token: resp.Data["token"].(string)})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := issued.GetSystemAccount(t.Context(), acctID); err != nil && !isForbidden(err) {
		t.Fatalf("issued token was not accepted: %v", err)
	}

	if _, err := b.HandleRequest(t.Context(), &logical.Request{Operation: logical.RevokeOperation, Storage: e.storage, Secret: resp.Secret}); err != nil {
		t.Fatal(err)
	}
	revoked = true

	admin, _ := konnect.New(konnect.Config{BaseURL: baseURL, Token: token})
	if _, err := admin.GetSystemAccount(t.Context(), acctID); !konnect.IsNotFound(err) {
		t.Fatalf("system account should be gone after revoke, got %v", err)
	}
}

// A 403 still proves Konnect accepted the token; it just lacks rights to read
// system accounts.
func isForbidden(err error) bool {
	apiErr, ok := err.(*konnect.APIError)
	return ok && apiErr.StatusCode == 403
}
