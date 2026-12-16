package konnectsecrets

import (
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/hashicorp/vault/sdk/framework"
	"github.com/hashicorp/vault/sdk/logical"

	"github.com/benjamin-lykins/vault-plugin-secrets-konnect/internal/konnect"
)

func TestCredsIssueAndRevoke(t *testing.T) {
	e := newTestEnv(t)
	e.configure(t)
	e.writeRole(t, "ci", nil)

	resp := e.req(t, logical.ReadOperation, "creds/ci", nil)
	token := resp.Data["token"].(string)
	acctID := resp.Data["system_account_id"].(string)
	if !strings.HasPrefix(token, "spat_") {
		t.Fatalf("unexpected token %q", token)
	}
	if !e.fake.TokenValid(token) {
		t.Fatal("issued token is not valid in Konnect")
	}
	if resp.Secret.TTL != 30*time.Minute || resp.Secret.MaxTTL > 2*time.Hour || resp.Secret.MaxTTL < 2*time.Hour-2*time.Second {
		t.Fatalf("unexpected lease ttls %s/%s", resp.Secret.TTL, resp.Secret.MaxTTL)
	}
	// Vault starts the lease clock at or after now, so the lease ends no
	// earlier than now+MaxTTL. The token must still be valid then.
	exp, err := time.Parse(time.RFC3339, resp.Data["expires_at"].(string))
	if err != nil || exp.Before(time.Now().Add(resp.Secret.MaxTTL)) || time.Until(exp) > 2*time.Hour+2*time.Second {
		t.Fatalf("token expiry %v must not come before the lease max (%s from now)", exp, resp.Secret.MaxTTL)
	}

	acct, roles, teams, ok := e.fake.Account(acctID)
	if !ok {
		t.Fatal("system account was not created")
	}
	if !strings.HasPrefix(acct.Name, "vault-ci-kubernetes-ci-deployer-") {
		t.Fatalf("unexpected account name %q", acct.Name)
	}
	if !strings.Contains(acct.Description, "ent-123") {
		t.Fatalf("description should carry the entity id: %q", acct.Description)
	}
	if len(roles) != 1 || roles[0].RoleName != "Viewer" || roles[0].EntityIDs[0] != testCPID {
		t.Fatalf("unexpected roles %+v", roles)
	}
	if len(teams) != 1 || teams[0] != testTeamID {
		t.Fatalf("unexpected teams %v", teams)
	}

	// Revoke through the framework, as the expiration manager would.
	_, err = e.b.HandleRequest(t.Context(), &logical.Request{
		Operation: logical.RevokeOperation,
		Storage:   e.storage,
		Secret:    resp.Secret,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, _, ok := e.fake.Account(acctID); ok {
		t.Fatal("system account still exists after revoke")
	}
	if e.fake.TokenValid(token) {
		t.Fatal("token still valid after revoke")
	}

	// Revoking again (account already gone) succeeds.
	if _, err := e.b.HandleRequest(t.Context(), &logical.Request{Operation: logical.RevokeOperation, Storage: e.storage, Secret: resp.Secret}); err != nil {
		t.Fatalf("second revoke: %v", err)
	}
}

func TestCredsCleanupOnPartialFailure(t *testing.T) {
	for _, step := range []string{"POST /v3/system-accounts/", "POST /v3/teams/"} {
		t.Run(step, func(t *testing.T) {
			e := newTestEnv(t)
			e.configure(t)
			e.writeRole(t, "ci", nil)
			e.fake.FailOn[step] = http.StatusBadRequest

			if _, err := e.try(logical.ReadOperation, "creds/ci", nil); err == nil {
				t.Fatal("expected an error")
			}
			if n := e.fake.AccountCount(); n != 0 {
				t.Fatalf("expected the half-built account to be deleted, %d remain", n)
			}
		})
	}
}

func TestCredsRetriesThrottling(t *testing.T) {
	e := newTestEnv(t)
	e.configure(t)
	e.writeRole(t, "ci", nil)
	e.fake.FailOn["POST /v3/system-accounts"] = http.StatusTooManyRequests
	e.req(t, logical.ReadOperation, "creds/ci", nil)
	if n := e.fake.AccountCount(); n != 1 {
		t.Fatalf("expected one account after retry, got %d", n)
	}
}

func TestCredsMissingRoleOrConfig(t *testing.T) {
	e := newTestEnv(t)
	e.writeRole(t, "ci", nil)
	if resp, _ := e.try(logical.ReadOperation, "creds/ci", nil); resp == nil || !resp.IsError() {
		t.Fatal("expected error when engine is not configured")
	}
	e.configure(t)
	if resp, _ := e.try(logical.ReadOperation, "creds/nope", nil); resp == nil || !resp.IsError() {
		t.Fatal("expected error for unknown role")
	}
}

func TestLeaseTTLsCappedByMountAndKonnect(t *testing.T) {
	e := newTestEnv(t) // mount: default 1h, max 24h
	cases := []struct {
		role        konnectRole
		ttl, maxTTL time.Duration
	}{
		{konnectRole{}, time.Hour, 24 * time.Hour},
		{konnectRole{TTL: 2 * time.Hour, MaxTTL: 48 * time.Hour}, 2 * time.Hour, 24 * time.Hour},
		{konnectRole{TTL: 5 * time.Hour, MaxTTL: 3 * time.Hour}, 3 * time.Hour, 3 * time.Hour},
	}
	for _, c := range cases {
		ttl, maxTTL := e.b.leaseTTLs(&c.role)
		if ttl != c.ttl || maxTTL != c.maxTTL {
			t.Errorf("role %+v: got %s/%s, want %s/%s", c.role, ttl, maxTTL, c.ttl, c.maxTTL)
		}
	}
}

func TestRenewBoundedByIssueMaxTTL(t *testing.T) {
	e := newTestEnv(t)
	e.configure(t)
	e.writeRole(t, "ci", nil)
	resp := e.req(t, logical.ReadOperation, "creds/ci", nil)

	// Changing the role afterwards must not stretch existing leases.
	e.req(t, logical.UpdateOperation, "roles/ci", map[string]any{"ttl": "20h", "max_ttl": "23h"})

	secret := resp.Secret
	secret.IssueTime = time.Now()
	renew, err := e.b.HandleRequest(t.Context(), &logical.Request{
		Operation: logical.RenewOperation,
		Storage:   e.storage,
		Secret:    secret,
	})
	if err != nil {
		t.Fatal(err)
	}
	if renew.Secret.TTL != 30*time.Minute || renew.Secret.MaxTTL != 2*time.Hour {
		t.Fatalf("renew used %s/%s, want the issue-time 30m/2h", renew.Secret.TTL, renew.Secret.MaxTTL)
	}
}

func TestWALRollbackDeletesOrphan(t *testing.T) {
	e := newTestEnv(t)
	e.configure(t)
	c, err := e.b.getClient(t.Context(), e.storage)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.CreateSystemAccount(t.Context(), konnect.CreateSystemAccountRequest{Name: "vault-orphan", Description: "x"}); err != nil {
		t.Fatal(err)
	}
	if _, err := c.CreateSystemAccount(t.Context(), konnect.CreateSystemAccountRequest{Name: "keep-me", Description: "x"}); err != nil {
		t.Fatal(err)
	}

	if _, err := framework.PutWAL(t.Context(), e.storage, walKindSystemAccount, &walSystemAccount{Name: "vault-orphan"}); err != nil {
		t.Fatal(err)
	}
	if _, err := e.b.HandleRequest(t.Context(), &logical.Request{
		Operation: logical.RollbackOperation,
		Storage:   e.storage,
		Data:      map[string]any{"immediate": true},
	}); err != nil {
		t.Fatal(err)
	}
	if n := e.fake.AccountCount(); n != 1 {
		t.Fatalf("expected only the unrelated account to remain, have %d", n)
	}
	if ids, _ := framework.ListWAL(t.Context(), e.storage); len(ids) != 0 {
		t.Fatalf("WAL entries left: %v", ids)
	}
}
