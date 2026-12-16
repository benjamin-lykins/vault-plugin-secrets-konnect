package konnectsecrets

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/hashicorp/vault/sdk/framework"
	"github.com/hashicorp/vault/sdk/logical"

	"github.com/benjamin-lykins/vault-plugin-secrets-konnect/internal/konnect"
	"github.com/benjamin-lykins/vault-plugin-secrets-konnect/internal/konnect/fake"
)

// Regression tests for failure modes found in code review. Each test names
// the failure it guards against.

// flakyStorage fails Delete for keys with a given prefix.
type flakyStorage struct {
	logical.Storage
	failDeletePrefix string
}

func (s *flakyStorage) Delete(ctx context.Context, key string) error {
	if s.failDeletePrefix != "" && strings.HasPrefix(key, s.failDeletePrefix) {
		return errors.New("injected storage failure")
	}
	return s.Storage.Delete(ctx, key)
}

func walCount(t *testing.T, s logical.Storage) int {
	t.Helper()
	ids, err := framework.ListWAL(t.Context(), s)
	if err != nil {
		t.Fatal(err)
	}
	return len(ids)
}

func rollbackNow(t *testing.T, e *testEnv) {
	t.Helper()
	if _, err := e.b.HandleRequest(t.Context(), &logical.Request{
		Operation: logical.RollbackOperation,
		Storage:   e.storage,
		Data:      map[string]any{"immediate": true},
	}); err != nil {
		t.Fatal(err)
	}
}

// Finding: names were not guaranteed unique, so name-based rollback could
// delete another lease's account.
func TestNameTemplateMustBeUnique(t *testing.T) {
	e := newTestEnv(t)
	resp, err := e.try(logical.CreateOperation, "roles/fixed", map[string]any{
		"team_ids": testTeamID, "name_template": "{{ .RoleName }}",
	})
	if err != nil || resp == nil || !resp.IsError() || !strings.Contains(resp.Error().Error(), "different name each time") {
		t.Fatalf("expected a template without randomness to be rejected, got %v %v", resp, err)
	}
}

// Finding: truncating at 100 characters could cut off the random suffix.
func TestLongNamesStayUnique(t *testing.T) {
	data := nameData{Prefix: strings.Repeat("p", 90), RoleName: "role", DisplayName: "display"}
	seen := map[string]bool{}
	for range 50 {
		n, err := renderName(defaultNameTemplate, data)
		if err != nil {
			t.Fatal(err)
		}
		if len(n) > maxNameLength {
			t.Fatalf("name %q is %d chars", n, len(n))
		}
		if seen[n] {
			t.Fatalf("duplicate name %q", n)
		}
		seen[n] = true
	}
}

// Finding: a failed request always left its WAL entry behind.
func TestFailedCredsLeaveNoWAL(t *testing.T) {
	for _, step := range []string{"POST /v3/system-accounts", "POST /v3/system-accounts/", "POST /v3/teams/"} {
		t.Run(step, func(t *testing.T) {
			e := newTestEnv(t)
			e.configure(t)
			e.writeRole(t, "ci", nil)
			e.fake.FailOn[step] = http.StatusBadRequest
			if _, err := e.try(logical.ReadOperation, "creds/ci", nil); err == nil {
				t.Fatal("expected an error")
			}
			if n := walCount(t, e.storage); n != 0 {
				t.Fatalf("%d WAL entries left after a cleanly failed request", n)
			}
			if n := e.fake.AccountCount(); n != 0 {
				t.Fatalf("%d accounts left", n)
			}
		})
	}
}

// Finding: a successful issue whose WAL delete failed handed out a token that
// rollback would later destroy.
func TestWALDeleteFailureDoesNotHandOutDoomedToken(t *testing.T) {
	e := newTestEnv(t)
	e.configure(t)
	e.writeRole(t, "ci", nil)
	e.storage = &flakyStorage{Storage: e.storage, failDeletePrefix: "wal/"}

	resp, err := e.try(logical.ReadOperation, "creds/ci", nil)
	if err == nil && (resp == nil || !resp.IsError()) {
		t.Fatal("expected the request to fail rather than return a token")
	}
	if n := e.fake.AccountCount(); n != 0 {
		t.Fatalf("expected the account to be deleted, %d remain", n)
	}
}

// Finding: rollback by name could hit the wrong account; once the account id
// is known, rollback must use it.
func TestRollbackUsesAccountID(t *testing.T) {
	e := newTestEnv(t)
	e.configure(t)
	c, _ := e.b.getClient(t.Context(), e.storage)
	orphan, _ := c.CreateSystemAccount(t.Context(), konnect.CreateSystemAccountRequest{Name: "orphan", Description: "x"})
	live, _ := c.CreateSystemAccount(t.Context(), konnect.CreateSystemAccountRequest{Name: "live", Description: "x"})

	// A stale name in the entry must not matter when the id is present.
	if _, err := framework.PutWAL(t.Context(), e.storage, walKindSystemAccount, &walSystemAccount{Name: "live", ID: orphan.ID}); err != nil {
		t.Fatal(err)
	}
	rollbackNow(t, e)
	if _, _, _, ok := e.fake.Account(orphan.ID); ok {
		t.Fatal("orphan not deleted")
	}
	if _, _, _, ok := e.fake.Account(live.ID); !ok {
		t.Fatal("live account was deleted")
	}
}

// Finding: when the create's outcome is unknown (5xx after commit), the
// account must still be cleaned up, by name.
func TestCreateResponseLostIsRolledBack(t *testing.T) {
	e := newTestEnv(t)
	e.configure(t)
	e.writeRole(t, "ci", nil)
	e.fake.FailAfter["POST /v3/system-accounts"] = http.StatusBadGateway

	if _, err := e.try(logical.ReadOperation, "creds/ci", nil); err == nil {
		t.Fatal("expected an error")
	}
	if n := e.fake.AccountCount(); n != 1 {
		t.Fatalf("expected exactly one account (no retry duplicate), have %d", n)
	}
	if n := walCount(t, e.storage); n != 1 {
		t.Fatalf("expected the name WAL entry to be kept, have %d", n)
	}
	rollbackNow(t, e)
	if n := e.fake.AccountCount(); n != 0 {
		t.Fatalf("rollback left %d accounts", n)
	}
}

// Name-based rollback deletes only an exact match, never a looser one.
func TestRollbackByNameMatchesExactly(t *testing.T) {
	e := newTestEnv(t)
	e.configure(t)
	c, _ := e.b.getClient(t.Context(), e.storage)
	orphan, _ := c.CreateSystemAccount(t.Context(), konnect.CreateSystemAccountRequest{Name: "dup", Description: "x"})
	_, _ = c.CreateSystemAccount(t.Context(), konnect.CreateSystemAccountRequest{Name: "dup-other", Description: "x"})
	if _, err := framework.PutWAL(t.Context(), e.storage, walKindSystemAccount, &walSystemAccount{Name: "dup"}); err != nil {
		t.Fatal(err)
	}
	rollbackNow(t, e)
	if _, _, _, ok := e.fake.Account(orphan.ID); ok {
		t.Fatal("exact-name orphan should be deleted")
	}
	if n := e.fake.AccountCount(); n != 1 {
		t.Fatalf("a substring match was deleted too: %d accounts left", n)
	}
}

// Name-based rollback refuses to guess when several accounts share the name.
func TestRollbackByNameSkipsAmbiguous(t *testing.T) {
	e := newTestEnv(t)
	e.configure(t)
	e.fake.AllowDuplicateNames = true
	c, _ := e.b.getClient(t.Context(), e.storage)
	for range 2 {
		if _, err := c.CreateSystemAccount(t.Context(), konnect.CreateSystemAccountRequest{Name: "dup", Description: "x"}); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := framework.PutWAL(t.Context(), e.storage, walKindSystemAccount, &walSystemAccount{Name: "dup"}); err != nil {
		t.Fatal(err)
	}
	rollbackNow(t, e)
	if n := e.fake.AccountCount(); n != 2 {
		t.Fatalf("expected both same-named accounts to be kept, %d left", n)
	}
	if n := walCount(t, e.storage); n != 0 {
		t.Fatalf("the ambiguous entry should be dropped, not retried forever; %d left", n)
	}
}

// Finding: POSTs were retried after a lost response, minting a second,
// untracked admin token during rotate-root.
func TestRotateRootDoesNotDuplicateTokenOnLostResponse(t *testing.T) {
	e := newTestEnv(t)
	acctID, tokenID := e.fake.SeedAccount("vault-engine", "spat_seed")
	e.req(t, logical.UpdateOperation, "config", map[string]any{
		"token": "spat_seed", "base_url": e.srv.URL, "system_account_id": acctID, "token_id": tokenID,
	})
	e.fake.FailAfter["POST /v3/system-accounts/"+acctID+"/access-tokens"] = http.StatusBadGateway

	if _, err := e.try(logical.UpdateOperation, "config/rotate-root", nil); err == nil {
		t.Fatal("expected rotation to report the failure")
	}
	// The seed token plus the one whose response was lost; no retry duplicate.
	if n := e.fake.TokenCount(acctID); n != 2 {
		t.Fatalf("expected 2 tokens on the admin account, have %d", n)
	}
	cfg, _ := getConfig(t.Context(), e.storage)
	if cfg.Token != "spat_seed" {
		t.Fatal("config should still hold the old token")
	}
}

// Finding: revoke treated 404 as success even when config had been pointed
// at another Konnect org.
func TestRevokeRefusesWhenConfigPointsElsewhere(t *testing.T) {
	e := newTestEnv(t)
	e.configure(t)
	e.writeRole(t, "ci", nil)
	resp := e.req(t, logical.ReadOperation, "creds/ci", nil)

	_, other := fake.NewTLS(testAdminToken)
	defer other.Close()
	e.req(t, logical.UpdateOperation, "config", map[string]any{"base_url": other.URL})

	_, err := e.b.HandleRequest(t.Context(), &logical.Request{Operation: logical.RevokeOperation, Storage: e.storage, Secret: resp.Secret})
	if err == nil || !strings.Contains(err.Error(), "different config") {
		t.Fatalf("expected revoke to refuse, got %v", err)
	}
	if n := e.fake.AccountCount(); n != 1 {
		t.Fatal("account in the original org should still exist")
	}

	// Pointing back at the issuing org lets revoke proceed.
	e.req(t, logical.UpdateOperation, "config", map[string]any{"base_url": e.srv.URL})
	if _, err := e.b.HandleRequest(t.Context(), &logical.Request{Operation: logical.RevokeOperation, Storage: e.storage, Secret: resp.Secret}); err != nil {
		t.Fatal(err)
	}
	if n := e.fake.AccountCount(); n != 0 {
		t.Fatal("account not deleted")
	}
}

// slowAPI delays Ping and DeleteAccessToken to force an interleaving.
type slowAPI struct {
	konnect.API
	ping, deleteToken time.Duration
}

func (s slowAPI) Ping(ctx context.Context) error {
	time.Sleep(s.ping)
	return s.API.Ping(ctx)
}

func (s slowAPI) DeleteAccessToken(ctx context.Context, accountID, tokenID string) error {
	time.Sleep(s.deleteToken)
	return s.API.DeleteAccessToken(ctx, accountID, tokenID)
}

// Finding: a config write racing rotate-root could store the deleted token.
// Without the lock, this forces the bad order: the config write reads the old
// token (t=0) and is slow to verify it; rotate-root stores its new token (t~50ms)
// and is slow to delete the old one; the config write's check still passes and
// it saves the old token over the new (t=300ms); then the old token is deleted
// (t~450ms), leaving the engine with a dead token.
func TestConfigWriteAndRotateDoNotRace(t *testing.T) {
	e := newTestEnv(t)
	acctID, tokenID := e.fake.SeedAccount("vault-engine", "spat_seed")
	e.req(t, logical.UpdateOperation, "config", map[string]any{
		"token": "spat_seed", "base_url": e.srv.URL, "system_account_id": acctID, "token_id": tokenID,
	})
	base := e.b.newClient
	e.b.newClient = func(cfg *konnectConfig) (konnect.API, error) {
		c, err := base(cfg)
		if err != nil {
			return nil, err
		}
		d := slowAPI{API: c, deleteToken: 400 * time.Millisecond}
		if cfg.NamePrefix == "slow" {
			d.ping = 300 * time.Millisecond
		}
		return d, nil
	}

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		_, _ = e.try(logical.UpdateOperation, "config", map[string]any{"name_prefix": "slow"})
	}()
	go func() {
		defer wg.Done()
		time.Sleep(50 * time.Millisecond) // let the config write read the old token first
		_, _ = e.try(logical.UpdateOperation, "config/rotate-root", nil)
	}()
	wg.Wait()

	cfg, _ := getConfig(t.Context(), e.storage)
	if !e.fake.TokenValid(cfg.Token) {
		t.Fatal("stored admin token was deleted by rotate-root: config write overwrote the rotation")
	}
}

// Finding: name lookup read only the first page, and Konnect's filter may
// match loosely.
func TestListByNamePaginatesAndMatchesExactly(t *testing.T) {
	_, srv := fake.NewTLS("kpat_x")
	defer srv.Close()
	c, _ := konnect.New(konnect.Config{BaseURL: srv.URL, Token: "kpat_x"})
	for i := range 230 {
		if _, err := c.CreateSystemAccount(t.Context(), konnect.CreateSystemAccountRequest{Name: fmt.Sprintf("vault-ci-%03d", i), Description: "x"}); err != nil {
			t.Fatal(err)
		}
	}
	// "vault-ci-~" sorts after every "vault-ci-NNN", so it lands on page 3.
	want, _ := c.CreateSystemAccount(t.Context(), konnect.CreateSystemAccountRequest{Name: "vault-ci-~", Description: "x"})
	got, err := c.ListSystemAccountsByName(t.Context(), "vault-ci-~")
	if err != nil || len(got) != 1 || got[0].ID != want.ID {
		t.Fatalf("got %v, %v", got, err)
	}
	if got, _ := c.ListSystemAccountsByName(t.Context(), "vault-ci"); len(got) != 0 {
		t.Fatalf("substring matches must not count: %d", len(got))
	}
}
