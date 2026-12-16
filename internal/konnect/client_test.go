package konnect_test

import (
	"net/http"
	"testing"
	"time"

	"github.com/benjamin-lykins/vault-plugin-secrets-konnect/internal/konnect"
	"github.com/benjamin-lykins/vault-plugin-secrets-konnect/internal/konnect/fake"
)

func TestClientLifecycle(t *testing.T) {
	f, srv := fake.NewTLS("kpat_x")
	defer srv.Close()
	c, err := konnect.New(konnect.Config{BaseURL: srv.URL, Token: "kpat_x", MaxRetries: 1})
	if err != nil {
		t.Fatal(err)
	}
	ctx := t.Context()

	if err := c.Ping(ctx); err != nil {
		t.Fatal(err)
	}
	a, err := c.CreateSystemAccount(ctx, konnect.CreateSystemAccountRequest{Name: "a", Description: "d"})
	if err != nil || a.ID == "" {
		t.Fatalf("create: %v %+v", err, a)
	}
	if _, err := c.CreateSystemAccount(ctx, konnect.CreateSystemAccountRequest{Name: "a", Description: "d"}); !konnect.IsConflict(err) {
		t.Fatalf("expected conflict, got %v", err)
	}
	list, err := c.ListSystemAccountsByName(ctx, "a")
	if err != nil || len(list) != 1 {
		t.Fatalf("list: %v %v", err, list)
	}
	tok, err := c.CreateAccessToken(ctx, a.ID, konnect.CreateAccessTokenRequest{Name: "t", ExpiresAt: time.Now().Add(time.Hour)})
	if err != nil || tok.Token == "" {
		t.Fatalf("token: %v %+v", err, tok)
	}
	if err := c.DeleteAccessToken(ctx, a.ID, tok.ID); err != nil {
		t.Fatal(err)
	}
	if f.TokenValid(tok.Token) {
		t.Fatal("deleted token still valid")
	}
	if err := c.DeleteSystemAccount(ctx, a.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := c.GetSystemAccount(ctx, a.ID); !konnect.IsNotFound(err) {
		t.Fatalf("expected not found, got %v", err)
	}
}

func TestClientErrorsAndRetries(t *testing.T) {
	f, srv := fake.NewTLS("kpat_x")
	defer srv.Close()
	c, _ := konnect.New(konnect.Config{BaseURL: srv.URL, Token: "kpat_x", MaxRetries: 2})

	f.FailOn["GET /v3/system-accounts"] = http.StatusServiceUnavailable
	if err := c.Ping(t.Context()); err != nil {
		t.Fatalf("expected retry to succeed: %v", err)
	}

	bad, _ := konnect.New(konnect.Config{BaseURL: srv.URL, Token: "nope"})
	err := bad.Ping(t.Context())
	var apiErr *konnect.APIError
	if err == nil || !asAPIError(err, &apiErr) || apiErr.StatusCode != http.StatusUnauthorized || apiErr.Detail != "invalid token" {
		t.Fatalf("expected 401 problem details, got %v", err)
	}
	if want := "konnect: GET /system-accounts: 401 invalid token"; err.Error() != want {
		t.Fatalf("error text %q, want %q (query must be stripped)", err.Error(), want)
	}

	if _, err := konnect.New(konnect.Config{Token: ""}); err == nil {
		t.Fatal("expected error for empty token")
	}
	if _, err := konnect.New(konnect.Config{Token: "x", BaseURL: "not a url"}); err == nil {
		t.Fatal("expected error for bad base URL")
	}
}

func asAPIError(err error, target **konnect.APIError) bool {
	e, ok := err.(*konnect.APIError)
	if ok {
		*target = e
	}
	return ok
}
