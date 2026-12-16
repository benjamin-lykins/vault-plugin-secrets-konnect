package konnectsecrets

import (
	"context"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/hashicorp/vault/sdk/logical"

	"github.com/benjamin-lykins/vault-plugin-secrets-konnect/internal/konnect"
	"github.com/benjamin-lykins/vault-plugin-secrets-konnect/internal/konnect/fake"
)

const (
	testAdminToken = "kpat_admin"
	testTeamID     = "11111111-2222-4333-8444-555555555555"
	testCPID       = "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee"
)

type testEnv struct {
	b       *backend
	storage logical.Storage
	fake    *fake.Server
	srv     *httptest.Server
}

func newTestEnv(t *testing.T) *testEnv {
	t.Helper()
	f, srv := fake.NewTLS(testAdminToken)
	t.Cleanup(srv.Close)

	conf := logical.TestBackendConfig()
	conf.StorageView = &logical.InmemStorage{}
	conf.System = &logical.StaticSystemView{
		DefaultLeaseTTLVal: time.Hour,
		MaxLeaseTTLVal:     24 * time.Hour,
	}
	b := newBackend(func(cfg *konnectConfig) (konnect.API, error) {
		return konnect.New(konnect.Config{BaseURL: cfg.BaseURL, Token: cfg.Token, MaxRetries: 1})
	})
	if err := b.Setup(context.Background(), conf); err != nil {
		t.Fatal(err)
	}
	return &testEnv{b: b, storage: conf.StorageView, fake: f, srv: srv}
}

func (e *testEnv) req(t *testing.T, op logical.Operation, path string, data map[string]any) *logical.Response {
	t.Helper()
	resp, err := e.try(op, path, data)
	if err != nil {
		t.Fatalf("%s %s: %v", op, path, err)
	}
	if resp != nil && resp.IsError() {
		t.Fatalf("%s %s: %v", op, path, resp.Error())
	}
	return resp
}

func (e *testEnv) try(op logical.Operation, path string, data map[string]any) (*logical.Response, error) {
	return e.b.HandleRequest(context.Background(), &logical.Request{
		Operation:     op,
		Path:          path,
		Data:          data,
		Storage:       e.storage,
		DisplayName:   "kubernetes-ci-deployer",
		EntityID:      "ent-123",
		MountAccessor: "konnect_abc",
	})
}

func (e *testEnv) configure(t *testing.T) {
	t.Helper()
	e.req(t, logical.UpdateOperation, "config", map[string]any{"token": testAdminToken, "base_url": e.srv.URL})
}

func (e *testEnv) writeRole(t *testing.T, name string, extra map[string]any) {
	t.Helper()
	data := map[string]any{
		"assigned_roles": `[{"role_name":"Viewer","entity_type_name":"Control Planes","entity_ids":["` + testCPID + `"],"entity_region":"us"}]`,
		"team_ids":       testTeamID,
		"ttl":            "30m",
		"max_ttl":        "2h",
	}
	for k, v := range extra {
		data[k] = v
	}
	e.req(t, logical.CreateOperation, "roles/"+name, data)
}
