package konnectsecrets

import (
	"strings"
	"testing"

	"github.com/hashicorp/vault/sdk/logical"
)

func TestRoles(t *testing.T) {
	e := newTestEnv(t)
	e.writeRole(t, "ci", nil)

	resp := e.req(t, logical.ReadOperation, "roles/ci", nil)
	if resp.Data["ttl"] != int64(1800) || resp.Data["max_ttl"] != int64(7200) {
		t.Fatalf("unexpected ttls: %v", resp.Data)
	}

	// API-style list of objects is accepted too.
	e.req(t, logical.CreateOperation, "roles/api", map[string]any{
		"assigned_roles": []any{map[string]any{
			"role_name": "Admin", "entity_type_name": "APIs", "entity_ids": []any{"*"}, "entity_region": "*",
		}},
	})

	resp = e.req(t, logical.ListOperation, "roles/", nil)
	if keys := resp.Data["keys"].([]string); len(keys) != 2 {
		t.Fatalf("expected 2 roles, got %v", keys)
	}

	// Update keeps fields that were not sent.
	e.req(t, logical.UpdateOperation, "roles/ci", map[string]any{"ttl": "10m"})
	r, _ := getRole(t.Context(), e.storage, "ci")
	if len(r.AssignedRoles) != 1 || len(r.TeamIDs) != 1 || r.TTL.Minutes() != 10 {
		t.Fatalf("update lost fields: %+v", r)
	}

	e.req(t, logical.DeleteOperation, "roles/api", nil)
	if resp := e.req(t, logical.ReadOperation, "roles/api", nil); resp != nil {
		t.Fatal("role still exists after delete")
	}
}

func TestRoleValidation(t *testing.T) {
	e := newTestEnv(t)
	cases := map[string]struct {
		data map[string]any
		want string
	}{
		"nothing granted": {map[string]any{"ttl": "1h"}, "at least one"},
		"bad json":        {map[string]any{"assigned_roles": `[{`}, "invalid JSON"},
		"no role_name":    {map[string]any{"assigned_roles": `[{"entity_type_name":"APIs","entity_ids":["*"],"entity_region":"us"}]`}, "role_name"},
		"bad region":      {map[string]any{"assigned_roles": `[{"role_name":"Viewer","entity_type_name":"APIs","entity_ids":["*"],"entity_region":"mars"}]`}, "entity_region"},
		"bad entity id":   {map[string]any{"assigned_roles": `[{"role_name":"Viewer","entity_type_name":"APIs","entity_ids":["nope"],"entity_region":"us"}]`}, "not a UUID"},
		"bad team":        {map[string]any{"team_ids": "team-a"}, "not a UUID"},
		"max_ttl too big": {map[string]any{"team_ids": testTeamID, "max_ttl": "9000h"}, "cannot exceed"},
		"ttl > max":       {map[string]any{"team_ids": testTeamID, "ttl": "2h", "max_ttl": "1h"}, "greater than"},
		"bad template":    {map[string]any{"team_ids": testTeamID, "name_template": "{{ .Nope"}, "name_template"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			resp, err := e.try(logical.CreateOperation, "roles/x", tc.data)
			if err != nil {
				t.Fatal(err)
			}
			if resp == nil || !resp.IsError() || !strings.Contains(resp.Error().Error(), tc.want) {
				t.Fatalf("want error containing %q, got %v", tc.want, resp)
			}
		})
	}
}

func TestRenderName(t *testing.T) {
	got, err := renderName(defaultNameTemplate, nameData{Prefix: "vault", RoleName: "CI Deployer", DisplayName: "kubernetes-default/ci"})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(got, "vault-ci-deployer-kubernetes-default-ci-") || len(got) != len("vault-ci-deployer-kubernetes-default-ci-")+8 {
		t.Fatalf("unexpected name %q", got)
	}
}

func TestRenderDescriptionOmitsEmptyEntity(t *testing.T) {
	with, _ := renderDescription(defaultDescriptionTemplate, nameData{RoleName: "r", DisplayName: "d", EntityID: "e1", MountAccessor: "m"})
	without, _ := renderDescription(defaultDescriptionTemplate, nameData{RoleName: "r", DisplayName: "d", MountAccessor: "m"})
	if !strings.Contains(with, "(entity e1, mount m)") || !strings.Contains(without, "(mount m)") {
		t.Fatalf("got %q and %q", with, without)
	}
}
