package konnectsecrets

import (
	"context"
	"encoding/json"
	"fmt"
	"regexp"
	"slices"
	"time"

	"github.com/hashicorp/vault/sdk/framework"
	"github.com/hashicorp/vault/sdk/logical"

	"github.com/benjamin-lykins/vault-plugin-secrets-konnect/internal/konnect"
)

const rolePrefix = "roles/"

// Regions documented for entity_region in the Identity API v3.
var validRegions = []string{"us", "eu", "au", "me", "in", "sg", "*"}

var uuidRe = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)

type konnectRole struct {
	AssignedRoles       []konnect.RoleAssignment `json:"assigned_roles"`
	TeamIDs             []string                 `json:"team_ids"`
	TTL                 time.Duration            `json:"ttl"`
	MaxTTL              time.Duration            `json:"max_ttl"`
	NameTemplate        string                   `json:"name_template"`
	DescriptionTemplate string                   `json:"description_template"`
}

func getRole(ctx context.Context, s logical.Storage, name string) (*konnectRole, error) {
	entry, err := s.Get(ctx, rolePrefix+name)
	if err != nil || entry == nil {
		return nil, err
	}
	r := new(konnectRole)
	if err := entry.DecodeJSON(r); err != nil {
		return nil, fmt.Errorf("decoding role %q: %w", name, err)
	}
	return r, nil
}

func pathRoles(b *backend) []*framework.Path {
	return []*framework.Path{
		{
			Pattern: "roles/?$",
			DisplayAttrs: &framework.DisplayAttributes{
				OperationPrefix: "konnect",
				OperationSuffix: "roles",
			},
			Operations: map[logical.Operation]framework.OperationHandler{
				logical.ListOperation: &framework.PathOperation{Callback: b.pathRoleList},
			},
			HelpSynopsis: "List Konnect roles.",
		},
		{
			Pattern: "roles/" + framework.GenericNameRegex("name"),
			DisplayAttrs: &framework.DisplayAttributes{
				OperationPrefix: "konnect",
				OperationSuffix: "role",
			},
			Fields: map[string]*framework.FieldSchema{
				"name": {
					Type:        framework.TypeLowerCaseString,
					Description: "Name of the role.",
					Required:    true,
				},
				"assigned_roles": {
					Type: framework.TypeSlice,
					Description: `Konnect roles to assign to each issued system account, as a JSON list of objects:
[{"role_name": "Viewer", "entity_type_name": "Control Planes", "entity_ids": ["<uuid>"], "entity_region": "us"}].
entity_ids may be ["*"] for all entities of that type.`,
				},
				"team_ids": {
					Type:        framework.TypeCommaStringSlice,
					Description: "Konnect team IDs to add each issued system account to.",
				},
				"ttl": {
					Type:        framework.TypeDurationSecond,
					Description: "Default lease TTL. Defaults to the mount's default lease TTL.",
				},
				"max_ttl": {
					Type:        framework.TypeDurationSecond,
					Description: "Maximum lease TTL, and the expiry set on the Konnect token. Defaults to the mount's max lease TTL, capped at 365 days.",
				},
				"name_template": {
					Type:        framework.TypeString,
					Description: "Template for system account names. Fields: .Prefix, .RoleName, .DisplayName, .EntityID, .MountAccessor.",
					Default:     defaultNameTemplate,
				},
				"description_template": {
					Type:        framework.TypeString,
					Description: "Template for system account descriptions. Same fields as name_template.",
					Default:     defaultDescriptionTemplate,
				},
			},
			Operations: map[logical.Operation]framework.OperationHandler{
				logical.ReadOperation:   &framework.PathOperation{Callback: b.pathRoleRead},
				logical.CreateOperation: &framework.PathOperation{Callback: b.pathRoleWrite},
				logical.UpdateOperation: &framework.PathOperation{Callback: b.pathRoleWrite},
				logical.DeleteOperation: &framework.PathOperation{Callback: b.pathRoleDelete},
			},
			ExistenceCheck: b.pathRoleExists,
			HelpSynopsis:   "Manage roles that define what issued Konnect system accounts can do.",
			HelpDescription: `A role sets the Konnect role assignments and team memberships given to
each system account issued from creds/<name>, and the lease TTLs.`,
		},
	}
}

func (b *backend) pathRoleExists(ctx context.Context, req *logical.Request, d *framework.FieldData) (bool, error) {
	r, err := getRole(ctx, req.Storage, d.Get("name").(string))
	return r != nil, err
}

func (b *backend) pathRoleList(ctx context.Context, req *logical.Request, _ *framework.FieldData) (*logical.Response, error) {
	keys, err := req.Storage.List(ctx, rolePrefix)
	if err != nil {
		return nil, err
	}
	return logical.ListResponse(keys), nil
}

func (b *backend) pathRoleRead(ctx context.Context, req *logical.Request, d *framework.FieldData) (*logical.Response, error) {
	r, err := getRole(ctx, req.Storage, d.Get("name").(string))
	if err != nil || r == nil {
		return nil, err
	}
	return &logical.Response{Data: map[string]any{
		"assigned_roles":       r.AssignedRoles,
		"team_ids":             r.TeamIDs,
		"ttl":                  int64(r.TTL.Seconds()),
		"max_ttl":              int64(r.MaxTTL.Seconds()),
		"name_template":        r.NameTemplate,
		"description_template": r.DescriptionTemplate,
	}}, nil
}

func (b *backend) pathRoleWrite(ctx context.Context, req *logical.Request, d *framework.FieldData) (*logical.Response, error) {
	name := d.Get("name").(string)
	r, err := getRole(ctx, req.Storage, name)
	if err != nil {
		return nil, err
	}
	if r == nil {
		r = &konnectRole{}
	}
	create := req.Operation == logical.CreateOperation

	if raw, ok := d.GetOk("assigned_roles"); ok {
		roles, err := parseAssignedRoles(raw.([]any))
		if err != nil {
			return logical.ErrorResponse("assigned_roles: %s", err), nil
		}
		r.AssignedRoles = roles
	}
	if v, ok := d.GetOk("team_ids"); ok {
		r.TeamIDs = v.([]string)
	}
	if v, ok := d.GetOk("ttl"); ok {
		r.TTL = time.Duration(v.(int)) * time.Second
	}
	if v, ok := d.GetOk("max_ttl"); ok {
		r.MaxTTL = time.Duration(v.(int)) * time.Second
	}
	if _, ok := d.GetOk("name_template"); ok || create {
		r.NameTemplate = d.Get("name_template").(string)
	}
	if _, ok := d.GetOk("description_template"); ok || create {
		r.DescriptionTemplate = d.Get("description_template").(string)
	}

	if len(r.AssignedRoles) == 0 && len(r.TeamIDs) == 0 {
		return logical.ErrorResponse("a role needs at least one of assigned_roles or team_ids, or issued accounts could do nothing"), nil
	}
	for _, t := range r.TeamIDs {
		if !uuidRe.MatchString(t) {
			return logical.ErrorResponse("team_ids: %q is not a UUID", t), nil
		}
	}
	if r.MaxTTL > maxSPATLifetime {
		return logical.ErrorResponse("max_ttl cannot exceed %s, the longest lifetime Konnect allows for a system account access token", maxSPATLifetime), nil
	}
	if r.MaxTTL != 0 && r.TTL > r.MaxTTL {
		return logical.ErrorResponse("ttl cannot be greater than max_ttl"), nil
	}
	sample := nameData{Prefix: "vault", RoleName: name, DisplayName: "token", EntityID: "entity", MountAccessor: "mount"}
	if err := checkNameTemplate(r.NameTemplate, sample); err != nil {
		return logical.ErrorResponse("name_template: %s", err), nil
	}
	if _, err := renderDescription(r.DescriptionTemplate, sample); err != nil {
		return logical.ErrorResponse("description_template: %s", err), nil
	}

	entry, err := logical.StorageEntryJSON(rolePrefix+name, r)
	if err != nil {
		return nil, err
	}
	if err := req.Storage.Put(ctx, entry); err != nil {
		return nil, err
	}

	var resp *logical.Response
	sysMax := b.System().MaxLeaseTTL()
	if r.MaxTTL == 0 && sysMax > maxSPATLifetime {
		resp = &logical.Response{}
		resp.AddWarning(fmt.Sprintf("max_ttl is unset and the mount's max lease TTL (%s) exceeds Konnect's token limit; credentials will be capped at %s", sysMax, maxSPATLifetime))
	}
	return resp, nil
}

func (b *backend) pathRoleDelete(ctx context.Context, req *logical.Request, d *framework.FieldData) (*logical.Response, error) {
	return nil, req.Storage.Delete(ctx, rolePrefix+d.Get("name").(string))
}

// parseAssignedRoles accepts what TypeSlice hands over: a list of objects
// from the API, or a single JSON string (the CLI's assigned_roles=@file.json)
// that WeakDecode wrapped in a one-element list.
func parseAssignedRoles(raw []any) ([]konnect.RoleAssignment, error) {
	var items []any
	for _, v := range raw {
		s, ok := v.(string)
		if !ok {
			items = append(items, v)
			continue
		}
		var decoded any
		if err := json.Unmarshal([]byte(s), &decoded); err != nil {
			return nil, fmt.Errorf("invalid JSON: %w", err)
		}
		if list, ok := decoded.([]any); ok {
			items = append(items, list...)
		} else {
			items = append(items, decoded)
		}
	}

	b, err := json.Marshal(items)
	if err != nil {
		return nil, err
	}
	var out []konnect.RoleAssignment
	if err := json.Unmarshal(b, &out); err != nil {
		return nil, fmt.Errorf("each entry must be an object with role_name, entity_type_name, entity_ids and entity_region: %w", err)
	}
	for i, ra := range out {
		switch {
		case ra.RoleName == "":
			return nil, fmt.Errorf("entry %d: role_name is required", i)
		case ra.EntityTypeName == "":
			return nil, fmt.Errorf("entry %d: entity_type_name is required", i)
		case len(ra.EntityIDs) == 0:
			return nil, fmt.Errorf("entry %d: entity_ids is required (use [\"*\"] for all)", i)
		case !slices.Contains(validRegions, ra.EntityRegion):
			return nil, fmt.Errorf("entry %d: entity_region must be one of %v", i, validRegions)
		}
		for _, id := range ra.EntityIDs {
			if id != "*" && !uuidRe.MatchString(id) {
				return nil, fmt.Errorf("entry %d: entity id %q is not a UUID or \"*\"", i, id)
			}
		}
	}
	return out, nil
}
