// Package konnect is a minimal client for the Kong Konnect Identity API v3,
// covering only the calls needed to vend system-account access tokens.
package konnect

import "time"

// SystemAccount is a Konnect system account.
type SystemAccount struct {
	ID             string    `json:"id"`
	Name           string    `json:"name"`
	Description    string    `json:"description"`
	KonnectManaged bool      `json:"konnect_managed"`
	CreatedAt      time.Time `json:"created_at"`
	UpdatedAt      time.Time `json:"updated_at"`
}

// CreateSystemAccountRequest is the body of POST /v3/system-accounts.
type CreateSystemAccountRequest struct {
	Name           string `json:"name"`
	Description    string `json:"description"`
	KonnectManaged bool   `json:"konnect_managed"`
}

// AccessToken is a system account access token (SPAT). Token is only set in
// the response to a create call.
type AccessToken struct {
	ID         string     `json:"id"`
	Name       string     `json:"name"`
	Token      string     `json:"token,omitempty"`
	CreatedAt  time.Time  `json:"created_at"`
	UpdatedAt  time.Time  `json:"updated_at"`
	ExpiresAt  time.Time  `json:"expires_at"`
	LastUsedAt *time.Time `json:"last_used_at,omitempty"`
}

// CreateAccessTokenRequest is the body of POST /v3/system-accounts/{id}/access-tokens.
type CreateAccessTokenRequest struct {
	Name      string    `json:"name"`
	ExpiresAt time.Time `json:"expires_at"`
}

// RoleAssignment is the body of POST /v3/system-accounts/{id}/assigned-roles,
// and the shape a plugin role stores.
type RoleAssignment struct {
	RoleName       string   `json:"role_name"`
	EntityTypeName string   `json:"entity_type_name"`
	EntityIDs      []string `json:"entity_ids,omitempty"`
	EntityRegion   string   `json:"entity_region"`
}

// AssignedRole is a role assigned to a system account.
type AssignedRole struct {
	ID             string   `json:"id"`
	RoleName       string   `json:"role_name"`
	EntityID       string   `json:"entity_id,omitempty"`
	EntityIDs      []string `json:"entity_ids,omitempty"`
	EntityTypeName string   `json:"entity_type_name"`
	EntityRegion   string   `json:"entity_region"`
}

type collection[T any] struct {
	Data []T `json:"data"`
}
