package konnectsecrets

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/hashicorp/vault/sdk/framework"
	"github.com/hashicorp/vault/sdk/logical"

	"github.com/benjamin-lykins/vault-plugin-secrets-konnect/internal/konnect"
)

func pathCreds(b *backend) *framework.Path {
	return &framework.Path{
		Pattern: "creds/" + framework.GenericNameRegex("name"),
		DisplayAttrs: &framework.DisplayAttributes{
			OperationPrefix: "konnect",
			OperationVerb:   "generate",
			OperationSuffix: "credentials",
		},
		Fields: map[string]*framework.FieldSchema{
			"name": {
				Type:        framework.TypeLowerCaseString,
				Description: "Name of the role.",
				Required:    true,
			},
		},
		Operations: map[logical.Operation]framework.OperationHandler{
			logical.ReadOperation: &framework.PathOperation{Callback: b.pathCredsRead},
		},
		HelpSynopsis: "Issue a Konnect system account access token for a role.",
		HelpDescription: `Creates a new Konnect system account with the role's role assignments and
team memberships, and returns an access token for it. Revoking the lease
deletes the system account.`,
	}
}

// leaseTTLs works out a lease's TTL and max TTL from the role and the mount,
// capped at Konnect's token lifetime limit.
func (b *backend) leaseTTLs(role *konnectRole) (ttl, maxTTL time.Duration) {
	sys := b.System()
	maxTTL = role.MaxTTL
	if maxTTL == 0 || maxTTL > sys.MaxLeaseTTL() {
		maxTTL = sys.MaxLeaseTTL()
	}
	if maxTTL > maxSPATLifetime {
		maxTTL = maxSPATLifetime
	}
	ttl = role.TTL
	if ttl == 0 {
		ttl = sys.DefaultLeaseTTL()
	}
	if ttl > maxTTL {
		ttl = maxTTL
	}
	return ttl, maxTTL
}

func (b *backend) pathCredsRead(ctx context.Context, req *logical.Request, d *framework.FieldData) (*logical.Response, error) {
	roleName := d.Get("name").(string)
	role, err := getRole(ctx, req.Storage, roleName)
	if err != nil {
		return nil, err
	}
	if role == nil {
		return logical.ErrorResponse("role %q does not exist", roleName), nil
	}
	cfg, err := getConfig(ctx, req.Storage)
	if err != nil {
		return nil, err
	}
	if cfg == nil {
		return logical.ErrorResponse(errNotConfigured.Error()), nil
	}
	client, err := b.getClient(ctx, req.Storage)
	if err != nil {
		return nil, err
	}

	nd := nameData{
		Prefix:        cfg.NamePrefix,
		RoleName:      roleName,
		DisplayName:   req.DisplayName,
		EntityID:      req.EntityID,
		MountAccessor: req.MountAccessor,
	}
	name, err := renderName(role.NameTemplate, nd)
	if err != nil {
		return nil, fmt.Errorf("rendering name_template: %w", err)
	}
	desc, err := renderDescription(role.DescriptionTemplate, nd)
	if err != nil {
		return nil, fmt.Errorf("rendering description_template: %w", err)
	}

	ttl, maxTTL := b.leaseTTLs(role)
	// Round the expiry up so the token never dies before the lease's max TTL,
	// which Vault measures from a moment after this.
	expiresAt := time.Now().UTC().Add(maxTTL).Truncate(time.Second).Add(time.Second)

	acct, token, err := b.provision(ctx, req.Storage, client, role, name, desc, expiresAt)
	if err != nil {
		return nil, err
	}

	// The lease cannot outlive the token. Vault measures MaxTTL from the issue
	// time, which is now or later, so time remaining on the token is a safe cap.
	if left := time.Until(token.ExpiresAt).Truncate(time.Second); left < maxTTL {
		maxTTL = left
	}
	if ttl > maxTTL {
		ttl = maxTTL
	}

	resp := b.Secret(secretSystemAccountType).Response(
		map[string]any{
			"token":               token.Token,
			"token_id":            token.ID,
			"system_account_id":   acct.ID,
			"system_account_name": acct.Name,
			"expires_at":          token.ExpiresAt.UTC().Format(time.RFC3339),
		},
		map[string]any{
			"system_account_id":   acct.ID,
			"system_account_name": acct.Name,
			"role":                roleName,
			"ttl":                 int64(ttl.Seconds()),
			"max_ttl":             int64(maxTTL.Seconds()),
			// Which Konnect org the account lives in, so revoke can tell a
			// genuine "already deleted" from "asking the wrong org".
			"base_url":                cfg.BaseURL,
			"admin_system_account_id": cfg.SystemAccountID,
		},
	)
	resp.Secret.TTL = ttl
	resp.Secret.MaxTTL = maxTTL
	return resp, nil
}

// provision creates the system account, grants it the role's access and
// mints its token, keeping a WAL entry for as long as an account could exist
// without a lease:
//
//   - before creating, a WAL entry with the (unique) name, in case the create
//     succeeds but its response is lost
//   - once created, a WAL entry with the account id, so rollback deletes by id
//   - on failure, the account is deleted; the WAL entry stays only if that
//     delete failed or the create's outcome is unknown
//   - on success, the WAL entry is removed; if that fails the account is
//     deleted and an error returned, since rollback would otherwise remove an
//     account a caller holds a lease on
func (b *backend) provision(ctx context.Context, s logical.Storage, c konnect.API, role *konnectRole, name, desc string, expiresAt time.Time) (*konnect.SystemAccount, *konnect.AccessToken, error) {
	nameWAL, err := framework.PutWAL(ctx, s, walKindSystemAccount, &walSystemAccount{Name: name})
	if err != nil {
		return nil, nil, fmt.Errorf("writing WAL entry: %w", err)
	}

	acct, err := c.CreateSystemAccount(ctx, konnect.CreateSystemAccountRequest{Name: name, Description: desc})
	if err != nil {
		if definitelyNotCreated(err) {
			b.deleteWAL(ctx, s, nameWAL)
		}
		return nil, nil, fmt.Errorf("creating system account: %w", err)
	}

	idWAL, err := framework.PutWAL(ctx, s, walKindSystemAccount, &walSystemAccount{Name: name, ID: acct.ID})
	if err != nil {
		// The name entry still covers the account.
		return nil, nil, b.cleanup(ctx, s, c, acct.ID, nameWAL, "writing WAL entry", err)
	}
	// Best effort: if this fails, two entries point at the same account and
	// rollback deletes it once.
	b.deleteWAL(ctx, s, nameWAL)

	for _, ra := range role.AssignedRoles {
		if _, err := c.AssignRole(ctx, acct.ID, ra); err != nil {
			return nil, nil, b.cleanup(ctx, s, c, acct.ID, idWAL, fmt.Sprintf("assigning role %q on %q", ra.RoleName, ra.EntityTypeName), err)
		}
	}
	for _, team := range role.TeamIDs {
		if err := c.AddToTeam(ctx, team, acct.ID); err != nil && !konnect.IsConflict(err) {
			return nil, nil, b.cleanup(ctx, s, c, acct.ID, idWAL, fmt.Sprintf("adding to team %s", team), err)
		}
	}
	token, err := c.CreateAccessToken(ctx, acct.ID, konnect.CreateAccessTokenRequest{Name: name, ExpiresAt: expiresAt})
	if err != nil {
		return nil, nil, b.cleanup(ctx, s, c, acct.ID, idWAL, "creating access token", err)
	}

	if err := framework.DeleteWAL(ctx, s, idWAL); err != nil {
		return nil, nil, b.cleanup(ctx, s, c, acct.ID, idWAL, "removing WAL entry", err)
	}
	return acct, token, nil
}

// cleanup deletes a half-built account. It removes the WAL entry if the delete
// worked and keeps it for rollback if not, then returns the error to report.
func (b *backend) cleanup(ctx context.Context, s logical.Storage, c konnect.API, accountID, walID, step string, cause error) error {
	if err := c.DeleteSystemAccount(ctx, accountID); err != nil && !konnect.IsNotFound(err) {
		b.Logger().Error("failed to delete partially created system account; WAL rollback will retry", "system_account_id", accountID, "error", err)
		return fmt.Errorf("%s: %w (cleanup of system account %s also failed: %v)", step, cause, accountID, err)
	}
	b.deleteWAL(ctx, s, walID)
	return fmt.Errorf("%s: %w", step, cause)
}

func (b *backend) deleteWAL(ctx context.Context, s logical.Storage, id string) {
	if err := framework.DeleteWAL(ctx, s, id); err != nil {
		b.Logger().Warn("failed to delete WAL entry; rollback will handle it", "wal_id", id, "error", err)
	}
}

// definitelyNotCreated reports whether a failed create left nothing behind: a
// 4xx means Konnect rejected the request. A 5xx or transport error might have
// come after the account was committed.
func definitelyNotCreated(err error) bool {
	var apiErr *konnect.APIError
	return errors.As(err, &apiErr) && apiErr.StatusCode >= 400 && apiErr.StatusCode < 500
}
