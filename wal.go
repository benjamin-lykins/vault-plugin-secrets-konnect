package konnectsecrets

import (
	"context"
	"fmt"
	"time"

	"github.com/hashicorp/vault/sdk/logical"
	"github.com/mitchellh/mapstructure"

	"github.com/benjamin-lykins/vault-plugin-secrets-konnect/internal/konnect"
)

const (
	walKindSystemAccount = "system_account"
	// Long enough that a slow but healthy creds request is never rolled back
	// underneath itself.
	walRollbackMinAge = 10 * time.Minute
)

// walSystemAccount records a system account that may exist without a lease.
// ID is set once Konnect has answered the create; before that only the
// generated name is known.
type walSystemAccount struct {
	Name string `json:"name" mapstructure:"name"`
	ID   string `json:"id,omitempty" mapstructure:"id"`
}

func (b *backend) walRollback(ctx context.Context, req *logical.Request, kind string, data any) error {
	if kind != walKindSystemAccount {
		return fmt.Errorf("unknown WAL entry kind %q", kind)
	}
	var entry walSystemAccount
	if err := mapstructure.Decode(data, &entry); err != nil {
		return err
	}
	client, err := b.getClient(ctx, req.Storage)
	if err != nil {
		return err
	}

	if entry.ID != "" {
		if err := client.DeleteSystemAccount(ctx, entry.ID); err != nil && !konnect.IsNotFound(err) {
			return fmt.Errorf("rolling back system account %s: %w", entry.ID, err)
		}
		b.Logger().Info("rolled back orphaned system account", "system_account_id", entry.ID, "name", entry.Name)
		return nil
	}
	if entry.Name == "" {
		return nil
	}

	// The create's response was lost, so find the account by name. Names are
	// unique by construction (see renderName), but never delete when that
	// does not hold: an extra orphan is better than removing a live lease's
	// account.
	accounts, err := client.ListSystemAccountsByName(ctx, entry.Name)
	if err != nil {
		return err
	}
	var candidates []konnect.SystemAccount
	for _, a := range accounts {
		if !a.KonnectManaged {
			candidates = append(candidates, a)
		}
	}
	switch len(candidates) {
	case 0:
		return nil
	case 1:
		if err := client.DeleteSystemAccount(ctx, candidates[0].ID); err != nil && !konnect.IsNotFound(err) {
			return fmt.Errorf("rolling back system account %s: %w", candidates[0].ID, err)
		}
		b.Logger().Info("rolled back orphaned system account", "system_account_id", candidates[0].ID, "name", entry.Name)
		return nil
	default:
		b.Logger().Error("not rolling back: several system accounts share the name, delete the orphan by hand", "name", entry.Name, "count", len(candidates))
		return nil
	}
}
