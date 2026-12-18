# AGENTS.md

This is a secrets engine for Vault and OpenBao. It vends Kong Konnect system account access tokens (SPATs), with one dynamic system account per lease.

## Commands
- `make test`: unit tests, with `-race`, against `internal/konnect/fake`. No credentials needed.
- `make lint`: runs `go vet` and checks gofmt.
- `make vuln`: runs govulncheck with the `toolchain` from `go.mod`, which is what releases are built with. CI runs it on PRs, pushes to main and weekly.
- `make dev-bao` / `make dev-vault`: end-to-end smoke test on a real dev server with the fake Konnect API.
- `scripts/dev.sh <bao|vault> container`: the same smoke test in the official image, using podman or docker.
- `KONNECT_TOKEN=… make dev-bootstrap [SERVER=bao|vault]`: leaves a dev server running against real Konnect, with a bootstrapped admin system account and a read-only role at `konnect/roles/readonly`. `make dev-down` cleans up. `KONNECT_TOKEN` is an Org Admin's `kpat_` or `spat_`.
- `KONNECT_TOKEN=… KONNECT_TEAM_ID=… make testacc`: runs against real Konnect and creates and deletes one account.
- `scripts/release.sh vX.Y.Z`: builds release zips and checksums into `dist/`. The release workflow runs this on every `v*` tag.
- `scripts/verify-release.sh vX.Y.Z bao|vault`: registers the released Linux binary with its published hash and enables it at that version.

## Layout
- `backend.go`: the factory, client cache (reset on `config` invalidation), and WAL and secret wiring.
- `path_config.go`, `path_config_rotate.go`: the admin token. Storage is seal-wrapped, and the token is never read back.
- `path_roles.go`: role CRUD. `assigned_roles` accepts a JSON string or a list of objects.
- `path_creds.go`: issues credentials. The steps are: WAL by name, create the account, WAL by ID (then drop the name entry), assign roles, add teams, create the SPAT, delete the WAL. `provision` documents when the WAL is kept and when it is cleared.
- `secret_account.go`: renew is bounded by the max TTL stored at issue time. Revoke deletes the account.
- `wal.go`: rollback deletes an orphaned account by ID. It falls back to an exact, unambiguous name match only when the create's response was lost.
- `internal/konnect`: a hand-written Identity API v3 client. `fake/` holds an in-memory server for tests.
- `tools/konnect-fake`: a standalone fake used by `scripts/dev.sh`.

## Constraints to preserve
- Build against `hashicorp/vault/sdk` only. Don't import Vault Enterprise-only or OpenBao-only APIs: one binary must run on both.
- Don't pass a `TLSProviderFunc` in `main.go`. Both servers use automatic mTLS for plugins.
- SPAT `expires_at` can't be changed and is capped at 365 days. A lease max TTL must never exceed the token expiry.
- Renew must use the TTLs stored in the lease's internal data, not the current role.
- Don't log tokens, and don't put query strings in errors: `APIError` strips them.
- Treat 404 on delete as success, because revoke and rollback must be idempotent. The exception is revoke: when the lease's `base_url` or `admin_system_account_id` differs from the current config, a 404 is an error.
- Rollback deletes by account ID whenever the ID is known. By-name rollback deletes only one exact, non-managed match. Never relax this.
- Never return a credential whose WAL entry is still in storage. Rollback would delete it.
- Don't retry POSTs except on 429 or when the connection was never made (`retryPolicy` in `internal/konnect/client.go`).
- Name templates must render unique names (`checkNameTemplate`). Over-long names are cut with a hash suffix, never plainly truncated.
- `config` writes and deletes, and `rotate-root`, hold `b.lock` from read to write.
- Plugin versions must be semver, or Vault and OpenBao refuse to enable the plugin. Never let `VERSION` become a bare commit hash.
- Each failure mode found in code review has a regression test in `hardening_test.go`. Keep those tests failing-without-fix: the race test forces its interleaving with `slowAPI`.
