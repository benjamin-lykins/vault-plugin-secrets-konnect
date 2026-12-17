# Changelog

## v0.1.2

### Security
- Release binaries are now built with Go 1.26.12 (`toolchain go1.26.12` in `go.mod`). v0.1.1 and earlier were built with Go 1.26.0, whose standard library has reachable vulnerabilities in `net/http`, `crypto/x509` and `mime/multipart`.
- Upgraded `golang.org/x/net` to v0.65.0, `golang.org/x/crypto` to v0.62.0 and `go.opentelemetry.io/otel` to v1.48.0. `govulncheck` now reports no vulnerabilities.

### Added
- `make dev-bootstrap [SERVER=bao|vault]` starts a dev server wired to real Konnect: it creates a dedicated admin system account, configures and rotates the engine's token, and writes a read-only role. `make dev-down` cleans it up.
- `docs/tutorial-vault.md`: a step-by-step tutorial for Vault, run end to end on Vault 2.2.2 against the fake Konnect API. It covers the Vault-only steps: enabling the audit device through the API, and tuning a mount to a new plugin version before reloading it.

### Fixed
- `docs/tutorial-openbao.md`: the upgrade steps now tune the mount to the new plugin version before reloading. Reloading first fails with `checksums did not match` and takes the mount offline until it is tuned.

## v0.1.1

### Added
- A release workflow. Pushing a `v*` tag runs lint and tests, then builds zips for linux, darwin and windows (amd64, plus arm64 on linux and darwin), with `SHA256SUMS` and `PLUGIN_SHA256SUMS`. It checks that the released Linux binary registers and enables on both Vault and OpenBao at the tagged version, then publishes a GitHub release with notes from this file.
- `scripts/release.sh` and `scripts/verify-release.sh` run the same build and check locally.

## v0.1.0

### Fixed
- Untagged builds reported a bare commit hash as their version, so Vault and OpenBao refused to enable them. They now report `v0.0.0-dev+<sha>`.

### Fixed (from code review)
- WAL rollback could delete another lease's account when names collided. Rollback now deletes by account ID. By-name rollback, used only when the create's response was lost, deletes only one exact match. Name templates must render unique names, and over-long names keep a hash suffix instead of being cut.
- A failed request no longer leaves its WAL entry behind when cleanup succeeded.
- A credential is no longer returned when its WAL entry can't be removed. Before, rollback would delete that account while the lease was live.
- Create requests (POST) are no longer retried after a 5xx or a lost response. Before, a retry could create a second, untracked admin token during `rotate-root`.
- Revoke no longer reports success on a 404 when `config` points at a different Konnect org than the lease was issued under.
- `config` writes now share `rotate-root`'s lock, so a concurrent write can't save the token rotation just deleted.
- The token expiry is rounded up, and the lease max TTL is capped at the time left on the token, so the token can't expire before the lease.
- Name lookups follow pagination and match names exactly.
- Removed a redundant `MaxTTL` override in renew. Vault core already applies the mount's current max lease TTL.

### Added
- A dynamic Konnect system account per lease, with role assignments, team memberships and an access token. Revoking the lease deletes the account.
- `config`, with a seal-wrapped admin token that is checked against Konnect on write.
- `config/rotate-root`, which rotates the admin token, checks the new token, and then deletes the old one.
- `roles/:name`, with `assigned_roles`, `team_ids`, `ttl`, `max_ttl`, and name and description templates.
- WAL rollback for accounts that were only partly created.
- Retries with backoff: `429` for every request; `5xx` and network errors only for reads and deletes.
- One binary that is tested on OpenBao 2.7.3 and Vault 2.2.2.
