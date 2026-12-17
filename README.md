# vault-plugin-secrets-konnect

This secrets engine works with both **HashiCorp Vault** and **OpenBao**. It issues short-lived [Kong Konnect system account access tokens](https://developer.konghq.com/konnect-api/#system-accounts-and-access-tokens) (`spat_…`) to workloads that authenticate with their own identity.

```
 workload ──(k8s SA / GitHub OIDC / cloud IAM)──▶ Vault or OpenBao auth method
                                                     │ policy: read konnect/creds/<role>
                                                     ▼
                                   konnect secrets engine (this plugin)
                                                     │ admin token
                                                     ▼
                     Konnect: new system account + role/team grants + SPAT
```

Each credential gets **its own system account**. The account has the role's Konnect role assignments and team memberships, and one access token whose `expires_at` equals the lease's max TTL. When the lease is revoked or expires, the plugin deletes the account, which also kills the token.

## Why workload identity happens at Vault, not Konnect

Konnect has no OIDC federation or token-exchange endpoint, so a workload can't trade its own JWT for a Konnect token. This plugin fills that gap:

- Workloads log in to Vault or OpenBao with an identity they already have: Kubernetes, JWT/OIDC (GitHub Actions, GitLab), AWS, GCP or Azure auth.
- Policies decide which roles each workload can read.
- Only the plugin holds a long-lived Konnect credential, and it can rotate that credential itself (see [Admin token rotation](#admin-token-rotation)).

Every account description records the issuing role, display name, entity ID and mount. You can trace any account in the Konnect audit logs back to the workload that requested it.

## Compatibility

There is one binary, built against `github.com/hashicorp/vault/sdk`. Both servers run it over the shared plugin gRPC protocol with automatic mTLS. It has been tested on:

| Server  | Version tested |
|---------|----------------|
| OpenBao | 2.7.3          |
| Vault   | 2.2.2          |

The full flow has also been run against a live Konnect org (Identity API v3) on OpenBao 2.7.3: issue, check the token's permissions, renew, revoke, and `rotate-root`. Vault was tested only against the fake Konnect API.

## Install

### From a release

Each [release](../../releases) has a zip per platform: linux, darwin and windows, for amd64, plus arm64 on linux and darwin. It also has two checksum files:

- `SHA256SUMS`, for verifying the zips you download
- `PLUGIN_SHA256SUMS`, which holds the hash of each binary. This is the value `plugin register -sha256` needs, and it differs from the zip's hash.

```sh
V=v0.1.2 OS=linux ARCH=amd64
gh release download "$V" -R benjamin-lykins/vault-plugin-secrets-konnect \
  -p "*_${OS}_${ARCH}.zip" -p SHA256SUMS -p PLUGIN_SHA256SUMS
sha256sum --check --ignore-missing SHA256SUMS
unzip vault-plugin-secrets-konnect_${V}_${OS}_${ARCH}.zip vault-plugin-secrets-konnect -d <plugin_directory>
SHA=$(awk -v p="${OS}_${ARCH}/vault-plugin-secrets-konnect" '$2 == p {print $1}' PLUGIN_SHA256SUMS)

vault plugin register -sha256="$SHA" -version="$V" secret vault-plugin-secrets-konnect   # or: bao ...
vault secrets enable -path=konnect -plugin-version="$V" vault-plugin-secrets-konnect
```

### From source

```sh
make build                     # bin/vault-plugin-secrets-konnect
SHA=$(make -s sha256)
cp bin/vault-plugin-secrets-konnect <plugin_directory>/

# Vault
vault plugin register -sha256="$SHA" secret vault-plugin-secrets-konnect
vault secrets enable -path=konnect vault-plugin-secrets-konnect

# OpenBao: same commands with `bao`
bao plugin register -sha256="$SHA" secret vault-plugin-secrets-konnect
bao secrets enable -path=konnect vault-plugin-secrets-konnect
```

Build for your server's platform, for example `make build GOOS=linux GOARCH=amd64`.

For a step-by-step walkthrough, from an empty server to a workload reading tokens, see [docs/tutorial-vault.md](docs/tutorial-vault.md) for Vault or [docs/tutorial-openbao.md](docs/tutorial-openbao.md) for OpenBao.

## Configure

The admin token has to be able to create and delete system accounts, assign the roles your roles grant, and add members to the teams your roles use. In practice that means an Organization Admin. Use a **system account access token** so the plugin can rotate it:

```sh
vault write konnect/config \
    token="spat_..." \
    system_account_id="<id of the system account that owns the token>" \
    token_id="<id of that token>" \
    name_prefix="vault"            # optional, default "vault"
    # base_url defaults to https://global.api.konghq.com
```

Writing the config checks the token against Konnect first. Pass `verify=false` to skip the check. The token is stored seal-wrapped and is never returned when you read the config.

## Roles

A role defines what each issued account can do. It must have at least one entry in `assigned_roles` or `team_ids`.

```sh
cat > ci-roles.json <<'EOF'
[
  {"role_name": "Admin",  "entity_type_name": "Control Planes",
   "entity_ids": ["<control-plane-uuid>"], "entity_region": "us"},
  {"role_name": "Viewer", "entity_type_name": "APIs",
   "entity_ids": ["*"], "entity_region": "*"}
]
EOF

vault write konnect/roles/ci-deployer \
    assigned_roles=@ci-roles.json \
    team_ids="<team-uuid>,<team-uuid>" \
    ttl=30m \
    max_ttl=2h
```

| Field | Description |
|---|---|
| `assigned_roles` | JSON list of `{role_name, entity_type_name, entity_ids, entity_region}`, with the same fields as Konnect's [assign role](https://developer.konghq.com/api/konnect/identity/v3/) API. `entity_ids: ["*"]` means all entities of that type. `entity_region` is one of `us eu au me in sg *`. |
| `team_ids` | Konnect team UUIDs to add each account to. |
| `ttl` | Default lease TTL. Defaults to the mount's default. |
| `max_ttl` | Maximum lease TTL, which is also the token's `expires_at`. Defaults to the mount's max and is capped at 365 days, Konnect's limit. |
| `name_template` | Template for account names. It can use `.Prefix`, `.RoleName`, `.DisplayName`, `.EntityID` and `.MountAccessor`, plus Vault's template functions (`random`, `truncate`, `lowercase` and so on). The default gives names like `vault-ci-deployer-kubernetes-ci-a1b2c3d4`. The template must produce a different name every time, so include `{{ random 8 }}` or `{{ uuid }}`. A template without one is rejected, because cleanup after a failed request looks accounts up by name. |
| `description_template` | Template for account descriptions. It takes the same fields. |

## Getting credentials

```sh
$ vault read konnect/creds/ci-deployer
Key                    Value
---                    -----
lease_id               konnect/creds/ci-deployer/Xy...
lease_duration         30m
lease_renewable        true
expires_at             2026-12-15T18:04:05Z
system_account_id      3f0c...
system_account_name    vault-ci-deployer-kubernetes-ci-a1b2c3d4
token                  spat_...
token_id               9d1e...
```

Use the token as `Authorization: Bearer $token` against the Konnect API, decK (`--konnect-token`), Terraform's `kong/konnect` provider (`system_account_access_token`), or `kongctl`.

You can renew the lease up to `max_ttl` from when it was issued. Konnect can't extend a token's expiry, so leases never outlive their token. Changing a role later doesn't affect leases already issued.

## Workload identity examples

### Kubernetes

```sh
vault auth enable kubernetes
vault write auth/kubernetes/config kubernetes_host=https://kubernetes.default.svc

vault policy write konnect-ci-deployer - <<'EOF'
path "konnect/creds/ci-deployer" { capabilities = ["read"] }
EOF

vault write auth/kubernetes/role/ci-deployer \
    bound_service_account_names=deployer \
    bound_service_account_namespaces=platform \
    token_policies=konnect-ci-deployer \
    ttl=15m
```

With the Vault Secrets Operator:

```yaml
apiVersion: secrets.hashicorp.com/v1beta1
kind: VaultDynamicSecret
metadata: { name: konnect-token, namespace: platform }
spec:
  vaultAuthRef: ci-deployer          # VaultAuth using the kubernetes role above
  mount: konnect
  path: creds/ci-deployer
  destination: { name: konnect-token, create: true }
  renewalPercent: 67
```

You can also use the Vault Agent injector (`vault.hashicorp.com/agent-inject-secret-konnect: konnect/creds/ci-deployer`), or `curl` with a login from the pod's projected service account token.

### GitHub Actions

```sh
vault auth enable jwt
vault write auth/jwt/config \
    oidc_discovery_url=https://token.actions.githubusercontent.com \
    bound_issuer=https://token.actions.githubusercontent.com

vault write auth/jwt/role/konnect-deploy \
    role_type=jwt user_claim=repository \
    bound_audiences=https://github.com/<org> \
    bound_claims_type=glob \
    bound_claims='{"repository":"<org>/<repo>","ref":"refs/heads/main"}' \
    token_policies=konnect-ci-deployer token_ttl=10m
```

```yaml
permissions: { id-token: write, contents: read }
steps:
  - uses: hashicorp/vault-action@v3
    with:
      url: https://vault.example.com
      method: jwt
      role: konnect-deploy
      secrets: konnect/creds/ci-deployer token | KONNECT_TOKEN
  - run: deck gateway sync --konnect-token "$KONNECT_TOKEN" kong.yaml
```

### OpenBao

The steps are the same with the `bao` CLI. OpenBao's `kubernetes` and `jwt` auth methods accept the same parameters.

## Admin token rotation

```sh
vault write konnect/config/rotate-root ttl=2160h    # default 90 days, max 365 days
```

Rotation works like this:

1. It creates a new token on `system_account_id`.
2. It checks that the new token works, then stores it.
3. If `token_id` is set, it deletes the old token. If it isn't, it returns a warning and leaves the old token alone.

If the check fails, the new token is deleted and the old one stays in use. After a rotation, only the plugin knows the admin token. `vault read konnect/config` shows `token_expires_at`, so you can schedule the next rotation, for example from a cron job or CI.

Rotation needs a SPAT. With a PAT (`kpat_`) you can still issue credentials, but `rotate-root` won't work.

## Failure handling

- **Partial failures are cleaned up.** The plugin keeps a write-ahead log (WAL) entry for as long as an account could exist without a lease. If a step after account creation fails (role assignment, team membership, token creation), it deletes the account right away and clears the entry.
- **Crashes are cleaned up within about 10 minutes.** If the server crashes partway through, or that delete fails, the server's WAL rollback deletes the account by **ID** after 10 minutes. The one exception: if the create request's response is lost, the ID is unknown, so rollback looks for the account by its unique name. It deletes only an exact, unambiguous match.
- **A credential is returned only once its cleanup record is cleared.** If the plugin can't remove the WAL entry, it deletes the account and returns an error, so rollback can never remove an account a caller holds a lease on.
- **Retries never create duplicates.** `429` responses are retried for every request. `5xx` responses and network errors are retried only for reads and deletes, or when the connection was never made. A create whose response was lost might already have taken effect, and retrying it could leave an extra token or account behind.
- **Revoke can tell "already deleted" from "wrong org".** A `404` on revoke counts as success only if `config` still points at the same API URL and admin system account the lease was issued under. If `config` was pointed at another org, revoke fails with an error naming the account, instead of dropping the lease while the account may still exist. Delete the account in the original org, then run `vault lease revoke -force <lease_id>`.
- **`config` writes and `rotate-root` take the same lock**, so neither can overwrite the other's token.
- **A lease never outlives its token.** The token's `expires_at` is rounded up, and the lease's max TTL is capped at the time left on the token.

## Revocation is not instant in Konnect

When a lease is revoked, the plugin deletes the system account, and Konnect's API confirms the deletion straight away. However, Konnect keeps accepting the deleted token on some requests for a while, as different nodes catch up at different times. Measured on 2026-12-15:

| Token | Deleted | Last accepted | Window |
|---|---|---|---|
| Lease token (account deleted) | 19:50:20 UTC | 19:58:30 UTC | ~8 min |
| Admin token removed by `rotate-root` | 19:50:33 UTC | 19:59:11 UTC | ~8.5 min |

Both tokens were rejected on every request after that, checked for 17 minutes. Plan on **up to about 10 minutes** before a revoked or rotated token is fully dead. That means:

- A short `ttl` limits how long a credential is useful, but revocation isn't an instant kill switch. Treat a leaked token as valid for about 10 more minutes after you revoke it.
- After `rotate-root`, the old admin token keeps working for a few minutes. That's harmless for rotation itself, but worth knowing if you rotate because of a leak.

This happens on Konnect's side, and the plugin can't shorten it.

## Development

```sh
make test                      # unit tests against an in-memory fake Konnect
make dev-bao                   # end to end on a local `bao` dev server
make dev-vault                 # end to end on a local `vault` dev server
scripts/dev.sh vault container # the same in the official image (podman or docker)

# Against real Konnect. This creates and deletes one system account.
KONNECT_TOKEN=spat_... KONNECT_TEAM_ID=<team-uuid> make testacc

# A dev server left running against real Konnect (SERVER=bao or vault).
# KONNECT_TOKEN is an Org Admin's kpat_ or spat_. This creates an admin system
# account, configures and rotates the engine, and writes a read-only role.
KONNECT_TOKEN=kpat_... make dev-bootstrap SERVER=vault
source .dev/vault/env.sh && vault read konnect/creds/readonly
KONNECT_TOKEN=kpat_... make dev-down SERVER=vault
```

## Limitations

- Konnect doesn't publish a limit on system account names. Names are capped at 100 characters. A longer name is cut and ends with a hash of the full name, so it stays unique.
- The plugin doesn't check `entity_type_name`, so new Konnect entity types work without a plugin update. Typos only show up on the first `creds` read, as a Konnect 400 error.
- `base_url` defaults to the global Identity API host. Regional hosts haven't been tested.
- There is no periodic sweep for accounts created outside lease tracking. Leases and the WAL cover the engine's own accounts.
