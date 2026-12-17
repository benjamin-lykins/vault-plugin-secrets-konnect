# Tutorial: set up the Konnect secrets engine on Vault by hand

This tutorial walks through every step, from building the plugin to a workload
reading its own short-lived Konnect token. Each step runs a command
and then checks the result, so you can find the problem as soon as something goes wrong.

At the end you will have:

- A HashiCorp Vault server with the plugin registered and mounted at `konnect/`.
- A Konnect admin system account whose token only Vault knows.
- A role, `ci-deployer`, that issues one throwaway Konnect system account and token per lease.
- An AppRole login that a workload can use to read `konnect/creds/ci-deployer`.

It takes about 30 minutes. If you run OpenBao instead, follow
[tutorial-openbao.md](tutorial-openbao.md). The two differ in a few places, which
this tutorial points out.

> **Want to practise first?** You can run the whole tutorial against the fake
> Konnect API that ships in this repo, with no Konnect org. See
> [Appendix A](#appendix-a-practise-against-the-fake-konnect-api). Then come back
> and repeat it against real Konnect.

---

## Contents

1. [Prerequisites](#1-prerequisites)
2. [Build the plugin](#2-build-the-plugin)
3. [Prepare Konnect: create the admin system account](#3-prepare-konnect-create-the-admin-system-account)
4. [Start a Vault server](#4-start-a-vault-server)
5. [Register and enable the plugin](#5-register-and-enable-the-plugin)
6. [Configure the engine](#6-configure-the-engine)
7. [Rotate the admin token](#7-rotate-the-admin-token)
8. [Create a role](#8-create-a-role)
9. [Issue a credential and use it](#9-issue-a-credential-and-use-it)
10. [Renew and revoke](#10-renew-and-revoke)
11. [Give a workload access](#11-give-a-workload-access)
12. [Day-two operations](#12-day-two-operations)
13. [Troubleshooting](#13-troubleshooting)
14. [Clean up](#14-clean-up)

---

## 1. Prerequisites

| Tool | Why | Check |
|---|---|---|
| Vault 1.12 or later (`vault`) | The server. Plugin versioning needs 1.12. Tested on 2.2.2. | `vault version` |
| Go (version in `go.mod`) | Builds the plugin. | `go version` |
| `curl`, `jq` | Calls the Konnect API and parses JSON. | `jq --version` |
| `shasum` or `sha256sum` | Computes the plugin checksum. | |
| A Konnect org where you are an **Organization Admin** | Creates the admin system account. | |

The plugin uses only the open-source Vault SDK, so Vault Community and Vault
Enterprise both work.

Work from the repository root:

```sh
cd vault-plugin-secrets-konnect
```

Throughout this tutorial, `$WORKDIR` is a scratch directory for the Vault config, plugins and audit log:

```sh
export WORKDIR="$HOME/konnect-vault"
mkdir -p "$WORKDIR"/plugins
```

---

## 2. Build the plugin

Build for the OS and CPU that **Vault runs on**, not your laptop's.

```sh
# Same machine as Vault:
make build

# Or, for a Linux amd64 server:
make build GOOS=linux GOARCH=amd64
```

Copy the binary into the plugin directory and record its SHA-256:

```sh
cp bin/vault-plugin-secrets-konnect "$WORKDIR/plugins/"
chmod 755 "$WORKDIR/plugins/vault-plugin-secrets-konnect"

export PLUGIN_SHA=$(shasum -a 256 "$WORKDIR/plugins/vault-plugin-secrets-konnect" | cut -d' ' -f1)
echo "$PLUGIN_SHA"
```

**Check:** `echo` prints a 64-character hex string.

> Vault checks this hash every time it starts the plugin. If you rebuild the
> binary, you must register it again with the new hash (see [step 12](#upgrade-the-plugin)).

You can also use a release binary instead of building one. The README's
*From a release* section shows how to get it and its published hash.

---

## 3. Prepare Konnect: create the admin system account

The engine needs one long-lived **admin** credential so it can create and delete
system accounts, assign roles and add accounts to teams. Use a
**system account access token** (`spat_…`), not a personal access token (`kpat_…`).
Only a SPAT can be rotated by the engine.

### 3a. Create the system account

In the Konnect UI:

1. Go to **Organization → System Accounts → New System Account**.
2. Name it `vault-konnect-engine`. Give it a description such as
   "Admin credential for the Vault Konnect secrets engine. Do not delete."
3. Leave **Konnect managed** off.
4. Save it, and copy the system account **ID** from the details page or the URL.

```sh
export ADMIN_SA_ID="<system account uuid>"
```

<details>
<summary>Prefer the API? Do the same with your own PAT.</summary>

```sh
export KONNECT_PAT="kpat_..."   # your personal token, used only for this setup
export KONNECT_API=https://global.api.konghq.com/v3

ADMIN_SA_ID=$(curl -fsS -X POST "$KONNECT_API/system-accounts" \
  -H "Authorization: Bearer $KONNECT_PAT" -H 'Content-Type: application/json' \
  -d '{"name":"vault-konnect-engine",
       "description":"Admin credential for the Vault Konnect secrets engine. Do not delete.",
       "konnect_managed":false}' | jq -r .id)
export ADMIN_SA_ID
echo "$ADMIN_SA_ID"
```
</details>

### 3b. Make it an Organization Admin

The engine has to grant any role that your Vault roles hand out, so in
practice it must be an Organization Admin.

In the UI, open the system account, choose **Teams → Add to team**, and pick the
predefined **Organization Admin** team.

<details>
<summary>API alternative</summary>

```sh
ORG_ADMIN_TEAM=$(curl -fsS "$KONNECT_API/teams?page%5Bsize%5D=100" \
  -H "Authorization: Bearer $KONNECT_PAT" \
  | jq -r '.data[] | select(.name | test("organization.admin"; "i")) | .id')
echo "$ORG_ADMIN_TEAM"   # check that this printed exactly one id

curl -fsS -X POST "$KONNECT_API/teams/$ORG_ADMIN_TEAM/system-accounts" \
  -H "Authorization: Bearer $KONNECT_PAT" -H 'Content-Type: application/json' \
  -d "{\"id\":\"$ADMIN_SA_ID\"}"
```
</details>

### 3c. Create its first access token

This token only bootstraps the engine. In [step 7](#7-rotate-the-admin-token) the
engine replaces it with one that nobody has seen, so a short expiry such as 7 days is fine.

In the UI, open the system account, choose **Access Tokens → Generate Token**,
set an expiry and copy the `spat_…` value. You can't view it again.

<details>
<summary>API alternative</summary>

```sh
EXPIRES=$(date -u -v+7d +%Y-%m-%dT%H:%M:%SZ 2>/dev/null || date -u -d '+7 days' +%Y-%m-%dT%H:%M:%SZ)

curl -fsS -X POST "$KONNECT_API/system-accounts/$ADMIN_SA_ID/access-tokens" \
  -H "Authorization: Bearer $KONNECT_PAT" -H 'Content-Type: application/json' \
  -d "{\"name\":\"bootstrap\",\"expires_at\":\"$EXPIRES\"}" > /tmp/bootstrap.json

export ADMIN_TOKEN=$(jq -r .token /tmp/bootstrap.json)
export ADMIN_TOKEN_ID=$(jq -r .id /tmp/bootstrap.json)
rm /tmp/bootstrap.json
```
</details>

```sh
export ADMIN_TOKEN="spat_..."
```

### 3d. Find the token ID

Give the engine the token's ID so that the first rotation can delete it. If you
used the API, you already have `ADMIN_TOKEN_ID`. Otherwise, list the account's tokens:

```sh
curl -fsS "https://global.api.konghq.com/v3/system-accounts/$ADMIN_SA_ID/access-tokens" \
  -H "Authorization: Bearer $ADMIN_TOKEN" | jq '.data[] | {id, name, expires_at}'

export ADMIN_TOKEN_ID="<id of the token you just created>"
```

**Check:** the token works.

```sh
curl -fsS -o /dev/null -w '%{http_code}\n' \
  "https://global.api.konghq.com/v3/system-accounts?page%5Bsize%5D=1" \
  -H "Authorization: Bearer $ADMIN_TOKEN"
# 200
```

### 3e. Collect what your role will grant

Write down the IDs for what issued tokens should reach. This tutorial uses:

- A **control plane** UUID. Find it under **Gateway Manager → your control plane**. The ID is in the URL.
- Optionally, a **team** UUID, under **Organization → Teams**.

```sh
export CP_ID="<control plane uuid>"
export CP_REGION="us"            # one of: us eu au me in sg
export TEAM_ID="<team uuid>"     # optional
```

---

## 4. Start a Vault server

> Already running Vault? Add `plugin_directory` to its config, restart it, and
> skip to [step 5](#5-register-and-enable-the-plugin). Copy the plugin binary to
> that directory on **every** node in the cluster.

### 4a. Write a config file

```sh
cat > "$WORKDIR/vault.hcl" <<EOF
storage "inmem" {}

listener "tcp" {
  address     = "127.0.0.1:8200"
  tls_disable = true          # tutorial only; use TLS in production
}

api_addr         = "http://127.0.0.1:8200"
plugin_directory = "$WORKDIR/plugins"
ui               = true

# Lets Vault start without the IPC_LOCK capability. Tutorial only.
disable_mlock    = true
EOF
```

`plugin_directory` must be an absolute path.

`inmem` storage keeps everything in memory. If the server stops, you lose the
mount, the config (including the rotated admin token) and the lease records.
The Konnect accounts those leases created stay behind, so revoke leases
([step 14](#14-clean-up)) before you stop the server. In production, use `raft`
storage and a TLS listener.

### 4b. Start the server

In a separate terminal:

```sh
vault server -config="$WORKDIR/vault.hcl"
```

Back in your working terminal:

```sh
export VAULT_ADDR=http://127.0.0.1:8200
vault status    # "Initialized false" is expected; the command exits with code 2
```

### 4c. Initialise, unseal and log in

```sh
vault operator init -key-shares=1 -key-threshold=1 -format=json > "$WORKDIR/init.json"
chmod 600 "$WORKDIR/init.json"

vault operator unseal "$(jq -r '.unseal_keys_b64[0]' "$WORKDIR/init.json")"
export VAULT_TOKEN=$(jq -r .root_token "$WORKDIR/init.json")
```

> One key share and a root token on disk are fine for a tutorial and nowhere else.

**Check:**

```sh
vault status | grep -E 'Sealed|Initialized'
# Initialized     true
# Sealed          false
```

### 4d. Turn on an audit device

The audit log records every `creds` read with the caller's identity. Secret
values, including the tokens, are HMAC'd. Unlike OpenBao, Vault enables audit
devices through the API:

```sh
vault audit enable file file_path="$WORKDIR/audit.log"
```

**Check:**

```sh
vault audit list
# Path     Type    Description
# ----     ----    -----------
# file/    file    n/a
```

---

## 5. Register and enable the plugin

### 5a. Register it in the catalog

```sh
vault plugin register \
  -sha256="$PLUGIN_SHA" \
  -command=vault-plugin-secrets-konnect \
  secret vault-plugin-secrets-konnect
```

**Check:**

```sh
vault plugin list -detailed secret | grep konnect
# vault-plugin-secrets-konnect    secret    v0.1.1    false    n/a
```

The plugin reports its own version (from `git describe`), and Vault registers
it under that version. Keep it, because `plugin deregister` and the upgrade
steps need it:

```sh
export PLUGIN_VERSION=$(vault plugin list -format=json -detailed secret \
  | jq -r '.details[] | select(.name=="vault-plugin-secrets-konnect") | .version')

vault plugin info -version="$PLUGIN_VERSION" secret vault-plugin-secrets-konnect
```

`plugin info` shows the command, the SHA-256 from step 2, `builtin false` and
the version. While only one version is registered, Vault also accepts
`plugin info` without `-version`.

### 5b. Mount it

```sh
vault secrets enable -path=konnect \
  -description="Kong Konnect system account tokens" \
  vault-plugin-secrets-konnect
```

**Check:**

```sh
vault read sys/mounts/konnect     # running_plugin_version and running_sha256 match step 5a
vault path-help konnect/
```

`path-help` starts the plugin process. If the plugin can't start, you'll see an error here, not later.

### 5c. Set lease limits on the mount (optional)

A role's `max_ttl` defaults to the mount's max lease TTL, capped at 365 days.
Choose limits that suit you:

```sh
vault secrets tune -default-lease-ttl=30m -max-lease-ttl=24h konnect/
```

---

## 6. Configure the engine

```sh
vault write konnect/config \
  token="$ADMIN_TOKEN" \
  system_account_id="$ADMIN_SA_ID" \
  token_id="$ADMIN_TOKEN_ID" \
  name_prefix="vault"
```

- Before it saves anything, the engine calls Konnect with the token. A bad token fails here.
- `name_prefix` starts the name of every account the engine creates, so you can
  spot them in Konnect. It defaults to `vault`. Use letters, digits, `-` and `_` only.
- `base_url` defaults to `https://global.api.konghq.com`.

**Check:**

```sh
vault read konnect/config
```

The output shows `base_url`, `name_prefix`, `system_account_id` and `token_id`.
The token itself never appears. This is by design.

Clear the token from your shell:

```sh
unset ADMIN_TOKEN
```

---

## 7. Rotate the admin token

Rotation creates a new token on the admin system account, checks it, stores it
and deletes the bootstrap token. After that, only Vault knows the admin credential.

```sh
vault write konnect/config/rotate-root ttl=2160h    # 90 days; at most 8760h (365 days)
```

**Check:**

```sh
vault read konnect/config
```

- `token_id` has changed.
- `token_expires_at` is about 90 days away.
- In Konnect, the admin account's **Access Tokens** list now holds only the new token.

Schedule the next rotation before `token_expires_at`. Any cron job or CI job that
can write `konnect/config/rotate-root` will do. If a rotation fails its check,
the engine deletes the new token and keeps using the old one.

---

## 8. Create a role

A role describes what each issued account gets. It needs at least one entry in
`assigned_roles` or `team_ids`.

### 8a. Write the Konnect role assignments

```sh
cat > "$WORKDIR/ci-deployer.json" <<EOF
[
  {"role_name": "Admin",
   "entity_type_name": "Control Planes",
   "entity_ids": ["$CP_ID"],
   "entity_region": "$CP_REGION"}
]
EOF
```

Each object has the same fields as Konnect's *assign role* API.
`"entity_ids": ["*"]` means every entity of that type, and
`"entity_region": "*"` means every region.

### 8b. Create the role

```sh
vault write konnect/roles/ci-deployer \
  assigned_roles=@"$WORKDIR/ci-deployer.json" \
  ttl=30m \
  max_ttl=2h
# To add team membership, also pass: team_ids="$TEAM_ID"
```

- `ttl` is the default lease length.
- `max_ttl` is the hard limit. It also becomes the Konnect token's `expires_at`,
  so a lease can never outlive its token.

**Check:**

```sh
vault read konnect/roles/ci-deployer
vault list konnect/roles
```

> The engine doesn't validate `role_name` or `entity_type_name` against Konnect.
> If either has a typo, the error shows up as a Konnect 400 on the first `creds` read
> in the next step.

---

## 9. Issue a credential and use it

```sh
vault read -format=json konnect/creds/ci-deployer > "$WORKDIR/creds.json"
jq '{lease_id, lease_duration, data: (.data | .token = "<redacted>")}' "$WORKDIR/creds.json"
```

The output looks like this:

```json
{
  "lease_id": "konnect/creds/ci-deployer/tS3o...",
  "lease_duration": 1800,
  "data": {
    "expires_at": "2026-12-17T18:26:52Z",
    "system_account_id": "ed56...",
    "system_account_name": "vault-ci-deployer-root-0kplc30g",
    "token": "<redacted>",
    "token_id": "35f4..."
  }
}
```

Behind that one read, the engine:

1. Wrote a WAL entry.
2. Created the system account `vault-ci-deployer-…`.
3. Assigned the role's Konnect roles, and its teams if it has any.
4. Created one SPAT that expires at `max_ttl` from now.
5. Deleted the WAL entry.

If a step fails, the engine deletes the account straight away.

**Check that the token works:**

```sh
export LEASE_ID=$(jq -r .lease_id "$WORKDIR/creds.json")
export KONNECT_TOKEN=$(jq -r .data.token "$WORKDIR/creds.json")

curl -fsS "https://$CP_REGION.api.konghq.com/v2/control-planes/$CP_ID" \
  -H "Authorization: Bearer $KONNECT_TOKEN" | jq '{id, name}'
```

**Check it in Konnect:** under **Organization → System Accounts** there is a new
`vault-ci-deployer-…` account. Its description names the role, the caller's
display name, the entity ID and the mount accessor.

You can pass the token to:

- decK: `deck gateway sync --konnect-token "$KONNECT_TOKEN" kong.yaml`
- Terraform `kong/konnect`: `system_account_access_token = …`
- `kongctl`, or any Konnect API call, as `Authorization: Bearer …`

---

## 10. Renew and revoke

### Renew

```sh
vault lease renew "$LEASE_ID"
```

You can renew up to the `max_ttl` that applied when the credential was issued.
Changing the role afterwards doesn't affect existing leases. Once a lease reaches
`max_ttl`, Vault caps the renewal, and you must read new credentials.

### Revoke

```sh
vault lease revoke -sync "$LEASE_ID"
```

**Check:**

- The `vault-ci-deployer-…` account is gone from Konnect.
- The old token now fails:

  ```sh
  curl -s -o /dev/null -w '%{http_code}\n' \
    "https://$CP_REGION.api.konghq.com/v2/control-planes/$CP_ID" \
    -H "Authorization: Bearer $KONNECT_TOKEN"
  # 401
  ```

You don't have to revoke by hand: Vault revokes every lease when its TTL runs
out. To revoke every credential from one role at once, for example during an incident:

```sh
vault lease revoke -prefix -sync konnect/creds/ci-deployer
```

```sh
unset KONNECT_TOKEN
rm "$WORKDIR/creds.json"
```

---

## 11. Give a workload access

So far you've used the root token. A real workload logs in with its own identity
and can read only its role. This step uses AppRole because you can test it from a
laptop. The README has Kubernetes (including the Vault Secrets Operator) and
GitHub Actions examples.

### 11a. Write a policy

```sh
vault policy write konnect-ci-deployer - <<'EOF'
path "konnect/creds/ci-deployer" {
  capabilities = ["read"]
}
EOF
```

Workloads don't need access to `konnect/config` or `konnect/roles/*`. Keep those for operators.

### 11b. Create an AppRole login

```sh
vault auth enable approle

vault write auth/approle/role/ci-deployer \
  token_policies=konnect-ci-deployer \
  token_ttl=15m token_max_ttl=1h \
  secret_id_ttl=24h secret_id_num_uses=1
```

### 11c. Log in as the workload

```sh
ROLE_ID=$(vault read -field=role_id auth/approle/role/ci-deployer/role-id)
SECRET_ID=$(vault write -f -field=secret_id auth/approle/role/ci-deployer/secret-id)

WORKLOAD_TOKEN=$(vault write -field=token auth/approle/login \
  role_id="$ROLE_ID" secret_id="$SECRET_ID")
```

### 11d. Read credentials as the workload

```sh
VAULT_TOKEN="$WORKLOAD_TOKEN" vault read konnect/creds/ci-deployer
```

**Check that the policy limits it:**

```sh
VAULT_TOKEN="$WORKLOAD_TOKEN" vault read konnect/config
# Error reading konnect/config: ... Code: 403 ... permission denied
```

The new Konnect account is named after the AppRole login
(`vault-ci-deployer-approle-…`). Its description holds the workload's entity ID, so
you can trace Konnect audit log entries back to this login.

A token's leases are revoked along with it. Revoke the workload token to clean up,
which also deletes its Konnect account:

```sh
vault token revoke "$WORKLOAD_TOKEN"
```

---

## 12. Day-two operations

### Upgrade the plugin

How you upgrade depends on whether the new build reports a new version.
Release builds and tagged builds always do. A rebuild of the same commit doesn't.

```sh
make build                       # or with GOOS/GOARCH for the server
rm "$WORKDIR/plugins/vault-plugin-secrets-konnect"     # remove first; don't overwrite in place
cp bin/vault-plugin-secrets-konnect "$WORKDIR/plugins/"
PLUGIN_SHA=$(shasum -a 256 "$WORKDIR/plugins/vault-plugin-secrets-konnect" | cut -d' ' -f1)

vault plugin register -sha256="$PLUGIN_SHA" \
  -command=vault-plugin-secrets-konnect secret vault-plugin-secrets-konnect

vault plugin list -detailed secret | grep konnect
```

**If the list shows only one version** (a rebuild of the same version), reload:

```sh
vault plugin reload -plugin=vault-plugin-secrets-konnect
```

**If it shows a second, newer version**, move the mount to it before you reload:

```sh
NEW_VERSION="v0.1.2"     # the new version shown by plugin list

vault secrets tune -plugin-version="$NEW_VERSION" konnect/
vault plugin reload -plugin=vault-plugin-secrets-konnect
vault read -field=running_plugin_version sys/mounts/konnect    # the new version

# Remove the old catalog entry
vault plugin deregister -version="$PLUGIN_VERSION" secret vault-plugin-secrets-konnect
PLUGIN_VERSION="$NEW_VERSION"
```

Each mount stays pinned to the version it was enabled with. If you reload before
you tune, the reload fails with `checksums did not match`: the mount still wants the
old version, but its binary has been replaced. Tune the mount and reload again.

Remove the old binary before you copy the new one. Overwriting a running plugin
binary in place can make the reload fail with `Unrecognized remote plugin message`.

In a cluster, copy the binary to every node **before** you register the new hash.

### Rotate the admin token on a schedule

```sh
vault read -field=token_expires_at konnect/config
vault write konnect/config/rotate-root ttl=2160h
```

### Replace the admin token by hand

If the stored admin token is lost or revoked in Konnect, create a new token for
the admin account (step 3c), then:

```sh
vault write konnect/config token="spat_..." token_id="<new token id>"
vault write konnect/config/rotate-root
```

### Change a role

`vault write konnect/roles/ci-deployer …` with the new values. Only credentials
issued after the change are affected.

### Find accounts the engine owns

Every account it creates starts with `name_prefix` (`vault-` here). Accounts belong
to leases, and the WAL cleans up after crashes, so a `vault-…` account with no live
lease is a leftover and safe to delete.

---

## 13. Troubleshooting

| Symptom | Likely cause | Fix |
|---|---|---|
| `plugin register`: `no such file or directory` | The binary isn't in `plugin_directory`, or `-command` is wrong. | `ls -l "$WORKDIR/plugins"` and check `plugin_directory` in `vault.hcl`. |
| `secrets enable` or `path-help`: `checksums did not match` | The binary changed after you registered it. | Recompute the SHA-256 and register again. |
| `plugin reload` after an upgrade: `invalid backend version: … checksums did not match` | The new build has a new version, and the mount is still pinned to the old one. | `vault secrets tune -plugin-version=<new> konnect/`, then reload (step 12). |
| `plugin reload` after an upgrade: `Unrecognized remote plugin message` | The binary was overwritten in place. | `rm` it, copy it again, register and reload. |
| `plugin deregister`: `not found in catalog without a version specified` | The plugin was registered under its reported version. | Pass `-version="$PLUGIN_VERSION"`. |
| `exec format error` | It was built for the wrong OS or CPU. | `make build GOOS=… GOARCH=…` for the server. |
| `config` write: `verifying token with Konnect: 401` | The token is wrong or expired. | Make a new token (step 3c). |
| `config` write: `403` | The admin account can't list system accounts. | Add it to the Organization Admin team (step 3b). |
| `creds` read: Konnect `400` | There's a typo in `role_name`, `entity_type_name` or `entity_region`. | Fix the role JSON and write the role again. |
| `creds` read: Konnect `403` | The admin account can't grant that role or team. | Make it an Organization Admin. |
| `rotate-root`: `system_account_id must be set in config` | The config has no `system_account_id`, which happens when you bootstrapped with a `kpat_`. | Use a SPAT and set `system_account_id`. |
| Warning: `token_id is not set` | Rotation can't delete the old token. | Set `token_id`, or delete the old token in Konnect after you rotate. |
| `vault-…` accounts are left in Konnect | Leases are still live, or the server crashed less than 10 minutes ago. | `vault list sys/leases/lookup/konnect/creds/<role>`, then wait for the WAL rollback. |

For plugin logs, start the server with `-log-level=debug`. The plugin's output
appears in the server log, tagged `vault-plugin-secrets-konnect`. It never logs tokens.

---

## 14. Clean up

```sh
# Revoke every issued credential. This deletes their Konnect accounts.
vault lease revoke -prefix -sync konnect/creds/

# Remove the mount, the auth method, the audit device and the catalog entry
vault secrets disable konnect/
vault auth disable approle
vault audit disable file/
vault plugin deregister -version="$PLUGIN_VERSION" secret vault-plugin-secrets-konnect
vault plugin list secret | grep konnect   # no output
```

Without `-version`, `deregister` prints `not found in catalog without a version
specified` and leaves the entry in the catalog.

In Konnect, delete the `vault-konnect-engine` system account. This also
deletes its token, which only Vault knew.

Stop the `vault server` process. With `inmem` storage, this discards all Vault
state. Then remove `$WORKDIR`.

---

## Appendix A: practise against the fake Konnect API

`tools/konnect-fake` serves an in-memory copy of the Identity API endpoints the
plugin uses. Run it, then follow the tutorial with these changes.

```sh
go run ./tools/konnect-fake -addr 127.0.0.1:8787 -token kpat_dev
```

- **Skip step 3.** You don't need a Konnect org.
- **Step 6:** configure the engine against the fake instead:

  ```sh
  vault write konnect/config token=kpat_dev base_url=http://127.0.0.1:8787 name_prefix=vault
  ```

- **Skip step 7.** No `system_account_id` is set, so `rotate-root` refuses to run.
- **Step 8:** any values work, for example `entity_ids: ["*"]` and `entity_region: "us"`.
- **Step 9:** you can't call real Konnect with the token. Count the fake's accounts instead:

  ```sh
  curl -s http://127.0.0.1:8787/_fake/accounts    # {"count":1}
  ```

- **Step 10:** after you revoke, the count returns to `0`.
- **Step 11:** the workload's read raises the count to `1`, and revoking its token brings it back to `0`.

If port 8200 or 8787 is already in use, for example by an OpenBao server from the
other tutorial, change the ports in `vault.hcl`, `VAULT_ADDR`, `-addr` and `base_url`.

The fake keeps everything in memory, so restarting it forgets all accounts.
`make dev-vault` runs this same flow automatically on a `vault -dev` server, and
`scripts/dev.sh vault container` runs it in the official Vault image.
