# Install Guide

Step-by-step first-deploy for **Hostyt Proxy Gateway** on a single Linux VPS.
For multi-node and production hardening see [`DEPLOY.md`](DEPLOY.md) and [`MULTI_NODE.md`](MULTI_NODE.md).

---

## 1. Prerequisites

| Requirement | Minimum version | Notes |
|---|---|---|
| Docker Engine | 24.0 | `docker --version` |
| Docker Compose | v2.20 (plugin) | `docker compose version` |
| Linux VPS | Ubuntu 22.04 / Debian 12 | ARM64 and x86-64 supported |

**Open firewall ports before starting:**

| Port | Protocol | Purpose |
|---|---|---|
| 80 | TCP | HTTP + ACME HTTP-01 challenge |
| 443 | TCP + UDP | HTTPS + HTTP/3 |
| 51820 | UDP | WireGuard mesh (only needed for multi-node) |

Port 2019 (Caddy Admin API) must **not** be exposed - it is internal-only.
Port 8080 (panel app, `APP_PORT`) stays bound to `127.0.0.1` - do not open it
in the firewall; the panel is reached through Caddy on 443.

---

## 2. Quick start (single VPS)

### 2.1 Clone and configure

```bash
git clone https://github.com/host-yt/caddy-proxy-manager.git hostyt-proxy-gateway
cd hostyt-proxy-gateway
umask 077            # so .env is not created world-readable
cp .env.example .env
chmod 600 .env
```

Generate the secrets (`.env` is not a shell script: a `$(...)` in it is stored
literally, not run):

```bash
for name in APP_SECRET DB_PASSWORD MARIADB_ROOT_PASSWORD REDIS_PASSWORD INSTALL_TOKEN; do
  sed -i "s|^$name=.*|$name=$(openssl rand -hex 32)|" .env
done
```

Then open `.env` and set the rest. Compose refuses to render without the
required variables, and it reports only the first one it hits:

```bash
# Publicly reachable URL of the panel (must match your DNS A record)
APP_URL=https://panel.example.com

# Let's Encrypt contact address
CADDY_ACME_EMAIL=ops@example.com
```

Keep a copy of `APP_SECRET` off the host: without it encrypted settings and
backups cannot be read. `DB_NAME` and `DB_USER` are also required; `.env.example` already fills them in.

### 2.2 Preflight

Check the whole set at once, with generated values for anything missing, and
the file permissions on your secrets:

```bash
docker run --rm -v "$PWD/.env:/app/.env:ro" \
  ghcr.io/host-yt/caddy-proxy-manager:1.19.2 doctor
```

### 2.3 Start the stack

```bash
docker compose -f deploy/docker-compose.yml --env-file .env up -d
```

Services started: `app`, `mariadb`, `redis`, `caddy`.
The `wireguard` service is in the `mesh` profile and is **not** started here.

Watch startup logs:

```bash
docker compose -f deploy/docker-compose.yml logs -f --tail=100
```

### 2.4 Open the install wizard

The wizard takes the install token and the first `super_admin` password, so it
is only served over HTTPS or through the browser's own loopback. From your
workstation, forward the loopback-bound port over SSH:

```bash
ssh -L 8080:127.0.0.1:8080 root@<your-server-ip>
```

then open `http://127.0.0.1:8080/install`. Once `APP_URL` resolves and Caddy
has a certificate, `https://<APP_URL>/install` works too. A plain-HTTP request
to any other address gets a `403` with these instructions;
`INSTALL_ALLOW_PLAINTEXT=1` lifts that (only on a network you trust).

**Set `INSTALL_TOKEN` before installation whenever anything sits in front of
the panel.** Keep it set for Compose installs. With an empty token, the wizard
requires a loopback peer, a loopback Host and no forwarding headers to proceed
past welcome. It cannot detect a proxy that adds no forwarding headers. A
local proxy that also sends a loopback Host can pass these checks.

If saving the first admin step fails, retry with the original email and
password. If the account is inactive, reactivate it first. The wizard never
creates a second `super_admin`.

The wizard closes itself on completion; the state is kept in
`data/install_state.json` on the `app_data` volume, not in `.env`.

### 2.5 Full vs Lite stack

Two compose files ship. Pick by whether you can run the custom Caddy build.

| | `docker-compose.yml` (full) | `docker-compose.lite.yml` (lite) |
|---|---|---|
| Caddy image | `caddy-proxy-manager-edge` (xcaddy build) | stock `caddy:2.11.9` |
| Core reverse proxy + ACME | yes | yes |
| Panel, clients, tunnels, access logs, analytics rollups | yes | yes |
| WAF (coraza) | yes (flag) | **no** |
| Origin cache, L4 streams, GeoIP matcher, per-route rate-limit, weighted LB, DNS-01 wildcard | yes (flags) | **no** |

For the Caddy security fixes in v1.19.2, use the full stack. The stock Caddy
image used by Lite still embeds an affected `golang.org/x/net` version.
See [CVE-2026-97044](https://pkg.go.dev/vuln/GO-2026-7051) and
[CVE-2026-97047](https://pkg.go.dev/vuln/GO-2026-7052).

Lite runs everything except the advanced Caddy modules; those surfaces stay
hidden while their `*_AVAILABLE` flags are `0`. Start it with:

```bash
docker compose -f deploy/docker-compose.lite.yml --env-file .env up -d
```

To move from lite to full later: switch to `docker-compose.yml` (edge image),
roll it to every node, then flip the module flags - see [WAF.md](WAF.md) for the
enablement runbook and the offline trap.

---

## 3. Environment variables reference

All variables live in `.env` (copied from `.env.example`). Values in the **Default** column are the compose fallback when the variable is absent; **-** means no default (the field is blank or must be set explicitly). Compose passes the panel only the variables listed under `app` in the compose file; `docker compose -f deploy/docker-compose.yml --env-file .env config app` shows what it receives. Put comments on their own line: after an empty `KEY=` Compose reads `# note` as the value.

### App

| Variable | Default | Required | Description |
|---|---|---|---|
| `APP_ENV` | `production` | no | `production` or `development` |
| `APP_URL` | - | **yes** | Public panel URL. Production requires HTTPS, e.g. `https://panel.example.com` |
| `APP_BIND` | `0.0.0.0:8080` | no | Interface and port the Go server listens on |
| `APP_SECRET` | - | **yes** | 64-char hex key for sessions and encryption - generate with `openssl rand -hex 32` |
| `APP_TRUSTED_PROXIES` | - | no | Comma-separated CIDRs of trusted reverse proxies. Include the immediate TLS proxy and have it overwrite `X-Forwarded-Proto` with the original scheme |
| `LOG_LEVEL` | `info` | no | `debug`, `info`, `warn`, or `error` |

### Install wizard

| Variable | Default | Required | Description |
|---|---|---|---|
| `INSTALL_TOKEN` | - | recommended | Unlocks the wizard from a non-loopback address (see 2.4) |
| `INSTALL_ALLOW_PLAINTEXT` | `0` | no | `1` serves the wizard over plain HTTP to non-loopback addresses (install token and admin password then cross the network in cleartext). |

### Database

| Variable | Default | Required | Description |
|---|---|---|---|
| `DB_DRIVER` | `mysql` | no | Database backend: `mysql` (MariaDB/MySQL) or `sqlite3` (single-node, no separate service) |

#### MariaDB / MySQL (default)

Before installing or upgrading, make sure the application account has the
`TRIGGER` privilege on the panel database. The panel checks the grant before
migrations and installs missing telemetry triggers on every startup, including
after a restore. Keep the grant in place. If needed, have the database
administrator run the following command using your database name and the
existing account's user and host.

```sql
GRANT TRIGGER ON `hostyt_proxy`.* TO 'hostyt'@'%';
```

| Variable | Default | Required | Description |
|---|---|---|---|
| `DB_HOST` | `mariadb` | no | Hostname or IP of the database server |
| `DB_PORT` | `3306` | no | Database port |
| `DB_NAME` | `hostyt_proxy` | no | Database name |
| `DB_USER` | `hostyt` | no | Database user |
| `DB_PASSWORD` | `change_me_strong` | **yes** | Database password - change before first start |
| `DB_TLS` | `false` | no | Set `true` for managed cloud databases that require TLS. When `true` the install wizard pre-ticks its TLS box; the saved wizard choice decides the connection |
| `DB_REQUIRE_TLS` | `false` | no | Set `true` to refuse a plaintext connection to a MySQL/MariaDB host that is not local (anything other than `localhost`, a loopback IP, a socket path or a dot-free name such as the compose service `mariadb`; private IPs count as remote): the panel then does not start and the install wizard requires TLS. Left `false`, such a connection works and a warning is logged on every connect |
| `DB_TLS_OFF` | `false` | no | Set `true` to start without the TLS setting saved under Admin -> Settings -> Database, for example after the database server's certificate changed and the panel no longer connects. Remove it once the new CA is pinned. `DB_REQUIRE_TLS=true` still refuses a plaintext remote connection |
| `DB_DSN` | - | no | Full DSN override - takes precedence over the individual fields above |
| `MARIADB_ROOT_PASSWORD` | `change_me_root_strong` | **yes** | Root password for the bundled MariaDB container - ignored when using an external DB |

#### SQLite (single-node homelab)

Set `DB_DRIVER=sqlite3` in `.env` **before** running the install wizard, or choose SQLite in the wizard itself. No separate database container is needed.

| Variable | Default | Required | Description |
|---|---|---|---|
| `DB_SQLITE_PATH` | `./data/hpg.db` | no | Path to the SQLite database file. The directory must be writable by the `app` container. |

SQLite is intended for homelab and single-node installs. It requires no credentials or separate service. For production multi-node deployments use MariaDB/MySQL.

**Upgrading through migration 00179.** SQLite panel and forward-auth users
must sign in again. Review existing basic-auth accounts, manual certificate
links, traffic history and mTLS CA selections on sites whose IDs may have
been reused. The migration cannot identify links already pointing at a
different live record. A missing CA is unlinked with client-certificate
enforcement preserved. The route remains denied unless `mtls.fail_open` is set.

On both database backends the migration recounts node slots, removes orphaned
basic-auth accounts and detaches orphaned manual certificates. Deleting a
route removes its basic-auth accounts and detaches manual certificates.
Reusing a route ID clears its previous access logs and hourly rollups.
Cloning a route now requires a free slot on its node. SQLite reloads the
node configuration on removal so a delayed update preserves a new route.

### Redis

| Variable | Default | Required | Description |
|---|---|---|---|
| `REDIS_ADDR` | `redis:6379` | no | Redis address |
| `REDIS_PASSWORD` | - | yes | Redis password. Compose refuses to start without it; generate one with `openssl rand -base64 24` |
| `REDIS_DB` | `0` | no | Redis database index |

### Caddy

| Variable | Default | Required | Description |
|---|---|---|---|
| `CADDY_ADMIN_URL` | `http://caddy:2019` | no | Internal URL for the Caddy Admin API |
| `CADDY_ACME_EMAIL` | `ops@example.com` | **yes** | Contact address sent to Let's Encrypt |
| `CADDY_ACME_STAGING` | `false` | no | Set `true` to use Let's Encrypt staging CA while testing. ACME settings saved in the panel win over this and over `CADDY_ACME_EMAIL` |

### SMTP

SMTP is configured in the install wizard or the admin panel, not in `.env`.

SMTP must be configured to invite a new client by email: leave the
password empty in the Add client form and the customer gets a set-password link, valid
30 minutes. Without SMTP the password is required.

### Security

| Variable | Default | Description |
|---|---|---|
| `SESSION_COOKIE_NAME` | `hpg_session` | Session cookie name |
| `SESSION_COOKIE_SECURE` | `true` | Always enabled in production. For local HTTP testing use `APP_ENV=development` |
| `SESSION_COOKIE_SECURE_STRICT` | `true` in production | Production always sets Secure on session and challenge cookies. Development defaults to `false` |
| `SESSION_COOKIE_SAMESITE` | `lax` | SameSite policy: `lax`, `strict`, or `none` |
| `RATE_LIMIT_ASK_PER_MIN` | `120` | Per-IP budget per minute for uncached TLS asks. Above the limit, only primary domains, verified aliases and WSS hosts in the shared snapshot receive a live check. |

### CAPTCHA (optional)

| Variable | Default | Description |
|---|---|---|
| `CAPTCHA_PROVIDER` | - | `turnstile`, `recaptcha`, or blank to disable |
| `CAPTCHA_SITE_KEY` | - | Provider site key |
| `CAPTCHA_SECRET` | - | Provider secret key |

### OIDC / SSO

OIDC, OAuth providers and jump-login secrets are configured in the admin panel, not in `.env`.

### External HTTPS upstream

| Variable | Default | Description |
|---|---|---|
| `EXTERNAL_UPSTREAM_ALLOWLIST` | - | Comma-separated FQDNs that the "External HTTPS upstream" host type may proxy to. Empty = feature disabled. |

### Caddy module gates

The full and Portainer stacks default these to match their bundled edge image; Lite fixes them all at `0`. A node that has been probed uses its own module list (node page -> Module capabilities); the flags decide for nodes not probed yet. While such a node runs stock Caddy, set the matching flag to `0`, or it rejects the next config push.

| Variable | Full stack | Description |
|---|---|---|
| `WAF_MODULE_AVAILABLE` | `1` | Per-route Coraza WAF (`coraza-caddy`) |
| `RATE_LIMIT_AVAILABLE` | `1` | Per-route rate-limit handler (`caddy-ratelimit`) |
| `WEIGHTED_LB_AVAILABLE` | `1` | `weighted_round_robin` load-balancing policy |
| `GEOIP_AVAILABLE` | `1` | GeoIP country matcher |
| `LAYER4_AVAILABLE` | `1` | TCP/UDP streams (`caddy-l4`) |
| `CACHE_HANDLER_AVAILABLE` | `0` (`1` in the Portainer stack) | Per-route response cache |
| `DNS01_AVAILABLE` | `0` | Wildcard DNS-01 certificate automation |

### Admin 2FA enforcement

| Variable | Default | Description |
|---|---|---|
| `REQUIRE_ADMIN_2FA` | `0` | Require 2FA for `admin`, `super_admin` and `reseller`. Accounts with only a [passkey](SECURITY.md#webauthn--passkey) must use it for local sign-in. |
| `REQUIRE_ADMIN_2FA_GRACE_HOURS` | `0` | Hours allowed for accounts without any factor to enroll. `0` = immediate effect. |

### Audit SIEM webhook (optional)

| Variable | Default | Description |
|---|---|---|
| `AUDIT_SIEM_WEBHOOK` | - | URL to POST each audit event as JSON. RFC1918 and loopback targets are blocked (SSRF guard). Fire-and-forget. |

### Alert recipients (optional)

Set recipients in **Settings -> Alerts** (super admin only). A value saved
there overrides the variable; an empty field falls back to it. Changes apply
from the next check without a restart.

| Variable | Default | Description |
|---|---|---|
| `ALERT_ADMIN_EMAIL` | first active super admin | Address for alert e-mails. Needs SMTP. |
| `ALERT_ADMIN_PHONE` | - | E.164 number for alert SMS. Needs an SMS gateway. |
| `ALERT_TELEGRAM_CHAT_ID` | - | Chat ID or `@channelname`. |
| `ALERT_TELEGRAM_BOT_TOKEN` | - | Bot token from @BotFather. In the panel it is stored encrypted and never shown. |

**Send a test alert** uses the saved settings and shows the result for each
channel. Webhooks show `queued`, because they are delivered in the background.

A failed backup or verification sends one `backup_failed` alert for that job. A
later successful run of the same kind to the same destination silences an
alert that was not sent yet. If every configured channel fails, the panel
tries again after the cooldown for 24 hours after the failure. Webhook endpoints subscribed to all events receive
both `backup.failed` and `alert.fired` for a failed backup.

---

## 4. Install wizard walkthrough

Open `http://127.0.0.1:8080/install` through an SSH port-forward, or `https://<APP_URL>/install` (see 2.4).

The wizard runs the following ordered steps (`internal/installstate/state.go`):

1. **Welcome** - confirms database and Redis connectivity before proceeding.

2. **Profile** - choose an installation profile: homelab / smallteam / advanced / provider. This tunes defaults for later steps.

3. **Database backend** - choose MariaDB/MySQL (default, requires bundled `mariadb` service) or SQLite (embedded, no extra service). If you set `DB_DRIVER=sqlite3` in `.env` before opening the wizard, this step is pre-selected.

4. **Admin account** - create the first `super_admin` user (email + password). This account owns the panel. Store the credentials; password reset requires SMTP to be configured. Without it, [recover the account from the server](TROUBLESHOOTING.md#lost-admin-password-or-second-factor).

5. **App URL** - confirm the public `APP_URL` the panel will be reachable at; the wizard later pushes a virtual host route for it.

6. **SMTP** - optionally configure outbound mail (used for password reset and notifications). Can be skipped and set later in the admin UI.

7. **Caddy node** - the wizard registers the bundled `caddy` container (from `CADDY_ADMIN_URL`) as the first node, pushes the initial Caddy config via the Admin API, and adds a virtual host route for `APP_URL` → the `app` container so the panel becomes accessible at `https://panel.example.com` (with a valid TLS certificate) without requiring a manual "Add host" step.

On completion the wizard marks the installation finished in its state file. The `/install` path becomes inaccessible.

After the wizard, sign in at `APP_URL` with the admin credentials you created.

---

## 5. Verify install

**Health endpoint:**

```bash
curl -sf http://localhost:8080/healthz && echo "OK"
```

Expected response: `{"status":"ok"}` with HTTP 200.

**Check all containers are running:**

```bash
docker compose -f deploy/docker-compose.yml ps
```

All four services (`app`, `mariadb`, `redis`, `caddy`) should show `running` / `healthy`.

**Confirm Caddy is serving TLS:**

```bash
curl -I https://panel.example.com
```

Expected: `HTTP/2 200` (or `301` redirect to HTTPS). A `526` or certificate error means DNS for `APP_URL` has not propagated yet or `CADDY_ACME_EMAIL` was left as the placeholder.

---

## 6. Upgrade

Production requires an HTTPS `APP_URL`. Include the TLS proxy in `APP_TRUSTED_PROXIES` and have it overwrite `X-Forwarded-Proto` with `https`. The panel rejects HTTP callbacks even for linked accounts.

**Before upgrading**, compare **Admin → Settings → SSO / OIDC** with each provider’s exact registered redirect.

- GitHub and Google use the runtime `APP_URL` plus `/auth/github/callback` or `/auth/google/callback`. Older panels may display the wizard’s HTTP URL. Recreate the app container to pick up environment changes and verify **Authorization callback URL** after upgrading.
- For OIDC, explicitly save the HTTPS **Redirect URL** (usually `https://panel.example.com/auth/oidc/callback`) and update the IdP. Changing `APP_URL` leaves saved OIDC redirects intact.

Test each provider over public HTTPS in a separate session. Restore SSO-only mode before inventory if you temporarily disabled it.

Use the updated Compose file and candidate tags. Validate on the host. Keep `MARIADB_ROOT_PASSWORD` on the host and MariaDB service only. The app checks its runtime environment without a mounted `.env`.
Run the candidate’s read-only doctor against the existing database. Verify the migration version and that the environment selects the wizard’s database. For SQLite add `-e DB_DRIVER=sqlite3 -e DB_SQLITE_PATH=/app/data/hpg.db` before `app doctor`, adjusting the container path.

```bash
docker compose -f deploy/docker-compose.yml --env-file .env config --quiet
docker compose -f deploy/docker-compose.yml --env-file .env pull
docker compose -f deploy/docker-compose.yml --env-file .env run --rm --no-deps app doctor
```

Run the [tunnel preflight](DEPLOY.md#production-upgrade-steps) on every agent host before replacing containers.

### Panel OAuth and OIDC through migration 192

Stop if the database or inventory check fails or **clients: SSO-only upgrade** is missing. For each listed ID, confirm access and have the client link their provider in **Account → Linked login providers**. Test passwordless access since a passkey may require a password.
If linking must wait, verify ownership and obtain the exact OIDC identity as described below. Postpone until access or recovery is assured. Pause sign-ins and account changes on all replicas, repeat the check and back up the database.

Migration 192 marks users with a provider link or retained evidence of prior
panel SSO use. Recovery and unlinking can remove the last link. If no evidence
remains, migration 192 leaves the account's SSO history unknown. An email
match alone cannot retire that client's credentials. The client can sign in
with an existing method and confirm the provider under **Account → Linked
login providers**. Check that clients have a working sign-in method before
enforcing SSO-only mode.

After migration, keep sign-ins paused and retrieve the current account
details for any remaining cases.

```sql
SELECT id, email, CAST(created_at AS CHAR) AS created, auth_epoch
  FROM users
 WHERE role = 'client' AND sso_adopted IS NULL
   AND NOT EXISTS (SELECT 1 FROM oauth_identities WHERE user_id = users.id);
```

Confirm prior **panel** OAuth or OIDC use for the same account against an
archived audit log or a backup containing the provider link. A password reset,
portal login or matching email alone is insufficient. For each confirmed
account, run [the backfill](../scripts/backfill-sso-adoption.sql) in a
transaction, binding the four returned values in order. Verify one row changed
and `sso_adopted = 1` for that ID before committing. Otherwise roll back and
recheck the account. Record the evidence and IDs in the upgrade log.

**Verified linking for SSO-only clients without history.** Keep SSO-only mode enabled. Password reset is unavailable.

1. For each active client who cannot sign in, confirm ownership and the linking request through an independent existing channel such as an authenticated billing account tied to the panel client ID. Have the identity administrator verify the same person and provide the exact issuer (`iss`) and subject (`sub`) for this panel’s OIDC client. Email matches and user-supplied subjects are insufficient.
2. With writes paused, run [link-legacy-oidc.sql](../scripts/link-legacy-oidc.sql) in a transaction. Bind the verified issuer and subject, then the four query values in order. Require one inserted row and compare `user_id`, `provider`, `issuer` and `subject` in `oauth_identities` byte for byte. Roll back on any error, conflict or mismatch. Never reassign links or change adoption flags to allow login.
3. Commit, log the verification and account ID, notify the owner independently and let them test OIDC before restoring general access. The first linked sign-in records adoption and preserves existing credentials.

### FOSSBilling

**FOSSBilling deployments must complete the adapter upgrade and reference backfill
before upgrading the panel.** Pause provisioning, suspend and delete hooks,
including queued retries. Coordinate the cutover with the billing operator.

1. Match each subscription to its panel client and service IDs. Check all services
   within each client for duplicate references, including suspended and terminated
   services. Reconcile collisions against billing records. A provisioning retry
   can select the wrong service when two references match.
2. Preserve unique, valid references exactly as stored. Assign a stable, nonblank
   reference (up to 128 characters) to each missing or conflicting mapping so
   every reference is unique within its client. Update the adapter's records and
   set `external_reference` with `PATCH /api/v1/services/{id}` on the matched
   service. Verify each stored value, including case and spaces. Reprovisioning
   can create a duplicate.
3. Confirm the adapter sends `external_ref` on service creation and URL-encodes
   the reconciled values (`client_id` and `external_ref`) on suspend and delete.
   Update queued requests too. Verify a retry returns the original service ID
   and exercise both lifecycle hooks on a disposable subscription in staging.
   Resume hooks only after all collisions are resolved and both sides use
   the [updated API](API.md).

### Drain and restart

**When crossing 00189 or 00193, including single-node deployments**, pause traffic and route edits. Keep the old panel and agents running while you [drain access and WAF logs](MULTI_NODE.md#drain-telemetry-before-migrations-00189-and-00193), even after deleting the last route.
Check that every enabled forwarder finished rotated files and committed the active file’s final offset. If none are enabled, confirm there is no backlog. Postpone if an agent is offline or behind. Drain once when crossing both together, or again before 00193 from 00189–00192.

After confirming the drain, stop all old app replicas and back up the database. Standalone Goose skips the check. For these migrations only, start one app with the embedded runner and wait for completion. Keep the one-time flag out of `.env`.

```bash
HPG_TELEMETRY_DRAINED=1 docker compose -f deploy/docker-compose.yml --env-file .env up -d app
docker compose -f deploy/docker-compose.yml --env-file .env logs -f app --tail=50
```

For all upgrades, recreate the stack without the confirmation. Add `--profile node` before `up` where enabled.

```bash
docker compose -f deploy/docker-compose.yml --env-file .env up -d
```

Check readiness, tunnel health and any pending SSO recovery above. Resume traffic and route edits after the migration cutoff second has passed.

To pin to a specific release, set `IMAGE_APP` and `IMAGE_CADDY` in `.env`:

```bash
IMAGE_APP=ghcr.io/host-yt/caddy-proxy-manager:1.2.3
IMAGE_CADDY=ghcr.io/host-yt/caddy-proxy-manager-edge:1.2.3
```

---

## 7. Troubleshooting

See [`TROUBLESHOOTING.md`](TROUBLESHOOTING.md) for common issues:

- Container fails to start / MariaDB not healthy
- `APP_SECRET` missing or too short
- TLS certificate not issued (On-Demand TLS `ask` endpoint unreachable)
- Caddy Admin API connection refused
- WireGuard mesh issues (multi-node)
