# Troubleshooting

Common issues and fixes for **Hostyt Proxy Gateway**. For first-install steps see [`INSTALL.md`](INSTALL.md). For production-hardening see [`DEPLOY.md`](DEPLOY.md).

---

## 1. Panel won't start

### APP_SECRET missing or too short

**Symptom:** App container exits immediately; logs contain:
```
FATAL config: APP_SECRET is required (generate with: openssl rand -hex 32)
```
or
```
FATAL config: APP_SECRET must be at least 32 bytes
```

**Fix:** Set `APP_SECRET` in `.env` to the output of `openssl rand -hex 32` and restart:
```bash
docker compose -f deploy/docker-compose.yml --env-file .env up -d app
```

### Database connection failed

**Symptom:** App container keeps restarting; logs contain:
```
dial tcp mariadb:3306: connect: connection refused
```
or
```
Error 1045 (28000): Access denied for user 'hostyt'@'...'
```

**Check MariaDB status:**
```bash
docker compose -f deploy/docker-compose.yml ps mariadb
docker compose -f deploy/docker-compose.yml logs mariadb --tail=30
```

The `app` container depends on `mariadb` reaching healthy state (up to 10 × 10 s retries). If MariaDB itself is unhealthy, fix that first - usually a wrong `MARIADB_ROOT_PASSWORD` or a corrupt volume.

**Access denied:** `DB_USER` / `DB_PASSWORD` in `.env` do not match what MariaDB was initialized with. If you changed the password after the volume was created, you must drop and recreate the volume or update the password inside MariaDB manually:
```bash
docker exec -it $(docker ps -qf name=mariadb) mysql -u root -p
# inside mysql:
ALTER USER 'hostyt'@'%' IDENTIFIED BY 'new_password';
FLUSH PRIVILEGES;
```

### Port already in use

**Symptom:** Caddy container fails to bind port 80 or 443:
```
listen tcp 0.0.0.0:80: bind: address already in use
```

**Fix:** Find and stop whatever is using the port:
```bash
sudo ss -tlnp | grep ':80\|:443'
sudo systemctl stop nginx   # example
```

If another web server must keep running on the host, configure Caddy to bind to a different external port and front it with that web server (see [`DEPLOY.md` § Reverse proxy in front of the panel](DEPLOY.md#4-reverse-proxy-in-front-of-the-panel)).

**If the "whatever" holding the port is `deploy/remote-node/docker-compose.yml` on the same host as `deploy/docker-compose.yml`:** don't run both - the panel's bundled `caddy` service already owns 80/443/443udp and is already node-1, capable of carrying customer traffic. See [`MULTI_NODE.md` § 11 "Colocated Panel + Edge"](MULTI_NODE.md).

---

## 2. Can't reach panel via HTTPS

### Caddy container not running

```bash
docker compose -f deploy/docker-compose.yml ps caddy
docker compose -f deploy/docker-compose.yml logs caddy --tail=50
```

Common cause: Caddyfile syntax error or `ASK_ENDPOINT_URL` pointing at an unreachable host. Check that the `app` container is healthy before Caddy starts.

### ACME email missing or invalid

**Symptom:** Caddy logs contain:
```
no email address provided; ACME account will be anonymous
```
or ACME registration fails with a 400.

**Fix:** Set `CADDY_ACME_EMAIL` in `.env` to a real address and restart the Caddy container:
```bash
docker compose -f deploy/docker-compose.yml --env-file .env up -d caddy
```

### Staging certificate in browser

**Symptom:** Browser shows "Your connection is not private" with issuer `(STAGING) Let's Encrypt`.

Staging is on in **Admin -> Settings** (ACME) or, if those settings were never saved, through `CADDY_ACME_STAGING=true` in `.env`. Turn it off and recreate `app`, then clear Caddy's certificate cache so it re-issues:
```bash
# Stop Caddy
docker compose -f deploy/docker-compose.yml stop caddy

# Remove cached staging certs. `deploy` is the Compose project name
# (`docker volume ls`); in Portainer it is the stack name.
docker run --rm -v deploy_caddy_data:/data alpine \
  find /data/caddy/certificates -type f -name '*.crt' -delete

# Start Caddy again
docker compose -f deploy/docker-compose.yml --env-file .env up -d caddy
```

---

## 3. Host shows "SSL pending" forever

### DNS not yet propagated

The On-Demand TLS flow: browser hits Caddy -> Caddy calls `/internal/ask` -> app checks domain is registered -> Caddy requests cert from Let's Encrypt -> Let's Encrypt makes HTTP-01 challenge back to the domain.

If the domain's A record does not yet point at the node's public IP, the HTTP-01 challenge fails silently and the host stays in `ssl_pending`.

**Check from the server (not your local machine):**
```bash
dig +short yourdomain.example.com
# should return the node's public IP
```

Also verify the `/internal/ask` endpoint reaches the app:
```bash
curl -sf "http://localhost:8080/internal/ask?domain=yourdomain.example.com"
# expected: HTTP 200 (allowed) or 403 (domain not registered / not pointing here)
```

### Let's Encrypt rate limit hit

**Symptom:** Caddy logs contain:
```
too many certificates already issued for exact set of domains
```

Let's Encrypt limits 5 duplicate certificates per 7 days and 50 new certs per registered domain per week. Use `CADDY_ACME_STAGING=true` during bulk testing. In production, wait for the rate limit window to expire or use `DNS01_AVAILABLE=1` with a DNS provider API key for wildcard certs.

### Wrong IP on the host record

In **Admin -> Hosts**, the node field must match the Caddy node whose IP the domain points at. If the host is assigned to Node A but the DNS A record points at Node B, Let's Encrypt will never reach the right node for the challenge.

### The alias is not proven

An alias needs its own ownership proof; the parent route's proof does not cover
it. An unproven alias is not put in the Caddy host matcher and `/internal/ask`
returns 403 for it, so it never gets a certificate. Open the host edit page: the
alias shows as `pending`, with the TXT record to publish. See
[ROUTES.md](ROUTES.md#2-alias-verification).

---

## 3a. Aliases stopped serving after upgrading to 1.4.4/1.4.5

**Symptom:** the primary domain of a route still works, but the extra hostnames
on it return the node's default response or fail TLS, immediately after the
upgrade.

**Cause:** aliases created before 1.4.4 never carried a DNS-TXT ownership proof.
Migration `00138` parks those unproven claims and stops emitting them.

**Fix, in order of preference:**

1. Have each owner publish `_hpg-verify.<alias>` TXT containing the route's
   verify token (shown on the host edit page). The panel re-checks pending
   aliases every ~10 minutes and re-pushes the node automatically.
2. As `super_admin`, review **Security -> Legacy aliases**. It lists exactly
   which routes lost proof, which of their aliases are not serving, and the
   owning client and node, with a CSV export. Approve the claims you can vouch
   for; "Approve all" restores the previous behaviour in one click.

Full description in [ROUTES.md](ROUTES.md#3-legacy-alias-claims-adminlegacy-aliases).

---

## 3b. A route returns 503 with `X-Hpg-Quarantine: custom-handlers`

The route's stored custom Caddy JSON no longer passes the handler allow-list, so
it is served as a terminal 503 instead of being emitted unguarded. The reason is
in the audit log under `route.custom_handlers.quarantined`.

As a platform admin, open the host and save it - the stored chain is
re-sanitized on that save and a non-conforming chain is dropped, so the route
returns to normal on the next push. A restricted or reseller admin's save keeps
the chain and the quarantine. To keep custom handlers, rewrite the chain against the allow-list in
[ROUTES.md](ROUTES.md#4-custom-caddy-json-allow-list-and-quarantine).

---

## 3c. An L4 stream shows status `quarantined`

Check the destination against the [infrastructure deny set](SECURITY.md#deny-set).
For SNI or HTTP host streams, correct any invalid or missing host matchers
and save. The reason for quarantine is shown
under the status pill in the stream list and on the edit page, and is also in
the audit log under `stream.quarantined`.

Two ways back:

- Open the stream, point **Backend IP** / **Upstream port** at a destination
  that passes screening and save. The screen runs inside the save, so the
  quarantine clears in the same transaction; a still-unsafe destination is
  rejected and the stream stays parked.
- If the address became safe on its own (the node it pointed at was
  decommissioned), use **Re-check destination** on the stream. It re-runs the
  real screen - it never just clears the flag - and refreshes the reason when
  the destination is still rejected.

See [SECURITY.md](SECURITY.md#l4-stream-target-screening).

---

## 3d. A route shows `active` but is not being served

**Symptom:** the route's health pill on **Admin -> Hosts** reads `active`, but requests to it fail or don't reach the expected backend.

**Cause:** a second pill under Health tracks the last real compile/push outcome for the route, separately from route status - it can legitimately contradict Health, that's the point. Hover the pill for the stored reason.

- **`quarantined`** - custom handler chain or a stored placeholder failed validation. See §3b above. Re-save the host to re-sanitize (a custom handler chain needs a platform admin, see §3b).
- **`rejected`** - access-portal or mTLS client-cert enforcement could not be emitted (no group/user granted, verifier not configured, or a cert-enforcement gap). Fix the portal/mTLS setting on the host and save.
- **`target rejected`** - a backend/upstream dial target failed the same infrastructure deny-set screen used for L4 streams (§3c above). Point the backend at a destination that passes screening and save.
- **`not emitted`** - the external upstream host is not allow-listed, or its stored secret can't be decrypted. Fix the external-upstream allow-list entry or re-enter the secret.
- **`unchecked`** - never compiled since this check shipped. Not evidence the route is fine, just unknown yet - save the host, or wait for the next push, to get a real status.

- **`push failed N/M`** - the route compiled, but a serving node rejected or never received its last `/load`; that node keeps its previous config. Hover for the node and its error, fix the node (reachability, admin auth, Caddy modules), then **Resync** it.
- **`pending N/M`** - a push is scheduled and has not finished yet; it normally clears within seconds.

`published N/M` means the route compiled and every serving node accepted its last `/load`; no action needed.

---

## 3e. RDP on port 80/443 does not connect

- **Push failed on the node page**: the node image lacks the modules. Run
  `caddy list-modules` in the node's Caddy container and look for
  `layer4.matchers.rdp` and `caddy.listeners.layer4`; update the node image.
  Caddy keeps the previous config, so the sites keep working meanwhile.
- **Node has no layer4 module ticked**: the wrapper is not emitted. Enable it on
  the node and resync.
- **Connection closed at once**: the client is outside the stream's CIDR
  allow-list or inside its deny list.
- **Behind an L4 balancer** with node-level PROXY protocol: the balancer must
  forward to 80/443 and its frontend must listen on 80/443 too, since the port
  is read from the PROXY header.
- **Wrong stream or the default one**: the client sent a different login than
  expected, or none. Capture its first packet (see DEPLOY.md, RDP on the HTTP
  ports) and compare the `mstshash` value with the stream's login prefixes;
  remember the 9-character cut and the domain in front.
- The client must send a standard X.224 Connection Request. A client that
  tunnels RDP over TLS or an RD Gateway (HTTPS) needs a normal HTTP host instead.

## 4. Caddy node shows offline

### WireGuard not connected (remote nodes)

The panel reaches remote nodes via their WireGuard IP (e.g. `10.66.0.2:2019`). If WireGuard is down, all Admin API calls time out and the node shows offline.

**On the manager host:**
```bash
sudo wg show wg0
# should list the remote peer with a recent "latest handshake"
```

**On the remote node:**
```bash
sudo wg show wg0
sudo wg show wg0 transfer   # confirm traffic is flowing
```

If no handshake: check that UDP 51820 is open on the manager's firewall, the node's public endpoint is correct in **Settings -> WireGuard**, and the join token was redeemed (not expired).

### Mesh PSK mismatch: node goes offline about 2 minutes after enabling

**Symptom:** you enabled or rotated the mesh WireGuard preshared key, everything
looked fine, and one to two minutes later the node went offline in the panel.
Config pushes and resyncs to it fail; visitor traffic the node already serves
keeps working.

**Cause:** the two sides disagree about the PSK. WireGuard keeps an established
session until the next handshake (`REKEY_AFTER_TIME` = 120 s), so a mismatch
never shows up immediately. This happens when the rekey script rewrote
`wg0.conf` on the node but the confirm never reached the panel - the run was
interrupted, or the panel compensated back to the old key after failing to
render its own config. A confirm that answered `204` is not a cause: the staged
key is cleared only once the panel's config has been written, so a `204` means
both sides are on the new key. On a multi-replica panel, allow 60 s for the
other replicas to re-render their own `wg0.conf` before calling it a
mismatch.

**Confirm it:**

```bash
# on the node and on the manager host
sudo wg show wg0
# 'latest handshake' stops advancing; one side prints
# 'preshared key: (hidden)' and the other does not
```

The panel's node detail page shows the PSK state: `active`, `pending
confirmation`, or `not set`. `pending` plus a node that stopped handshaking
means the node applied a key the panel has not finished applying on its own
side.

**Fix, in order of preference:**

1. **Re-run the rekey command** from the node page. Confirm is idempotent for
   the token's 30-minute lifetime, so re-running finishes the job:

   ```bash
   curl -fsSL https://panel.example.com/install/node-psk.sh | sudo bash -s -- \
     --panel https://panel.example.com
   ```

   and paste the token when prompted.

   If the token has expired, click **Rotate PSK** for a fresh one first.

2. **Restore the backup on the node.** The script keeps
   `/etc/wireguard/wg0.conf.bak.<epoch>`:

   ```bash
   cp /etc/wireguard/wg0.conf.bak.<epoch> /etc/wireguard/wg0.conf
   wg syncconf wg0 <(wg-quick strip wg0)
   # only if the backup has NO PresharedKey line - syncconf cannot remove one
   grep -q '^PresharedKey' /etc/wireguard/wg0.conf ||
     wg set wg0 peer $(wg show wg0 peers) preshared-key /dev/null
   ```

3. **Emergency exit.** Click **Clear PSK** in the panel (panel side only), then
   remove the line on the node:

   ```bash
   sed -i '/^PresharedKey/d' /etc/wireguard/wg0.conf
   wg set wg0 peer $(wg show wg0 peers) preshared-key /dev/null
   ```

   `wg syncconf` cannot remove a preshared key - an absent line means "keep
   the current one" - so the `wg set` is the half that clears the running
   interface.

   The mesh comes back without a PSK; re-enable it later.

Note that the rekey endpoints answer `404` for a bad *or* expired token by
design, so "panel refused the token" does not tell you which - generate a fresh
one. Audit entries `node.psk.enable` / `node.psk.rotate` /
`node.psk.confirm` / `node.psk.clear` show how far the flow got;
`node.psk.compensate.failed` means the panel could not roll itself back and the
PSK must be cleared. Background: [POST_QUANTUM.md](POST_QUANTUM.md).

### Peer pull returns 409: "node-agent predates preshared-key support"

**Symptom:** the `hpg-node-agent` container on one node logs its peer pull
failing, and customer tunnels on that node stop picking up peer changes.
`GET /api/node/wg/peers` answers `409` with *node-agent predates preshared-key
support; upgrade it, or rotate these peers' keys to drop their PSKs*. Tunnels
already established on that node keep working.

**Cause:** the agent did not declare preshared-key support on the pull, and
peers on that node carry preshared keys. Support is negotiated on the pull
itself, not read back from what an earlier build reported, so this means the
agent running right now is older than PSK support - usually a rollback, a
pinned image tag, or a container that was never redeployed. Serving it the peer
set would be worse than refusing: it ignores the `preshared_key` field and
applies every peer without it, dropping all PSK-bearing tunnels on the node in
one `wg syncconf`. The panel also corrects the node's stored capability on that
same request, so no new peer is issued a key it could not install.

**Fix:**

1. Upgrade the agent on that node - pull the current `hpg-node-agent` image and
   recreate the container. The next pull succeeds on its own; no panel-side
   action is needed.
2. If you cannot upgrade, rotate those peers' keys from the panel. Rotation
   degrades instead of failing: it reissues them without a PSK, clears
   `psk_enc` and audits `wg_peer.psk_dropped`. With no PSK-bearing peers left,
   the node is served normally again - and those tunnels are back to classical
   WireGuard, so treat it as temporary.

### Clear PSK reports that the panel config could not be written

**Symptom:** **Clear PSK** on the node page comes back with *PSK not cleared:
the panel WireGuard config could not be written, so nothing changed*, and the
`PSK` pill is still there.

**Cause:** the panel could not rewrite its own `wg0.conf` - a full or read-only
volume, or wrong permissions on the WireGuard config directory. The database
change is rolled back, so both sides are still on the old key and the mesh is
still up.

**Fix:** do **not** strip the `PresharedKey` line on the node. The panel still
has the key; removing it on the node is exactly what would take the mesh down,
and that is why no node-side command is printed in this case. Check the panel
logs for `node psk clear: wg render failed`, make the WireGuard config
directory writable, and retry **Clear PSK**.

If the logs instead show `node psk clear: RESTORE FAILED` (audit entry
`node.psk.clear.failed`), the restore itself did not land: the database no
longer has the key while the panel's `wg0.conf` may still carry it. The next
successful render - at the latest the 60 s mesh reconcile - drops it there too,
so once the directory is writable again, finish the clear on the node as well:

```bash
sed -i '/^PresharedKey/d' /etc/wireguard/wg0.conf
wg set wg0 peer $(wg show wg0 peers) preshared-key /dev/null
```

### Caddy Admin API unreachable

**On the manager, for the local bundled Caddy:**
```bash
curl -sf http://localhost:2019/config/ | head -c 200
# 2019 is internal-only; run from inside the container or the host
docker exec $(docker ps -qf name=caddy) curl -sf http://localhost:2019/config/
```

**For a remote node (from the manager, over WireGuard):**
```bash
curl -sf http://10.66.0.2:2019/config/ | head -c 200
```

`connection refused` means the Caddy container on that node is not running. SSH to the node and check:
```bash
docker compose -f /opt/hostyt-node/docker-compose.yml ps
docker compose -f /opt/hostyt-node/docker-compose.yml logs caddy --tail=30
```

---

### Node goes down after a config push and `GET /config/` hangs

Symptom: right after a push (for example **Renew certificate now** on a host)
the node shows as down and the Caddy container as unhealthy, while sites keep
serving. Inside the Caddy container `curl -m 15 http://127.0.0.1:2019/config/`
times out with no bytes, and `/debug/pprof/goroutine?debug=2` shows a config
change blocked in `reverseproxy.writeCloseControl`.

Cause: Caddy closed WebSocket streams of the previous config while holding its
config lock, and a client that stopped reading blocked the close
(caddyserver/caddy#8308). Panels from 1.14.0 emit `stream_close_delay` on every
`reverse_proxy`, which avoids it.

Fix: upgrade the panel; the next push carries the setting. The first push
after the upgrade still replaces an old config without it, so it can hang a
node once. On an older panel, right after the upgrade, or to recover a node
that is stuck now, restart only its Caddy container
(`docker restart <caddy container>`); traffic resumes at once and the panel
re-pushes the config.

## 4a. A manual edit on a node keeps getting reverted

**Symptom:** you change something directly on a Caddy node (its admin API, or the node's config on disk) and it disappears on the next resync.

**Cause:** the drift reconciler (§10 "Force a Caddy config resync"; also runs automatically every ~5 minutes) hashes and compares the node's live config against the DB on every managed config subtree, not just the HTTP route array:

- `apps/http/servers/srv0` - HTTP routes and match logic
- `apps/tls/automation/policies` - wildcard cert (DNS-01) policies
- `apps/layer4` - L4 stream configuration

Any hand edit inside one of those paths is DB-derived state and gets treated as drift - it is silently overwritten on the next sweep. This isn't new clobbering, just faster/more complete detection of it than before.

Deliberately **not** compared, so these are safe to leave hand-edited: `admin.listen` and top-level logging (operator infra bind, not DB state), `apps.cache` (static per-install block), `apps.tls.certificates` (Caddy populates this itself from ACME/manual issuance - it's never byte-equal to anything the panel sends, so comparing it would flag permanent drift).

**Fix:** make the change through the panel (host edit, node settings, DNS-01 policy, L4 stream) instead of on the node directly, so it becomes the desired state instead of being reverted.

---

## 5. Node join fails

### Token expired

Join tokens have a 30-minute TTL. If the `curl | bash` command was run more than 30 minutes after the token was generated, the join script exits with:
```
Error: join token expired or invalid
```

**Fix:** Go to **Admin -> Caddy nodes -> Auto-join -> Generate join command** and generate a new token. Run the new command immediately.

### Firewall blocking WireGuard

After the join script runs, the new node sends a WireGuard handshake to the manager on UDP 51820. If the manager's firewall drops inbound UDP 51820 from the node's public IP, the peer never connects.

**Check on the manager:**
```bash
sudo ufw status | grep 51820
# or
sudo iptables -L INPUT -n | grep 51820
```

**Allow if missing (ufw example):**
```bash
sudo ufw allow 51820/udp
```

Also confirm the node's own firewall allows outbound UDP 51820.

---

## 6. 2FA locked out

### Recovery codes

During 2FA enrollment the panel displays 8 one-time recovery codes. Each code is single-use and bypasses the TOTP requirement. Use one on the login screen by entering it in place of the 6-digit code.

If you did not save them, recover the account from the server.

### Lost admin password or second factor

Anyone who can run commands in the `app` container can recover an `admin` or
`super_admin` account. SMTP and Redis are not needed.

```bash
# Find the account
docker compose -f deploy/docker-compose.yml --env-file .env exec app \
  /app/server recover-admin --list

# Set a generated password, printed once
docker compose -f deploy/docker-compose.yml --env-file .env exec app \
  /app/server recover-admin --email admin@example.com

# Or read your own password (at least 12 bytes, not a common one, one line) from a file
docker compose -f deploy/docker-compose.yml --env-file .env exec -T app \
  /app/server recover-admin --email admin@example.com --password-stdin --yes < file
```

The command asks you to type the e-mail address before it changes anything.
`--yes` skips the question and is required with `--password-stdin`. Add
`--lang pl` for Polish messages.

In one transaction it:

- sets the new password
- removes TOTP, SMS and e-mail codes, recovery codes, trusted devices,
  passkeys and linked sign-in providers
- marks the e-mail address as unverified, so a provider account with the same
  address cannot link itself again. To use SSO, sign in with the password and
  link the provider from the account page
- ends all sessions, revokes the account's API keys and cancels its reset links
- writes `admin.recovery.cli` to the audit log

If any step fails, the account stays as it was. Other accounts, the role and
the client scope do not change. An inactive account is refused unless you add
`--activate`.

Afterwards sign in, change the password on the **Users** page and set up a
second factor again. Notes:

- Only the password goes to standard output, messages go to standard error.
  Prefer `exec`: Docker can keep the output of `run` containers in its logs.
  If the panel does not stay up, use
  `run --rm --no-deps app recover-admin ...` and change the password after
  signing in.
- After too many failed sign-ins the login form can stay blocked for up to 15
  minutes. The panel can use the old 2FA status for up to a minute.
- With mandatory admin 2FA the new password still works. The panel then sends
  you to `/admin/2fa/required` to enroll a factor before anything else.
- `admin` and `super_admin` can use a password in SSO-only mode. Expand
  **Admin password sign-in** on the login page.
- The command uses the database saved by the install wizard and never runs
  migrations. If it reports a missing column, start the panel once on the same
  version first.
- On an instance with `HPG_SLAVE=1` the panel is read-only, so you cannot
  change the password or enroll a factor there. Recovery changes the database
  this instance uses, instance sync does not copy accounts. If the master uses
  the same database, sign in on the master.
- Changing the password on the **Users** page removes passkeys. Change it
  before you add one, or enroll TOTP first when 2FA is mandatory. Restricted
  admins cannot open that page: use `--password-stdin` for their own password.

### REQUIRE_ADMIN_2FA enforcement locked everyone out

If `REQUIRE_ADMIN_2FA=1` was set without `REQUIRE_ADMIN_2FA_GRACE_HOURS` and no admin has 2FA enrolled:

**Fix:** Set `REQUIRE_ADMIN_2FA=0` in `.env` and restart the app container, log in, enroll 2FA on all admin accounts, then re-enable:
```bash
docker compose -f deploy/docker-compose.yml --env-file .env up -d app
```

---

## 7. Database migration failed

### Goose error on startup

Migrations run automatically via the embedded goose runner. Errors appear in app logs:
```
goose: failed to migrate db: ERROR 1091 (42000): Can't DROP 'idx_foo'; check that it exists
```
or
```
goose: migration 0031_some_table.sql: pq: column "foo" of relation "bar" already exists
```

**Check current migration state:**
```bash
docker exec $(docker ps -qf name=mariadb) \
  mysql -u root -p hostyt_proxy -e "SELECT version_id, is_applied, tstamp FROM goose_db_version ORDER BY id DESC LIMIT 10;"
```

**Common causes and fixes:**

- **Migration applied twice:** Goose tracks applied migrations in `goose_db_version`. If a migration file was renamed or its checksum changed, goose may try to re-apply it. Do not rename migration files after they have been applied.
- **Manual schema change conflicts:** If you modified the schema manually (e.g., added an index that a migration also adds), drop the conflicting object and restart.
- **Dirty migration state:** A partially applied migration leaves the DB in an inconsistent state. Restore from backup (see [`DEPLOY.md` § Backup](DEPLOY.md#6-backup)), or fix the schema manually and mark the migration as applied:
  ```bash
  docker exec -it $(docker ps -qf name=mariadb) mysql -u root -p hostyt_proxy
  -- After manually applying the migration:
  INSERT INTO goose_db_version (version_id, is_applied) VALUES (31, 1);
  ```

### Reseller migration guard: "manual repair required"

**Symptom:** startup stops on migration `00124_resellers.sql` or `00126_reseller_plans.sql` with an error such as:
```
migration 00124: resellers table exists with an unexpected shape - manual repair required
```
or a variant naming a different table/column (`resellers.reseller_plan_id`, `reseller_plan_node_groups`, `reseller_plan_features`, ...) with "unexpected shape" or "unexpected type".

**Cause:** these two migrations are the ones an interrupted upgrade is most likely to land on. Every DDL step checks `information_schema` first; if the table or column already exists, it verifies the shape (column count, `DATA_TYPE`) before building on it, and hard-stops instead of continuing when it doesn't match.

**Do not just restart the container in a loop.** A blind retry re-runs the same guard and fails again - the schema genuinely doesn't match either a clean pre-migration state or a correctly-applied one (an earlier interrupted attempt, a manual edit, or a restore from a backup taken mid-migration). Inspect the named table/column by hand and compare it against the `CREATE TABLE`/column definition in `migrations/00124_resellers.sql` or `migrations/00126_reseller_plans.sql`, then either fix the object to match or drop it and let the migration recreate it before restarting.

---

## 8. Redis overcommit warning

Redis may log this warning during container startup:

```
WARNING Memory overcommit must be enabled!
```

Redis still starts, but background saves or replication can fail under memory pressure. This is a Linux host kernel setting, not an application setting. Fix it on the Docker host:

```bash
sudo sysctl -w vm.overcommit_memory=1
echo 'vm.overcommit_memory = 1' | sudo tee /etc/sysctl.d/99-hostyt-redis.conf
sudo sysctl --system
```

Then restart the Redis container:

```bash
docker compose -f deploy/docker-compose.yml restart redis
```

---

## 9. Preflight doctor

Before chasing individual symptoms above, run the built-in doctor - it checks the panel and each Caddy node in one pass and prints a PASS/WARN/FAIL table with a one-line fix per row. Read-only: no DB writes, safe to run anytime, including before install.

### Panel doctor

Run inside the `app` container (same env vars as normal boot):

```bash
docker exec $(docker ps -qf name=app) /app/server -doctor
# or: /app/server doctor
```

Checks: config/env loads, DB reachable + migrations version + server version, Redis reachable, panel bind port free, each enabled Caddy node's admin API + module probe + tunnel state, and WireGuard prerequisites on the panel host (WARN-only - most deployments run Caddy locally and never need WireGuard).

Exit code is `1` if any check FAILed - useful in a pre-deploy CI/health-check step:

```bash
docker exec $(docker ps -qf name=app) /app/server -doctor || echo "preflight failed, see table above"
```

Sample output against a misconfigured environment:

```
Hostyt Proxy Gateway - panel preflight doctor

STATUS  CHECK                          DETAIL
FAIL    config: environment variables  APP_SECRET must be set (>=32 chars) - set required env vars, see docs/INSTALL.md
FAIL    database: reachable            db ping timeout: context deadline exceeded - verify DB_HOST/DB_PORT/DB_USER/DB_PASSWORD (or DB_DSN) and that the database is running
FAIL    redis: reachable               dial tcp: lookup redis: no such host - verify REDIS_ADDR/REDIS_PASSWORD and that Redis is running
PASS    port: panel bind (APP_BIND)    0.0.0.0:8080 is bindable
WARN    caddy nodes                    skipped: database unreachable, cannot enumerate nodes
WARN    wireguard: wg binary           not found on PATH - install wireguard-tools if you plan to join remote nodes
WARN    wireguard: kernel module       no kernel module and no wireguard-go fallback - remote node mesh will not work

1 passed, 3 warned, 3 failed
```

### Node-agent doctor

Run on the Caddy node itself (needs the same env vars the agent normally reads):

```bash
docker exec $(docker ps -qf name=hpg-node-agent) /usr/local/bin/hpg-node-agent -doctor
# or: hpg-node-agent doctor
```

Checks: local Caddy admin API reachability (override the URL with `HPG_CADDY_ADMIN_URL`, default `http://localhost:2019`), ports 80/443 free or already owned by the local Caddy, the `wstunnel` binary present when `HPG_TUNNEL_TRANSPORT` is `wss`/`auto`, and outbound reachability to `HPG_PANEL_URL` (skipped if unset - a node isn't necessarily joined yet).

---

## 10. Useful diagnostic commands

### View logs

```bash
# All services
docker compose -f deploy/docker-compose.yml logs -f --tail=100

# Single service
docker compose -f deploy/docker-compose.yml logs -f app --tail=100
docker compose -f deploy/docker-compose.yml logs -f caddy --tail=100
docker compose -f deploy/docker-compose.yml logs -f mariadb --tail=50
```

### App container shell (distroless - no shell available)

The app image is distroless; `docker exec ... sh` will fail. Use `curl` or `wget` from within the container via an ephemeral debug container on the same network:

```bash
docker run --rm --network deploy_internal \
  curlimages/curl curl -sf http://app:8080/healthz
```

Or run diagnostic commands against the exposed port:
```bash
curl -sf http://localhost:8080/healthz && echo OK
curl -sf http://localhost:8080/internal/ask?domain=test.example.com
```

### MariaDB shell

```bash
docker exec -it $(docker ps -qf name=mariadb) mysql -u hostyt -p hostyt_proxy
```

### Check WireGuard mesh status

```bash
# On the manager host (host network, outside Docker)
sudo wg show wg0

# Full peer table including last handshake and transfer bytes
sudo wg show wg0 dump
```

A peer with `latest handshake: X seconds ago` less than 3 minutes is connected. A peer with no handshake or a very old one is disconnected - check the node.

### Caddy config currently loaded

```bash
# From the manager host (Caddy admin is internal; use the container)
docker exec $(docker ps -qf name=caddy) \
  wget -qO- http://localhost:2019/config/ | python3 -m json.tool | head -80
```

### Caddy health on a remote node (over WireGuard)

```bash
curl -sf http://10.66.0.2:2019/config/ | python3 -m json.tool | head -20
# replace 10.66.0.2 with the node's WireGuard IP
```

### Force a Caddy config resync

From the panel UI: **Admin -> Caddy nodes -> (node) -> Sync**. This re-pushes the full config from the DB to that node's Admin API.

To trigger it from the command line (with an API key from **Admin -> API keys**):
```bash
curl -X POST https://panel.example.com/api/v1/nodes/<node-id>/resync \
  -H "Authorization: Bearer <api-key>"
```

---

## 11. Running the 2-node active_active e2e harness locally

Multi-node setups (an active_active or failover `node_group` with more than
one Caddy edge) are the part of this project most likely to bite a new
operator - route placement, DNS-ownership checks, and Caddy config fan-out
all have to line up across every node in the group. `deploy/integration/
e2e_multinode.sh` boots the real panel image plus two **stock** Caddy edge
nodes end to end and exercises exactly that path: create an active_active
node_group, register both nodes, create a route, confirm both nodes' Caddy
configs pick it up, confirm both serve real traffic, kill one node, confirm
the panel's health poller marks it down, confirm the surviving node keeps
serving.

Run it with:
```bash
make e2e-multinode
# or directly:
deploy/integration/e2e_multinode.sh
```

It brings up `deploy/integration/docker-compose.multinode.yml` (panel built
from the repo `Dockerfile`, mariadb, redis, a fake DNS server, a `whoami`
upstream, and two `caddy:2.11.9` edge nodes), drives the panel through its
public install wizard + REST API v1, asserts each step, and always tears the
stack down on exit (`trap ... EXIT`), pass or fail.

**Requirements:** Docker Desktop (or another compose v2 engine) running
locally. Nothing binds host port 3306 - a local MySQL/MariaDB on that port
is fine, the stack's own MariaDB is container-internal only. Panel/Caddy
ports are published on random loopback ports (`127.0.0.1::<port>`) under a
per-run compose project, which the script reads back with `docker compose
port` - concurrent runs never collide.

**Gotchas the script already routes around** (see `# TODO(api-gap):`
comments in the script for the precise, load-bearing detail on each):

- The install wizard is the only way to create the schema (migrations run
  inside its `/install/db` step) and the first admin user - there is no
  headless/API bootstrap path, so the script drives `/install/*` with curl.
- Minting the *first* REST API key has no REST equivalent either (chicken-
  and-egg: `/api/v1/*` itself requires a bearer key already). The script
  logs in, scrapes the CSRF token, and POSTs `/admin/api-keys` like a
  browser would.
- `internal/dns.Check()` (the DNS-ownership gate every route must pass
  before it's pushed to Caddy) dials `1.1.1.1`/`8.8.8.8` directly, not the
  container's local resolver - so a fake test domain can never resolve
  without help. The compose file points `HPG_DNS_RESOLVERS` at a small
  CoreDNS container (`deploy/integration/multinode/coredns/`) that answers
  authoritatively for the scenario's test domain.
- A node created via `POST /api/v1/nodes` is left unapproved
  (`approved_at IS NULL`) and is therefore invisible to route placement
  until an admin approves it - there's no REST endpoint for that, so the
  script does one `UPDATE caddy_nodes SET approved_at = NOW()` after
  registering the second node.
- `POST /api/v1/clients` returns `user_id`, not the `clients.id` every
  other client-scoped endpoint actually needs - the script does a follow-up
  `GET /api/v1/clients` and matches by email.

If you hit a real product bug (not a harness issue) while iterating on this
script, do not fix it in the same branch - report it and, if the fix is
trivial, work around it in the harness only.

---

## 12. A previously-working backup starts failing

**Symptom:** a scheduled or manual job in **Admin -> Backups** that used to succeed now reports failed.

**Cause:** a backup now fails the whole job instead of reporting success when a required component can't be read or the archive can't be closed cleanly. A newly-failing backup is therefore a real signal, not noise - check the job's error text on the page first; it names the failing step (dump, a specific file read, or the archive close).

**Check disk space.** The DB dump streams through a temp file instead of being held in memory (`hpg-dump-*.sql`), and the finished archive is also assembled in a temp file (`hpg-backup-*.tgz`) before upload - both in the container's OS temp directory, so a full disk fails the job partway through. The `app` image is distroless (no shell, no `df` inside it - see §10), so check the host disk backing the container's writable layer instead:
```bash
df -h "$(docker info -f '{{.DockerRootDir}}')"
```
A scheduler sweep removes orphaned temp files matching those two patterns once they're older than 2 hours, on every scheduler tick (even if scheduled backups are disabled) - it won't free space fast enough to save a run that's failing right now.

**Dump timeout.** The DB dump runs inside one consistent read-only snapshot capped at 15 minutes. On a database large enough that the dump used to finish just under that, a newly-timing-out dump usually means the DB grew, not that anything broke.

### Reading the manifest

Each archive's `manifest.json` lists every component instead of a flat file list:
```json
{"name": "dump.sql", "required": true, "status": "ok"}
```
- `required: true` (`dump.sql`, `install_state.json`) - a failure here fails the whole job, so seeing one of these with anything other than `status: "ok"` should not happen; report it.
- `required: false` (`wg/*`) - `status: "ok"` means the WireGuard config directory existed and was archived; `status: "skipped"` with `detail: "directory absent"` means this install doesn't use WireGuard - not a problem.

---

## 13. Secret rotation blocked or interrupted

`cmd/rotate-secret` (see [`SECURITY.md` § Rotating APP_SECRET](SECURITY.md#rotating-app_secret)) writes a recovery journal before touching anything, commits the DB (one atomic transaction), advances the journal, then rewrites the state file - so a crash at any step is resumable instead of leaving the DB and state file on different keys.

### Telling what state you're in

A journal file next to the state file (`<state path>.rotate-journal`, e.g. `./data/install_state.json.rotate-journal`) means a previous `--apply` run did not finish. Stage `db_done` means the DB has committed to the new secret and the state file may not have; stage `intent` means the run died around the DB commit, and the re-run checks the DB to see which side of it landed.

### Resuming an interrupted rotation

Re-run the exact same command (same `--state`, `--old-secret`, `--new-secret`, `--apply`). The tool detects its own journal and logs:
```
[resume] journal <path>: DB already rotated - verifying and finishing the state file step
```
It will not attempt to re-decrypt the DB under `--old-secret` (which would now fail, since the DB is already on `--new-secret`) - it only finishes the state file step. On success the journal is removed automatically.

### A journal blocks a new rotation

Trying to start a *different* rotation (different `--old-secret`/`--new-secret`) while a journal from an unfinished one is present fails with:
```
incomplete rotation journal at <path> belongs to a different --old-secret/--new-secret pair; finish that rotation
with its original secrets, or remove the journal only after confirming the DB and state file already match
```
Do not delete the journal to work around this without doing what it says first: finish the original rotation with its own secrets, or manually confirm the DB and `install_state.json` are already consistent with each other (both on the same key) before removing `<state path>.rotate-journal`. Removing it without that check risks leaving the DB and state file on different keys with nothing left to detect it.

If the process reports it committed the DB but could not advance the journal, the intent journal is still on disk: re-running the same command detects the landed commit and finishes the state file.

## 14. Every login fails with "Captcha verification failed"

If the stored CAPTCHA secret can't be decrypted (typically after `APP_SECRET`
changed without `hpg-rotate-secret`), the panel refuses CAPTCHA checks instead
of switching CAPTCHA off, and the log shows `captcha: setting decrypt failed`. Fix
the key first if other secrets are also unreadable. To get back in, clear the
CAPTCHA settings and restart the panel, then set CAPTCHA up again under
Settings:

```sql
DELETE FROM settings WHERE `key` LIKE 'captcha.%';
```

---

## 15. After upgrading to 1.9.0

- **DNS records disappeared.** On the first reconcile pass the panel deletes, at the
  provider, the DNS records it created for routes that are deleted, disabled,
  unverified or no longer steered. Records created by hand are never touched.
- **Log field renamed.** Node-token mismatch warnings now log `token_fp` (a
  fingerprint) instead of `token_prefix`; update any log queries or alerts.
