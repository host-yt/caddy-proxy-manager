# Deploy Guide

Production-hardened deployment for **Hostyt Proxy Gateway**. Covers Docker Compose, Portainer, reverse-proxy front-end, module gates, backups, sizing, and upgrades.

For the initial first-install walkthrough see [`INSTALL.md`](INSTALL.md). For multi-node WireGuard mesh see [`MULTI_NODE.md`](MULTI_NODE.md).

---

## 1. Production checklist

Before starting the stack on a public VPS, verify every item:

**Secrets**

- [ ] `APP_SECRET` is set to a fresh 64-char hex value:
  ```bash
  openssl rand -hex 32
  ```
  Never reuse a value from another project. Rotating this key after install invalidates all encrypted settings rows - take a DB backup before rotating.

- [ ] `DB_PASSWORD`, `MARIADB_ROOT_PASSWORD` and `REDIS_PASSWORD` are changed from the `change_me_*` placeholders to strong unique passwords.

- [ ] `.env` is excluded from git (`grep '\.env' .gitignore` should match). Never commit it.

**TLS and cookies**

- [ ] Production requires an HTTPS `APP_URL` and enforces secure, strict cookies. For local HTTP testing set `APP_ENV=development`.
- [ ] `CADDY_ACME_STAGING=false` (default). Use `true` only while testing to avoid burning Let's Encrypt rate limits; flip back before going live.
- [ ] `CADDY_ACME_EMAIL` is set to a real address. Let's Encrypt contacts it for expiry warnings and policy changes.

**Firewall**

| Port | Proto | Required on | Purpose |
|------|-------|-------------|---------|
| 80 | TCP | manager + every node | HTTP, ACME HTTP-01 challenge |
| 443 | TCP + UDP | manager + every node | HTTPS + HTTP/3 |
| 51820 | UDP | manager only | WireGuard mesh (multi-node) |
| 2019 | - | - | Caddy Admin API - **must not be exposed publicly** |
| 8080 | TCP | manager | Panel web UI - expose only if not behind a reverse proxy |
| custom | TCP/UDP | every node | **L4 streams**: each stream rule listens on a port you configure; map those ports in `docker-compose.yml` under the `caddy` service `ports:` section. Example: `"5432:5432"` for a PostgreSQL passthrough stream. |

The Caddy Admin API (`:2019`) stays on the internal Docker network (`internal` bridge). Never map it to `0.0.0.0`.

### L4 stream port mapping

Each L4 stream (TCP/UDP passthrough) created in the panel binds a port on the node's Caddy process. Caddy can only serve a port that is mapped through the Docker port bindings. For each L4 stream you create, add the corresponding port mapping to the `caddy` service in your compose file:

```yaml
# deploy/docker-compose.yml - caddy service
services:
  caddy:
    ports:
      - "80:80"
      - "80:80/udp"
      - "443:443"
      - "443:443/udp"
      # --- L4 streams ---
      - "5432:5432"     # PostgreSQL passthrough
      - "6379:6379"     # Redis passthrough
      - "25565:25565"   # Minecraft server
```

After adding ports, restart the Caddy container (`docker compose up -d caddy`) and resync the node from the panel so Caddy picks up the new stream configuration.

The stream listen port can be changed on the edit page; map the new port as above and
resync the node.

Stream settings:

- **Trusted PROXY senders** (CIDRs): required when inbound PROXY protocol is on. Only
  connections from these addresses are accepted; others are closed, so an empty list
  closes every connection.
- Upstream weights other than 1 are refused (one line per backend, no weight).

### Customer tunnel destinations

Each node reserves its configured tunnel subnet even while the tunnel is
disabled. HTTP routes and streams check peer ownership on the serving node.
Only the self-client of an unrestricted `super_admin` outside reseller scope
can use another client's peer. Bind an HA tunnel to use each node's local member.

Review the [backend and tunnel rules](ROUTES.md#7-backend-address-pinning)
and run the doctor's tunnel inventory before resyncing tunnel nodes. Check
host status and quarantined streams before allocating new peers. Rebind
references to peers on a departing node before deleting it.

### RDP on the HTTP ports (80/443)

A stream with match mode **RDP (share HTTP port 80/443)** can use listen port
80 or 443 without taking the port away from the HTTP sites. Remote Desktop
clients send no SNI and no Host header, but their first bytes are a TPKT +
X.224 Connection Request, which never looks like TLS or HTTP. The panel puts a
`caddy.listeners.layer4` listener wrapper in front of the HTTP server: RDP
connections go to the stream's upstream, every other connection reaches the
normal sites unchanged.

- No extra port mapping: 80/443 are already published for the `caddy` service.
- Protocol is TCP. Inbound PROXY protocol comes from the node setting
  (Nodes -> PROXY protocol), not from the stream; outbound PROXY protocol, CIDR
  allow/deny and upstreams (including tunnel peers) work as on any stream.
  The allow/deny list applies to RDP connections only.
- Several RDP streams can share 80/443, told apart by **login prefix**: put
  prefixes such as `ww` in Match values, and connections whose login starts
  with one go to that stream (case-insensitive). The login comes from the
  `mstshash` cookie in the client's first packet: Windows' client cuts it to
  9 characters, and with a domain it starts with the domain (`corp/jan`).
  One stream per node and port may have no prefix; it takes every other login
  and clients that send none. Without such a default, unknown logins are not
  proxied. A prefix must not equal or overlap (`w` vs `ww`) a prefix of any
  other RDP stream on the proxy.
- A default stream and prefixed streams on the same node and port must belong to the
  same reseller, or the same client for a client-scoped admin. Only unrestricted
  platform admins can configure exceptions. Review existing mixed-owner
  listeners on upgrade. They keep routing until an operator changes them.
- The login is typed by the client, so prefixes route connections; they are
  not access control. Use the CIDR allow/deny lists to restrict who connects.
- To check what a client sends, capture on the node:
  `tcpdump -A -i any -c 5 'tcp port 443 and tcp[((tcp[12]&0xf0)>>2)]=3'` and
  look for `Cookie: mstshash=`. A client that sends no cookie can only reach
  the default stream.
- RDP on any other port is one stream per port with its own listener (map the
  port as above); login prefixes are only used on 80/443.
- Routing by public IP instead: Caddy runs on a Docker bridge network and sees
  the container address, not which host IP was dialled. Publish the second IP
  to a separate container port and give it an ordinary RDP stream, e.g.
  `"203.0.113.20:443:13389"` in the `caddy` service `ports:` plus an RDP stream
  on listen port 13389. Clients dial the second name on port 443.
- The wrapper is emitted only while an enabled RDP stream exists on a node that
  has the layer4 module; otherwise the node config is unchanged.
- The wrapper covers both 80 and 443 as soon as one RDP stream uses either
  (Caddy serves both ports from one HTTP server); each RDP stream only matches
  its own port. A new connection on 80/443 that stays silent for 10 s is
  closed, since the matcher waits for its first bytes. Browsers and TLS
  clients speak first and are not affected. Open RDP sessions survive config
  reloads.
- Behind an L4 balancer with node-level PROXY protocol, the balancer's
  frontend ports must also be 80/443: the port is taken from the PROXY header.
- Requires the node image's `caddy-l4` (v0.1.1 or later: `layer4.matchers.rdp`,
  `caddy.listeners.layer4`). Check with
  `docker compose exec caddy caddy list-modules | grep -E 'layer4.matchers.rdp|listeners.layer4'`.

**Blast radius:** this wrapper sits in front of every connection on ports 80
and 443, for every site. If Caddy rejects the generated config, `/load` fails and Caddy
keeps running the previous config, so sites stay up; the push shows as failed
on the node page. Test it with `deploy/integration/rdp_shared_port.sh`, which
loads the generated config into the node image and checks HTTPS, HTTP and RDP
on the same ports.

---

## 2. Docker Compose production deploy

```bash
# Clone (or pull latest)
git clone https://github.com/host-yt/caddy-proxy-manager.git hostyt-proxy-gateway
cd hostyt-proxy-gateway

# Configure
cp .env.example .env
$EDITOR .env   # see INSTALL.md 2.1 for the required values

# Start core services (app + mariadb + redis + caddy)
docker compose -f deploy/docker-compose.yml --env-file .env up -d

# Enable WireGuard sidecar for multi-node mesh
docker compose -f deploy/docker-compose.yml --env-file .env --profile mesh up -d

# Tail startup logs
docker compose -f deploy/docker-compose.yml logs -f --tail=100
```

For `mesh` deployments, check [IPv4 forwarding on the Linux host](MULTI_NODE.md#ipv4-forwarding-on-the-linux-host).
The `node` profile runs `hpg-node-agent`. Include `wireguard` in a targeted
`pull` or `up` command only when you use the mesh. Compose activates the
profile of an explicitly named service.

Open the install wizard through an SSH port-forward (`ssh -L 8080:127.0.0.1:8080 <server>`, then `http://127.0.0.1:8080/install`) or over HTTPS to create the admin account and register the first Caddy node. Plain HTTP to a remote address is refused - see [INSTALL.md](INSTALL.md#24-open-the-install-wizard).

**Environment file tips:**

- Keep `.env` on the same host as the compose file.
- Pass `--env-file .env` explicitly so Docker Compose picks it up regardless of working directory.
- To pin to a specific release, add to `.env`:
  ```
  IMAGE_APP=ghcr.io/host-yt/caddy-proxy-manager:1.2.3
  IMAGE_CADDY=ghcr.io/host-yt/caddy-proxy-manager-edge:1.2.3
  IMAGE_PULL_POLICY=missing
  ```

---

## 3. Portainer deploy

### Option A - Stack from git repository

1. In Portainer, go to **Stacks -> Add stack -> Repository**.
2. Set **Repository URL** to the repo and **Compose path** to `deploy/docker-compose.yml`.
3. Under **Environment variables**, add each variable from `.env.example` (Portainer lets you paste them as a block under **Advanced mode**).
4. Click **Deploy the stack**.

Portainer pulls and starts the services. The stack name becomes the Docker Compose project name; note it for later CLI commands.

If you use an external managed MariaDB, use `deploy/portainer-external-db.yml`
as the compose path instead. It includes the bundled Redis, bundled Caddy, the
host-network node-agent, and the shared Caddy access-log volume used by the
logs/analytics screens.

### Option B - Paste compose YAML

1. Go to **Stacks -> Add stack -> Web editor**.
2. Paste the contents of `deploy/docker-compose.yml`.
3. Scroll to **Environment variables** and add each required variable.
4. Deploy.

**Important:** All secrets (`APP_SECRET`, `DB_PASSWORD`, `MARIADB_ROOT_PASSWORD`, `REDIS_PASSWORD`, `INSTALL_TOKEN`) must be set in the Portainer env-var UI, not hardcoded into the YAML you paste.

Before deploying on a Linux host with bundled Redis, set the host overcommit
flag so Redis background persistence does not fail under memory pressure:

```bash
sudo sysctl -w vm.overcommit_memory=1
echo 'vm.overcommit_memory = 1' | sudo tee /etc/sysctl.d/99-hostyt-redis.conf
sudo sysctl --system
```

Portainer Stacks support auto-update from git with a webhook - enable it under **Stack details -> Git polling** or **Webhooks** after the initial deploy.

---

## 4. Reverse proxy in front of the panel

If you want the panel itself reachable at a clean hostname (e.g. `panel.example.com`) behind a separate Caddy or Nginx instance on the same host, bind the app to `127.0.0.1` and proxy it.

**Change in `.env`:**
```
APP_BIND_HOST=127.0.0.1
APP_PORT=8080
SESSION_COOKIE_SECURE=true
APP_TRUSTED_PROXIES=127.0.0.1/32,::1/128,172.18.0.1/32
```
`APP_BIND_HOST` and `APP_PORT` are separate vars (compose maps
`${APP_BIND_HOST:-127.0.0.1}:${APP_PORT:-8080}:8080`); `APP_BIND_HOST`
already defaults to `127.0.0.1`, so only `APP_PORT` needs a bare port
number here, not a host:port pair.

**Caddyfile snippet (outer Caddy):**
```
panel.example.com {
    reverse_proxy 127.0.0.1:8080 {
        header_up X-Forwarded-For {remote_host}
        header_up X-Forwarded-Proto {scheme}
    }
}
```

**Nginx snippet:**
```nginx
server {
    listen 443 ssl;
    server_name panel.example.com;

    # TLS config omitted - manage certs as usual

    location / {
        proxy_pass         http://127.0.0.1:8080;
        proxy_set_header   Host $host;
        proxy_set_header   X-Real-IP $remote_addr;
        proxy_set_header   X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header   X-Forwarded-Proto $scheme;
    }
}
```

Set `APP_TRUSTED_PROXIES` to the immediate proxy addresses as seen by the app. The example includes the bundled Compose bridge gateway for a host proxy. Production panel sign-in requires TLS or `X-Forwarded-Proto: https` from that proxy. Have it overwrite this header and forward the client IP in `X-Forwarded-For` for lockout and audit logs.

The panel reads all `X-Forwarded-For` lines from right to left, skipping
trusted hops. It accepts bare IPs, IPv4 with a port and bracketed IPv6 with
a port. An empty or invalid hop before the client address stops the search.
If the chain yields no verified client, the panel keeps the socket peer.
Headers enabled via `APP_TRUST_REALIP_HEADERS` apply when the chain is absent,
or when a trusted proxy sent a chain made only of trusted hops. [Portal relays](MULTI_NODE.md#portal-logins-through-remote-nodes)
have a separate, path-specific trust check.

---

## 5. Caddy module gates

Six feature flags control capabilities that require the custom Caddy image (`deploy/caddy/Dockerfile`, built via xcaddy). A node that has been probed uses its own module list. For nodes not probed yet the flag decides, and a node without the module rejects the whole config, so **set the gate to `0` while an unprobed node runs stock `caddy:2.x`.**

| Variable | Module | What it enables |
|----------|--------|-----------------|
| `CACHE_HANDLER_AVAILABLE` | `caddyserver/cache-handler` (Souin) | Per-route HTTP response caching |
| `WEIGHTED_LB_AVAILABLE` | built-in xcaddy policy | `weighted_round_robin` load-balancing on multi-backend hosts |
| `RATE_LIMIT_AVAILABLE` | `caddy-ratelimit` | Per-route rate-limit handler in the admin UI |
| `WAF_MODULE_AVAILABLE` | `coraza-caddy/v2` | Per-route Coraza OWASP WAF toggle |
| `DNS01_AVAILABLE` | `caddy-dns/*` | Wildcard TLS via DNS-01 challenge (needs provider API key) |
| `GEOIP_AVAILABLE` | `maxmind/caddy-maxmind-geolocation` | Country/CIDR-based allow/deny matcher |

In `docker-compose.yml` cache and DNS-01 default to `0`, the rest to `1`. `docker-compose.lite.yml` fixes them all at `0`.

**Safe rollout procedure:**

1. Update every remote node's Caddy image to `ghcr.io/host-yt/caddy-proxy-manager-edge:latest` (or the same pinned tag as the manager).
2. Verify all nodes show **Online** in **Admin -> Caddy nodes**.
3. Set the desired gate(s) to `1` in `.env` and restart only the `app` container:
   ```bash
   docker compose -f deploy/docker-compose.yml --env-file .env up -d app
   ```
4. The new flag takes effect immediately for new host configurations. Existing hosts keep their current settings until edited.

`LAYER4_AVAILABLE` (TCP/UDP stream proxy) defaults to `1` in the compose file because the bundled Caddy image already includes `caddy-l4`. Do not set it to `1` on a remote node that still runs stock Caddy.

---

## 6. Backup

**What to back up:**

| What | How |
|------|-----|
| MariaDB database | `mariadb-dump` (see below) |
| `app_data` Docker volume | contains the install state file and any uploaded assets |
| `.env` file | offline, encrypted storage |

`HPG_DRILL_DSN`: restore-drill target for DB users without CREATE DATABASE (shared hosting) - DSN of an existing empty dedicated database; its tables are dropped on every run.

**Daily MariaDB dump (example cron):**

Do not dump as root or put any password on the command line: argv is visible to
every host user and process monitor. Create a read-only backup account once,
typing the SQL at the interactive prompt (not via `-e`):

```bash
docker exec -it $(docker ps -qf name=mariadb) mariadb -u root -p
```

```sql
CREATE USER 'hpg_backup'@'localhost' IDENTIFIED BY '<strong-random-password>';
GRANT SELECT, SHOW VIEW, TRIGGER, LOCK TABLES ON hostyt_proxy.* TO 'hpg_backup'@'localhost';
```

Store its credential in a root-only option file on the host
(`sudo install -m 0600 -o root -g root /dev/null /root/.hpg-backup.cnf`, then
edit it):

```ini
[client]
user=hpg_backup
password=<strong-random-password>
```

The dump reads that file over stdin, so the password never appears in argv,
the cron file, or the container filesystem:

```bash
# /etc/cron.d/hostyt-backup
# cron has no line continuation: keep the job on one line.
0 3 * * * root docker exec -i $(docker ps -qf name=mariadb) mariadb-dump --defaults-extra-file=/dev/stdin --single-transaction hostyt_proxy < /root/.hpg-backup.cnf | gzip > /var/backups/hostyt_proxy_$(date +\%F).sql.gz
# Prune backups older than 14 days
5 3 * * * root find /var/backups -name 'hostyt_proxy_*.sql.gz' -mtime +14 -delete
```

**Back up the `app_data` volume:**

```bash
# Look the volume up: with a wrong name docker creates an empty volume and
# archives nothing, without an error.
vol=$(docker volume ls -q --filter label=com.docker.compose.volume=app_data)
[ "$(echo "$vol" | grep -c .)" = 1 ] || { echo "expected one app_data volume, got: $vol" >&2; exit 1; }
docker run --rm \
  -v "$vol":/data:ro \
  -v /var/backups:/out \
  alpine tar czf /out/app_data_$(date +%F).tar.gz -C /data .
```

The volume name prefix is the Compose project name: `deploy` with the commands in this guide, the stack name in Portainer. With several stacks on one host add `--filter label=com.docker.compose.project=<name>`.

**Restore MariaDB:**

```bash
gunzip < /var/backups/hostyt_proxy_2026-01-01.sql.gz \
  | docker exec -i $(docker ps -qf name=mariadb) \
      sh -c 'MYSQL_PWD="$MARIADB_ROOT_PASSWORD" exec mariadb -u root hostyt_proxy'
```

**Restore a panel backup** (the `.tgz` or `.tgz.age` made under Admin > Backups):

1. Use the same `APP_SECRET` as the panel that made it and a panel image of the
   same version or newer.
2. Download the artifact and unpack it. `--out` must be empty:

```bash
mkdir restored && sudo chown 65532:65532 restored
docker run --rm --entrypoint /app/hpg-restore -e APP_SECRET \
  -v "$PWD:/work" ghcr.io/host-yt/caddy-proxy-manager:latest \
  --in /work/backup.tgz.age --out /work/restored
```

3. Stop the panel (the `app` service). Leave the database running.
4. Load `restored/dump.sql` into an **empty** database. MariaDB: the command
   above. SQLite: `sqlite3 new.db < restored/dump.sql`, then replace the panel's
   database file with `new.db` and delete the old `-wal` and `-shm` files.
5. Copy `restored/install_state.json` into the `app_data` volume and
   `restored/wg/*` into `wg_config`, both owned by `65532:65532`. If the database
   host or password changed, the saved connection must match the new one.
6. Start the panel, check `/readyz`, then push the configuration to the nodes.

---

## 7. Resource sizing

The Go binary idles at ~28 MB RAM. Most memory is consumed by MariaDB and the number of concurrent connections.

| Fleet size | Hosts | Recommended RAM | vCPU |
|------------|-------|-----------------|------|
| Small | up to 50 | 1 GB | 1 |
| Medium | 50-500 | 2 GB | 2 |
| Large | 500+ | 4 GB+ | 4+ |

These figures cover the full stack (app + MariaDB + Redis + Caddy) on a single manager host. MariaDB benefits most from additional RAM (InnoDB buffer pool). Set `innodb_buffer_pool_size` in a MariaDB config override if you have a dedicated DB host.

Redis memory usage is negligible for brute-force counters and sessions at these scales.

Remote Caddy nodes are stateless and scale horizontally. Each node is a single Caddy container; 512 MB RAM and 1 vCPU handles thousands of concurrent connections.

### Memory limits and container logs

No container has a memory limit by default, so one busy service can push the
host into its OOM killer. To cap them, set any of `APP_MEM_LIMIT`,
`MARIADB_MEM_LIMIT`, `REDIS_MEM_LIMIT`, `CADDY_MEM_LIMIT` and
`NODE_AGENT_MEM_LIMIT` in `.env` (for example `512m` or `2g`) and run `up -d`.
Watch `docker stats` under normal load first and leave at least twice that: a
container that reaches its limit is killed, and for Caddy that means an outage.

Container logs are rotated by the compose files at 5 files of 10 MB per
service. Caddy's own access log rotates at 20 MB, 3 files. The WAF audit log
(`waf-audit.log` in the `caddy_logs` volume) is not rotated by Caddy; watch its
size on nodes that use the WAF.

Healthchecks only report. Compose does not restart a container that is
`unhealthy`, only one that exits, so monitor `docker ps` or `/readyz`.

---

## 8. Image tags, provenance and signatures

| Tag | What it is |
|-----|------------|
| `X.Y.Z` | A release, without the `v` of the git tag. What production should pin. The app image also has `X.Y`. |
| `latest` | The newest release tag. Never a plain push to `main`. |
| `edge` / `main` | The current `main` branch. Testing only. |

Every published image is built only after the CI workflow (vet, race tests,
migrations layout, image scan) passes on that ref, and carries an SBOM plus
max-mode SLSA provenance. The merged multi-arch manifest is signed keylessly
with cosign, so a deployment can verify where it came from:

```bash
cosign verify ghcr.io/host-yt/caddy-proxy-manager:latest \
  --certificate-identity-regexp '^https://github.com/host-yt/caddy-proxy-manager/' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
```

Inspect what shipped with `docker buildx imagetools inspect <image> --format '{{json .SBOM}}'`
and `--format '{{json .Provenance}}'`.

---

## 9. Upgrading

See the [production upgrade steps](#production-upgrade-steps) before stopping
old replicas. Plan a maintenance window for migrations 00189 and 00193.

If the v1.19.0 Compose file fails with a host-network `net.ipv4.ip_forward`
error, update the Compose file as well as the images. In a copied or
customized stack, remove the `net.ipv4.ip_forward` entry from the `wireguard`
service's `sysctls` in the Compose file and any overrides. Remove the `sysctls`
block if it is now empty. If the stack uses the mesh,
[check which deployment owns `wg0`](MULTI_NODE.md#4-enable-wireguard-on-the-manager), then recreate
just `wireguard` with `--profile mesh up -d --no-deps wireguard` using the
existing project's Compose files and `.env`. Expect a brief interruption to
the mesh while `wg0` restarts.

> **Upgrading from before v1.4.4 with multiple `app` replicas requires a non-rolling cutover.**
> An old `app` binary ignores the `Restricted`/`Epoch` session fields a confined admin's session
> carries. If a rolling deploy leaves an old replica up while new sessions are minted, a
> restricted/reseller admin can hit that old replica and be treated as an unrestricted platform
> admin. Session storage is namespaced per schema version (`hpg:sess2:` vs the old `hpg:sess:`)
> so a *new* replica never misreads an old session - but nothing stops an *old* replica from
> still being reachable and minting/serving its own. Steps:
> 1. **Drain** all old `app` replicas from the load balancer (stop routing traffic to them).
> 2. **Stop** the old replicas so they cannot mint or serve sessions.
> 3. **Purge legacy sessions**: `redis-cli --scan --pattern 'hpg:sess:*' | xargs -r redis-cli DEL`
>    (safe no-op if nothing matches; nothing mints into that namespace after this release).
> 4. **Start** the new replicas and confirm `/readyz` is `200` on all of them before admitting
>    traffic.
>
> Single-replica deploys are unaffected - there is no old replica to race.

### Rolling upgrades from v1.4.4 onward

Each `app` replica publishes its fleet generation to Redis (`hpg:fleet:<gen>:<id>`, 20s TTL).
The generation can change independently of the session schema. Generation 3 adds
challenge-specific passkey tickets and keeps session schema 2. It can finish sign-ins
started on generation 2. Generation 2 cannot finish sign-ins started on generation 3.

Both `/readyz` and the request path use the generation fence.

- A replica **advertises** its generation only while its own serving prerequisites pass (DB
  reachable, Redis reachable, install state sane) **and it demonstrably owns its HTTP listener**:
  the bind happens before anything is published, and the process must have answered its own
  `/healthz` over loopback and kept the listener for 5s before it advertises. A replica that cannot
  serve withdraws its key immediately, so a broken new replica - including one that lost the bind
  to a port conflict - can never take the fleet's newest generation hostage.
- A replica is ready only while (a) its own heartbeat is published and fresh, and (b) **no strictly
  newer generation** is advertised in the fleet.
- Once an older replica sees a newer generation it stops serving **at once**: requests get
  `503` (including on already-open keep-alive/HTTP2 connections) and the process starts a graceful
  shutdown instead of waiting for the load balancer to notice `/readyz`. Expect old containers to
  exit shortly after the first healthy new replica publishes - remove them rather than leaving a
  restart policy to loop them.
- Older replicas detect a new generation on a readiness check or their next heartbeat (every
  8s). To avoid passkey retries during that interval, wait for the old replicas to drain
  before routing traffic to the new ones.
- A replica that cannot write its heartbeat (Redis down, read-only replica, wiped keyspace) stays
  **unready**. If `/readyz` reports `cluster-generation: fail` on every replica, check Redis
  write availability first. `serving: fail` in `/readyz` means this process does not own a working
  listener yet - a port conflict or a bad `APP_BIND` (the process exits on a failed bind).

**Rolling *back* to an older generation is not automatic.** Older replicas refuse to serve while any
newer-generation replica is advertising (that is the point - the older binary is the lenient one),
and the refusal latches for the life of the process. To downgrade: stop *all* replicas of the newer
generation, wait ~20s for their fleet keys to expire, then start the older ones fresh.

### Production upgrade steps

Before crossing migration 00192, [review SSO-only clients and arrange verified access](INSTALL.md#panel-oauth-and-oidc-through-migration-192) using the candidate image's doctor command.

Before upgrading MariaDB/MySQL installations, check the [application account's `TRIGGER` grant](INSTALL.md#mariadb--mysql-default). Startup stops before migration if the account lacks this privilege. SQLite needs no grant.

Always take a database backup before upgrading (see section 6). Migrations run automatically on startup via the embedded goose runner. Most are safely re-runnable if the process dies mid-migration (MariaDB/MySQL DDL implicit-commits, so this needs an explicit guard per statement - not every older migration has one yet). If a migration fails partway through on a live database, do not just restart the container in a loop: check the migration file the error names for a guard, or restore from the pre-upgrade backup before retrying.

Select the updated Compose file and candidate image tags. Before replacing
any containers, run the [tunnel preflight](MULTI_NODE.md#customer-tunnel-firewall)
on every agent host with its own Compose file and environment. Stop on any
failure. These commands assume the central host runs the `node` profile.
On hosts without an agent, omit `--profile node` from the pull and skip the preflight.

```bash
docker compose -f deploy/docker-compose.yml --env-file .env --profile node pull
docker compose -f deploy/docker-compose.yml --env-file .env --profile node run --rm --no-deps hpg-node-agent -tunnel-preflight
```

**When crossing 00189 or 00193**, [drain access and WAF logs](MULTI_NODE.md#drain-telemetry-before-migrations-00189-and-00193)
even if the last route was deleted. Pause customer traffic and route edits.
Keep the old panel and agents running until every enabled forwarder has
finished rotated files and its committed offset matches the active file.
Postpone the upgrade if any agent is offline or behind. Drain once for a
combined upgrade, or again before 00193 if already on 00189–00192.

After confirming the drain, stop all old app replicas and back up the database.
Use the embedded runner for this upgrade. Standalone Goose bypasses the drain
check. Only for these migrations, set the confirmation on the upgrading app
as shown below and wait for migrations to finish. Keep the flag out of `.env`.

```bash
HPG_TELEMETRY_DRAINED=1 docker compose -f deploy/docker-compose.yml --env-file .env up -d app
docker compose -f deploy/docker-compose.yml --env-file .env logs -f app --tail=50
```

For all upgrades, recreate the stack without the confirmation, adding
`--profile node` before `up` where enabled.

```bash
docker compose -f deploy/docker-compose.yml --env-file .env up -d
docker compose -f deploy/docker-compose.yml --env-file .env logs -f app --tail=50
```

Check app readiness and tunnel health on each node. Resume traffic and
route edits once the migration cutoff second has passed.

To roll back to a specific version, pin `IMAGE_APP` and `IMAGE_CADDY` in `.env` to the previous tag before running `pull` + `up -d`.
