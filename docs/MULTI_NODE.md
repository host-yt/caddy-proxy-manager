# Multi-Node Deployment and WireGuard Mesh

This guide covers adding remote Caddy nodes to a Hostyt Proxy Gateway manager
and explains how the control plane communicates with them.

---

## 1. Overview

Every Caddy node exposes its Admin API on port 2019. That port must never be
reachable from the public internet - it accepts JSON config pushes with no
per-request auth. The control plane therefore communicates exclusively through a
WireGuard mesh:

- Manager gets a private WG IP (`10.66.0.1` by default).
- Each remote node gets a unique private WG IP (`10.66.0.2`, `.3`, etc.).
- Caddy's Admin API is published on the node's host loopback only, and the
  node-agent fronts it with an authenticated proxy on the node's WG IP
  (`:2021`) - see Section 12. Legacy nodes that publish `<wg-ip>:2019:2019`
  directly require a per-node allowance for pushes. `server doctor` warns
  about them.
- All `/load`, `/config`, `/reverse_proxy` and metrics calls from the manager
  travel over the encrypted WG tunnel, not over the public internet.
- Public traffic (HTTP/HTTPS) arrives at the node directly; WG carries
  control-plane traffic only.

The manager runs a WireGuard sidecar container (`deploy/wireguard/`) in the
host network namespace. When a node joins, the sidecar re-reads `wg0.conf` and
calls `wg syncconf` - no interface restart, no dropped sessions.

Node pools/nodes are platform-global infrastructure managed only by platform
admins (gated by `requireGlobalAPIAdmin`), not reseller-scoped - reseller-admins
cannot manage nodes or the WireGuard mesh.

---

## 2. Network Topology

```
Internet
   |  (80/443 TCP+UDP - public traffic)
   |
+--+-----------------------------------------------------------+
|  Remote VPS A (fra.proxy.example.com)                        |
|  ┌────────────────────┐   ┌──────────────────────────────┐   |
|  │  Caddy 2.x         │   │  hpg-node-agent sidecar      │   |
|  │  :80, :443, :443u  │   │  wg-tun0  (customer tunnels) │   |
|  │  Admin: 10.66.0.2: │   └──────────────────────────────┘   |
|  │         2019  ───────────────────────────────────────┐     |
|  └────────────────────┘                                 │     |
|       wg0  10.66.0.2/24  <── WG UDP 51820 ──>           │     |
+------------------------------------------------------ ──┼────+
                                                          │
                        WireGuard mesh (encrypted)        │
                        AllowedIPs 10.66.0.0/24           │
                                                          │
+----------------------------------------------------------┼────+
|  Manager VPS (manager.example.com)                       │    |
|  ┌───────────────┐  ┌──────────────────┐                 │    |
|  │  HPG app      │  │  WG sidecar      │                 │    |
|  │  :8080        │  │  host-network    │                 │    |
|  │  DB + Redis   │  │  wg0 10.66.0.1  ◄────────────────-┘    |
|  └───────────────┘  └──────────────────┘                      |
|  UDP :51820 open inbound (WireGuard listen port)              |
+---------------------------------------------------------------+

Control-plane flows (all inside WG tunnel):
  Manager → 10.66.0.2:2021  Node-agent admin proxy (config push, /load)
  Manager → 10.66.0.2:2019  Prometheus /metrics scrape
  10.66.0.2 → 10.66.0.1:8080  /internal/ask  (On-Demand TLS gate)
  10.66.0.2 → 10.66.0.1:8080  node-agent stats POST
```

### Portal logins through remote nodes

Set `APP_INTERNAL_HOST` and `APP_INTERNAL_PORT` (default `8080`) in the
panel service environment to an address every serving node can reach.
The Compose name `app` is normally local to the manager. Expose the panel
port only to the intended nodes and preserve each node's WireGuard source IP.

On `/hpg-portal/` paths, the panel accepts `X-Forwarded-For` from an enabled,
approved node whose registered `wg_ip` matches the peer in the configured
WireGuard subnet. The panel caches the subnet for five seconds and checks
node approval and enabled status on each relay request. This keeps login
limits and logs per visitor. No mesh-wide entry in
`APP_TRUSTED_PROXIES` is needed. If another proxy terminates the connection,
configure that proxy as described in [DEPLOY.md](DEPLOY.md).

---

## 3. Prerequisites for a Remote Node

**Operating system:** Ubuntu 22.04 LTS or later (or any distro with apt-get and
WireGuard kernel support). The join script auto-installs all dependencies.

**Firewall rules required on the remote node:**

| Port | Proto | Direction | Purpose |
|------|-------|-----------|---------|
| 80   | TCP   | inbound   | HTTP (Let's Encrypt challenge + plain traffic) |
| 443  | TCP   | inbound   | HTTPS |
| 443  | UDP   | inbound   | HTTP/3 (QUIC) |

**Firewall rules required on the manager:**

| Port | Proto | Direction | Purpose |
|------|-------|-----------|---------|
| 51820 | UDP | inbound | WireGuard - nodes connect to the manager |

The node does NOT need UDP 51820 open for inbound; it initiates the WG
handshake outward and uses PersistentKeepalive to keep the tunnel alive through
NAT.

**The node does NOT need a public IP assigned by the manager** - it can be
behind NAT as long as it can reach `manager-endpoint:51820` outbound.

---

## 4. Enable WireGuard on the Manager

This step is required once, before any node can join.

1. Log in to the admin panel.
2. Go to **Settings -> WireGuard**.
3. Toggle **Enable WireGuard mesh** on.
4. Set **Public endpoint** to the manager's publicly reachable address and WG
   port, e.g. `manager.example.com:51820`.
5. Optionally adjust **Subnet** (default `10.66.0.0/24`) and **Listen port**
   (default `51820`). Leave these at defaults unless you have a conflict.
6. Click **Save**.

On first save the panel generates a Curve25519 keypair in pure Go (no shell
call to `wg`). The private key is AES-256-GCM encrypted before being stored in
the `settings` table. The public key is stored in plaintext and shown in the
UI for out-of-band verification.

Before starting the sidecar, run `ip link show dev wg0` on the manager. If
`wg0` exists, confirm that it belongs to this deployment before continuing.
The sidecar manages `wg0` exclusively and can remove an existing interface
with that name during startup.

7. Start the WireGuard sidecar profile on the manager if it is not already
   running:

```bash
docker compose -f deploy/docker-compose.yml --env-file .env --profile mesh up -d
```

The sidecar container (`deploy/wireguard/`) runs in the host network namespace,
requires `NET_ADMIN`, and loops every 10 seconds watching `wg0.conf` for
changes. When the file changes (e.g. after a node joins) it calls:

```bash
wg syncconf wg0 <(wg-quick strip /config/wg0.conf)
```

The panel renders the mesh configuration at startup and every 60 seconds.
Peer changes keep the interface up. Changes to the address or firewall hooks
restart `wg0`, since `wg syncconf` alone skips those settings.

If the volume still has the old unrestricted forwarding hooks, the sidecar
replaces them in its working copy and brings up `wg0` immediately. During
this transition, only replies to established or related connections can
be forwarded from the mesh. Forwarded panel callbacks need the new panel
render. A later legacy render updates peers while preserving the running
interface and its firewall rules.

### IPv4 forwarding on the Linux host

The sidecar reserves the IPv4 `HPG-WG0` chain in both the `mangle` and
`filter` tables. In `mangle FORWARD` it drops traffic from `wg0` except
established or related replies and TCP callbacks whose original destination
was the manager's mesh IP and published panel port (`APP_PORT`, default
`8080`). Docker can reorder its `filter FORWARD` rules without bypassing
this drop. The matching `ACCEPT` rules in `filter` allow this traffic
through a default drop policy. Other host rules can still block it.

These rules cover forwarded IPv4 traffic only. Protect host services in
`INPUT` and manage IPv6 separately. If a firewall reload removes the
mesh rules, restart the sidecar to reinstall them. The file watcher
does not check live iptables rules.

For callbacks over the mesh, publish the panel on its mesh IP or use a
host listener there. Loopback-only publishing does not expose a mesh
listener. Use that same address and port for the ask URL, access-log
ingest and node-agent panel URL. Pass the published port to the app as
`APP_PORT` when maintaining a custom stack. The bundled Compose files do
this automatically. Keep normal Docker bridge egress to the node admin
proxy enabled for panel-initiated requests.

Docker rejects `net.*` container sysctls with `network_mode: host`. When
mesh packets must pass between `wg0` and another interface, such as a Docker
bridge, check the setting on the Linux host running Docker Engine:

```bash
sysctl -n net.ipv4.ip_forward
```

A value of `1` means forwarding is already enabled. If it is `0` and this host
needs to forward mesh traffic, configure the host firewall first. Permit only
the traffic the deployment needs and keep unrelated forwarding blocked. Then
set the value persistently and apply just that file:

```bash
printf '%s\n' 'net.ipv4.ip_forward = 1' | sudo tee /etc/sysctl.d/90-hpg-mesh.conf
sudo sysctl -p /etc/sysctl.d/90-hpg-mesh.conf
sysctl -n net.ipv4.ip_forward
```

For firewall behavior with Docker bridge networks, see [Docker's forwarding guidance](https://docs.docker.com/engine/network/packet-filtering-firewalls/#docker-on-a-router).

---

## 5. Add a Remote Caddy Node (Auto-Join)

### 5.1 Generate a join token

1. Go to **Admin -> Caddy nodes**.
2. Click **Auto-join -> Generate join command**.
3. Select (or create) a **node group** and optionally set a **name hint**,
   **max routes**, and **priority**.
4. Click **Generate**.

The panel mints a one-time token with the prefix `hpg_join_` (24 random bytes,
base64url-encoded; stored as a SHA-256 hash). The token expires in **30 minutes**
and can only be used once.

The UI displays the `curl | sudo bash` command and, separately, the token:

```bash
curl -fsSL https://panel.example.com/install/node.sh | sudo bash -s -- \
  --manager https://panel.example.com
```

The script prompts for the token on the terminal. It is never passed as an
argument: `/proc/<pid>/cmdline` is readable by every local user. For
unattended runs write it to a root-only file and pass `--token-file PATH`.
`--token` still works but is deprecated and prints a warning.

Optional flags you can append:

```
--token-file      /root/hpg-join-token   # read the token from a file instead of prompting
--public-hostname fra.proxy.example.com  # sets caddy_nodes.public_hostname
--public-ip       203.0.113.10           # sets caddy_nodes.public_ip
--install-dir     /opt/hostyt-node       # default: /opt/hostyt-node
```

### 5.2 Run the command on the VPS

Paste the command on the new VPS as root (or with sudo). After it completes:

1. Go back to **Admin -> Caddy nodes**.
2. Find the new node (status: **pending**, health: **unknown**).
3. Verify the **fingerprint** (first 16 chars of the node's WG public key)
   matches what the script printed. Check the public IP and hostname before
   approving, including for bulk approvals. Approval reserves both as node
   addresses and excludes them from tenant backends.
4. Click **Approve**.

Until approved, the node receives no route placements and is excluded from the
load-balancer scheduler. This prevents a stolen join token from immediately
carrying customer traffic.

5. After approval, follow [Section 12](#12-authenticating-the-nodes-admin-api)
   to enable the tunnel, start the admin proxy and change the node's API URL.
   Saving the new URL schedules the first config push.

---

## 6. What the Join Script Does (Step by Step)

Source: `scripts/node-join.sh`

### Step 1 - Check and install dependencies

Checks for `wg`, `wg-quick`, `docker`, `curl`, `jq`. If any are missing and
`apt-get` is available, installs them:

```bash
apt-get install -y wireguard wireguard-tools curl jq ca-certificates docker.io
```

Docker comes from the distro repo (`docker.io`), not `get.docker.com | sh`.

Fails fast with an error on non-apt distros.

The `docker compose` v2 plugin is a separate package. The script installs it
where the distro ships v2 (Ubuntu 22.04+, Debian 13). On Debian 12 install it
from [Docker's repository](https://docs.docker.com/compose/install/linux/)
first. The script also stops if the Docker daemon is not running or port 80 or
443 is taken. None of these stops uses up the join token.

### Step 2 - Register with the manager

POSTs to `$MANAGER/api/v1/nodes/join`:

```json
{
  "token": "hpg_join_...",
  "public_hostname": "fra.proxy.example.com",
  "public_ip": "203.0.113.10",
  "supports_psk": true
}
```

`supports_psk: true` declares that the script can apply a `PresharedKey` line
(Step 3) - the mesh-PSK counterpart to the node-agent's `X-HPG-Agent-PSK`
header (see [API.md](API.md)). A node joined from an older cached
`node-join.sh` sends nothing, and the manager just skips the PSK for it.

The manager:
- Validates and burns the token (atomic SQL transaction, `FOR UPDATE` lock).
- Generates a fresh Curve25519 keypair for this node.
- Allocates the next unused IP from the WG subnet (linear scan of
  `caddy_nodes.wg_ip`, starts at `.2`).
- Inserts a `caddy_nodes` row with `is_enabled=0` and `health_status='unknown'`.
- Re-renders and atomically writes `/config/wg0.conf` with the new `[Peer]`
  block (via temp-file + rename). The sidecar picks it up within ~10 seconds.
- Returns a JSON bootstrap payload.

The response includes:

```json
{
  "node_id": 3,
  "node_name": "fra-proxy",
  "fingerprint": "AbCdEfGh01234567",
  "wireguard": {
    "interface_address": "10.66.0.3/24",
    "private_key": "<node private key - shown once>",
    "peer": {
      "public_key": "<manager public key>",
      "endpoint": "manager.example.com:51820",
      "allowed_ips": "10.66.0.1/32",
      "persistent_keepalive": 25
    }
  },
  "caddy": {
    "admin_listen": "10.66.0.3:2019",
    "ask_endpoint_url": "http://10.66.0.1:8080/internal/ask",
    "acme_email": "ops@example.com"
  }
}
```

### Step 3 - Write WireGuard config

Writes `/etc/wireguard/wg0.conf`:

```ini
[Interface]
Address    = 10.66.0.3/24
ListenPort = 51820
PrivateKey = <node private key>

[Peer]
PublicKey  = <manager public key>
Endpoint   = manager.example.com:51820
AllowedIPs = 10.66.0.1/32
PersistentKeepalive = 25
```

`AllowedIPs = 10.66.0.1/32` routes only the manager's WG IP through the
tunnel; all other traffic (public) goes via the default route.

`ListenPort` is not optional. Without it the kernel picks a random source
port and picks a *new* one on every `wg syncconf` (the PSK rekey runs one),
which invalidates the endpoint the manager learned from the last handshake -
manager -> node packets are then blackholed until the node's next
`PersistentKeepalive`. 51820 is the mesh port on both ends; the customer
tunnel lives on a different interface (`wg-tun0`, 51821) and wstunnel uses
51822/51823, so nothing on a node collides with it. Pass
`--wg-listen-port` to `node-join.sh` if something else already owns it.

If the manager returned a mesh preshared key (it does whenever the panel has
mesh preshared keys available), the script validates it and appends a
`PresharedKey = <44-char base64>` line to the `[Peer]` block. See section 13.

Brings up the interface:

```bash
systemctl enable --now wg-quick@wg0
# or, if systemctl is unavailable:
wg-quick up wg0
```

### Step 4 - Write Caddy compose and Caddyfile

The node runs the edge image, like the central stack (set `IMAGE_CADDY` in
`/opt/hostyt-node/.env` to change it). A systemd drop-in,
`/etc/systemd/system/docker.service.d/hpg-wg0.conf`, starts Docker after `wg0`:
Caddy publishes a port on the WG address and would stay down after a reboot if
that address did not exist yet.

Creates `/opt/hostyt-node/docker-compose.yml` publishing Caddy's Admin API on
the node's WG IP (the legacy direct path - the script prints the steps to close
it, see Section 12):

```
- "10.66.0.3:2019:2019"   # WG IP only - never public
- "80:80"
- "80:80/udp"
- "443:443"
- "443:443/udp"
```

Creates `/opt/hostyt-node/Caddyfile.bootstrap`:

```caddyfile
{
    admin 0.0.0.0:2019
    email ops@example.com
    on_demand_tls {
        ask http://10.66.0.1:8080/internal/ask
    }
}

:80 {
    respond "Hostyt Proxy node fra-proxy - awaiting routes from control plane" 503
}
```

This bootstrap config is superseded as soon as the manager pushes the first
JSON config via `/load` through the node-agent proxy at `http://10.66.0.3:2021`.

### Step 5 - Start Caddy

```bash
docker compose -f /opt/hostyt-node/docker-compose.yml up -d
```

### Step 6 - Print summary

Prints node ID, name, WG address, and the Admin API URL. If the manager-side
WG sidecar was not running, the script prints the `[Peer]` block you need to
add manually (see Section 7).

---

## 7. Manual Node Setup (Alternative)

Use this if `curl | bash` is not permitted on your VPS, or if you want to
verify every step.

### 7.1 Install WireGuard and Docker

```bash
apt-get update
apt-get install -y wireguard wireguard-tools curl jq docker.io
```

### 7.2 Register the node

```bash
curl -fsSL -X POST https://panel.example.com/api/v1/nodes/join \
  -H 'Content-Type: application/json' \
  -d '{"token":"hpg_join_...","public_hostname":"fra.proxy.example.com"}'
```

Save the entire JSON response; you will need fields from it in subsequent steps.

### 7.3 Write WireGuard config

```bash
mkdir -p /etc/wireguard && chmod 700 /etc/wireguard
cat > /etc/wireguard/wg0.conf <<EOF
[Interface]
Address    = <wireguard.interface_address>
ListenPort = 51820
PrivateKey = <wireguard.private_key>

[Peer]
PublicKey  = <wireguard.peer.public_key>
Endpoint   = <wireguard.peer.endpoint>
AllowedIPs = <wireguard.peer.allowed_ips>
PersistentKeepalive = 25
EOF
chmod 600 /etc/wireguard/wg0.conf
systemctl enable --now wg-quick@wg0
```

Verify the tunnel is up:

```bash
wg show wg0
ping -c3 10.66.0.1   # should reach the manager
```

### 7.4 Write Caddy compose

Create `/opt/hostyt-node/docker-compose.yml` using the template from
`deploy/remote-node/docker-compose.yml`. Keep the Admin API on host loopback
and let the node-agent front it (Section 12):

```yaml
ports:
  - "127.0.0.1:2019:2019"   # node-agent proxies it, authenticated, on :2021
  - "80:80"
  - "80:80/udp"
  - "443:443"
  - "443:443/udp"
```

Also set the `internal` network subnet if you need WSS transport (see Section 8):

```yaml
networks:
  internal:
    driver: bridge
    ipam:
      config:
        - subnet: 172.18.0.0/16
          gateway: 172.18.0.1
```

And add the `extra_hosts` entry so Caddy can reach wstunnel on the host:

```yaml
extra_hosts:
  - "host.docker.internal:172.18.0.1"
```

### 7.5 Write bootstrap Caddyfile

```bash
cat > /opt/hostyt-node/Caddyfile.bootstrap <<EOF
{
    # Container namespace - the port mapping decides who can reach it.
    admin 0.0.0.0:2019
    email <caddy.acme_email>
    on_demand_tls {
        ask <caddy.ask_endpoint_url>
    }
}

:80 {
    respond "Hostyt Proxy node - awaiting routes from control plane" 503
}
EOF
```

### 7.6 Start Caddy

```bash
cd /opt/hostyt-node && docker compose up -d
```

### 7.7 Update manager WG config (if sidecar was not running)

If the join response included a `manager_note` with a `[Peer]` block, append it
to the manager's WG config and reload without dropping sessions:

```bash
# On the manager VPS:
cat >> /path/to/wg/wg0.conf <<EOF

# Node #3 (fra-proxy)
[Peer]
PublicKey  = <node public key>
AllowedIPs = 10.66.0.3/32
EOF

wg syncconf wg0 <(wg-quick strip /path/to/wg/wg0.conf)
```

---

## 8. WSS Tunnel Transport

By default the control-plane WG mesh uses plain UDP 51820. Migration `00051`
added a `tunnel_transport` column on `caddy_nodes` with values `udp`, `wss`,
and `auto`.

When `tunnel_transport = 'wss'` (or `'auto'` when UDP is detected as blocked),
the `hpg-node-agent` sidecar starts a `wstunnel` server on the node and
the manager connects to it over WebSocket-over-TLS (port configurable via
`tunnel_wstunnel_port`). This lets WG traffic traverse environments that block
UDP entirely (strict corporate firewalls, some cloud providers).

The node-agent image (`deploy/node-agent/Dockerfile`) bundles `wstunnel`
(version 11.0.0, pinned sha256 per arch). It is enabled via environment
variable:

```yaml
HPG_TUNNEL_TRANSPORT: "wss"     # or "auto"
HPG_WSTUNNEL_PORT: "51823"
HPG_WSTUNNEL_BIND_ADDR: "172.18.0.1"  # match Caddy's host.docker.internal
```

Set the bind address on the agent to the host address reachable from
Caddy. It otherwise defaults to the tunnel gateway. When a node explicitly
declares the `rate_limit` module, the panel limits `/wg-tunnel*` to 30
requests per client IP every three seconds. The global module flag alone
leaves this limit disabled. Resync the node after updating the panel.

The panel gates the WSS option on `tunnel_wstunnel_healthy = 1` being reported
by the node-agent; it will not offer WSS for a node whose agent has not
confirmed wstunnel is healthy.

DB invariant (enforced by `chk_wstunnel_port` CHECK constraint):
`tunnel_transport = 'wss'` requires `tunnel_wstunnel_port IS NOT NULL`.

**Note:** WSS transport is for the customer-VPN tunnel (`wg-tun0`). The
control-plane mesh (`wg0`) still uses UDP 51820 between manager and nodes.
These are two separate WG interfaces with separate purposes.

### Drain telemetry before migrations 00189 and 00193

Migration 00189 sets a new ownership cutoff for every existing route.
Migration 00193 starts recording which nodes previously served each matcher.
Drain once if applying both together. If already on 00189 through 00192,
drain again before 00193, even if only historical cutoffs remain.
Keep the old panel and agents online while you pause customer traffic
and stop route changes.
On each node, confirm both access and WAF forwarders have finished rotated
files and reached the active files. For each enabled log, compare its
`.hpgpos` in `HPG_AGENT_STATE_DIR` with `stat -c '%s %d:%i' LOGFILE` inside
the agent. The offset must equal the size and the device and inode must
match when present. A checkpoint starting with a device and inode followed
by two offsets can contain a pending access batch. Wait for the committed
offset and check for forwarding errors. Do not skip the backlog
with tail-only mode. If an agent is behind or offline, postpone migration.

Stop the old replicas, back up the database, and set
`HPG_TELEMETRY_DRAINED=1` on the upgrading app only after confirming the
drain. Remove it once migration completes. Resume traffic after the cutoff
second. Fresh installs and subsequent boots need no confirmation.

For late records with ambiguous route ownership, a database administrator
can inspect `SELECT id, created_at, kind, node_id, host, source_hash, payload
FROM telemetry_quarantine ORDER BY id`. The JSON uses the normal URI
redaction. The hash identifies an access batch or WAF event. Export to
restricted storage, verify historical ownership independently before any
disclosure and delete reviewed rows by ID according to retention policy.
Tenant views, rollups and alerts exclude these records.

Starting with migration 00193, access logs and WAF events for a removed or
reassigned route can also qualify for quarantine. The panel checks the
former node, host, path and release time. Earlier global cutoffs cannot
establish which node served a missing route.

### Customer tunnel firewall

**Before replacing a running agent**, run the candidate image on each
node with the same host network, NET_ADMIN and environment. With the new
Compose file and candidate tag selected, run
`docker compose --profile node run --rm --no-deps hpg-node-agent -tunnel-preflight`.
This checks the existing interface key and asks nft to validate the isolation
transaction without applying it. Fix any interface or key mismatch first.
The agent requires iproute2 with JSON output and refuses to take over a
different WireGuard key or a non-WireGuard link.

On legacy iptables hosts, **stop the upgrade if this check fails**.
`HPG_REQUIRE_NFTABLES=0` alone no longer keeps customer tunnels running.
Enable kernel nftables support and grant the agent NET_ADMIN, then repeat
the check. To stay on legacy iptables, first persist equivalent INPUT and
FORWARD rules for the tunnel on every applicable IP family. Allow replies
to established or related flows and drop new traffic arriving from peers
before any broader accepts. Verify after a firewall reload. Then set
`HPG_TUNNEL_TRANSPORT=udp`, `HPG_REQUIRE_NFTABLES=0` and
`HPG_ALLOW_UNFILTERED_TUNNELS=1` in the agent environment and repeat the
check. The agent cannot verify external rules. WSS requires nftables.

After rollout, check container health and a customer connection. With the
updated Compose files, images advertising `HPG_TUNNEL_READINESS=1` fail
the health check for suspended tunnels even while log forwarding continues.
At startup and after suspension, readiness requires a successful peer
fetch from the panel and a successful `wg syncconf`.
Older images including 1.19.2 retain the process check. The image supplies
this flag automatically.
If readiness does not recover, restore the previous image and configuration
while keeping isolation in place.

Before enabling customer peers and on every poll, the agent replaces the
`hpg_tunnel` nftables table with the input and forward isolation rules
and, when enabled, the WSS listener allowlist. A separate best-effort
transaction adds the UDP handshake meter for non-loopback traffic and
TCP MSS clamping. Failure of that transaction leaves isolation in place.

If the isolation update fails, the agent checks that both hooks still
drop new connections from the tunnel interface. If it cannot verify
both drops, it takes the interface down while keeping peers configured.
Only if that fails does it try to clear local peers. The next successful
poll brings the interface up and syncs the panel's current peers. Stored
peers and routes are unchanged. WSS requires a successful isolation update.

The old example setting `HPG_REQUIRE_NFTABLES=0` allows retries and keeps
this protection enabled. Setting it to `1` still requests exit on startup
failure. Only if equivalent input and forwarding rules are managed outside
the agent, set `HPG_ALLOW_UNFILTERED_TUNNELS=1` to allow UDP peers when
the agent cannot verify isolation. Strict mode takes precedence.

### Rotate a customer tunnel key

Use an agent image that lists `-rotate-from-public-key` in its help.
The host interface survives container replacement. Ordinary startup will
refuse a different key, including a keyless interface.

1. Before selecting **Rotate**, record the node's old public key from
   `SELECT tunnel_pubkey FROM caddy_nodes WHERE id = ?` in the panel
   database or from a trusted customer configuration for that node.
   Compare it with `wg show wg-tun0 public-key` on the host, using the
   configured interface name. Stop on any discrepancy. Never use the
   live value alone as proof of ownership.
2. Stop the agent, select **Rotate** in the panel and update the agent's
   environment with the new credentials from the one-time display.
3. Run the following once with the independently verified **old public**
   key. The command checks the link and firewall, replaces the key and
   listen port, verifies the result and exits. Keep the old agent stopped.

   ```sh
   docker compose --profile node run --rm --no-deps hpg-node-agent \
     -rotate-from-public-key '<old-public-key>'
   ```

4. Run `-tunnel-preflight` with the new environment, then recreate the
   agent with `docker compose --profile node up -d --force-recreate hpg-node-agent`.
   Reinstall customer configurations with the new server public key.
   If the host link is absent, skip the rotation command and use normal
   startup to create it. For an existing keyless link, first have the
   host administrator establish its origin and resolve the name conflict.

---

## 9. HA / Failover (Node Groups)

Migration `00003_node_join.sql` introduced `node_join_tokens.node_group_id`.
Every node belongs to a **node group** (table `node_groups`). Hosts can be
assigned to a group; when a group has multiple nodes the scheduler distributes
new host placements across them using `caddy_nodes.priority` and route counts.

Migration `00022_wg_ha_group.sql` added `customer_wg_peer.peer_group_id`
(CHAR(36)), allowing a set of WG peers to be treated as a logical unit for
failover. When one peer in the group becomes unreachable, traffic can be routed
to another peer in the same group without requiring manual intervention.

**Current behavior:**
- Route fan-out: a route on an `active_active` (or `failover`) node group is
  compiled and pushed to **every** node in the group, not just the one matching
  `routes.caddy_node_id`. Each peer receives the identical `reverse_proxy`
  payload (`routes: 1`). (Before 1.4.0 only the anchor node got the route and
  peers answered an empty `NOP` - fixed in #3.)
- Route placement: manager picks the node in the group with the fewest active
  routes, weighted by `caddy_nodes.priority`.
- Node health is tracked in `caddy_nodes.health_status`. The metrics scraper
  updates it from Caddy's Prometheus endpoint.
- `fwd_ip_forward_enabled` and related columns (migration `00050`) surface
  whether IP forwarding and iptables/nftables rules are correctly set on each
  node.

### Certificates on failover

**By default certificate storage is per node.** Each node keeps its own
`caddy_data` volume.

What that means in practice:

- A route on an `active_active`/`failover` group is pushed to every node in the
  group, so a peer can answer the moment traffic arrives - but it holds no
  certificate for that host until it serves a handshake itself.
- The first TLS handshake a peer serves triggers on-demand issuance, gated by
  the panel's `ask` endpoint. That is one ACME order per node per host, and it
  costs the client a slow first handshake (seconds), not an error - unless the
  CA's rate limit has been hit.
- An HTTP-01 or TLS-ALPN-01 validation that reaches a node other than the one
  that placed the order fails, which happens when DNS spreads one name over
  several nodes.
- Budget ACME rate limits for `nodes x hosts`, not `hosts`. Let's Encrypt's
  50 certificates/registered-domain/week is the one that bites on a large
  active_active group; move to a CA with a higher limit or a wildcard via
  DNS-01 (Section on DNS providers in [DNS_PROVIDERS.md](DNS_PROVIDERS.md)) if you are near it.
- To pre-warm a peer before a planned failover, resolve the host to that node
  and complete one HTTPS request against it.

### Shared certificate storage

Optional. Opted-in nodes keep certificates, ACME accounts, challenge tokens
and issuance locks in one Redis (the
[`caddy-storage-redis`](https://github.com/pberkel/caddy-storage-redis) module
in the edge image). One node orders a certificate, the others load it, and any
of them can answer the CA's challenge.

1. Run a Redis **for this purpose only**. Never point nodes at the panel's own
   Redis or database: the panel refuses the address in `REDIS_ADDR`, but it
   cannot recognise an alias of the same server. Turn persistence on and set
   `maxmemory-policy noeviction`, require a password, and make it reachable
   from the nodes only (WireGuard address, or TLS). For example:

   ```bash
   docker run -d --name certstore --restart unless-stopped \
     -p 10.66.0.1:6380:6379 -v certstore:/data redis:7-alpine \
     redis-server --appendonly yes --maxmemory-policy noeviction \
     --requirepass "$CERTSTORE_PASSWORD"
   ```

   This example has no TLS, so clear the TLS box; the traffic is then protected
   by WireGuard alone.
2. Update the nodes to the current edge image. An older or stock image rejects
   the whole config and keeps serving the previous one.
3. **Settings -> ACME / TLS** (super admin): address, credentials, TLS. The
   password is stored encrypted, and the panel generates the key the module
   uses to encrypt stored values (AES-256-GCM).
4. **Nodes -> edit -> Certificate storage**: opt in one node, check that it
   serves HTTPS, then the rest of the group.

What to know before turning it on:

- **Every opted-in node can read every private key in the store**, including
  hosts of other node groups and resellers. Opt in only nodes you trust with
  all of them.
- Certificates already on a node's disk are not copied. The first handshake per
  host after opting in orders a new one, shared from then on. Mind the CA rate
  limits and opt in gradually on a large fleet.
- While the store is unreachable, certificates a running node has already
  loaded keep serving and ordinary config pushes still apply; new names and
  renewals wait. A node **restarted** during an outage cannot load the pushed
  config and stays on its bootstrap page until the store is back, so give the
  store the uptime you expect from the panel, or better.
- A wrong address or password is rejected when the config is loaded and the
  node keeps its previous config; look for `caddy push failed` in the panel log.
- An opted-in node must be reached through the node-agent admin proxy, a unix
  socket or as the bundled Caddy: an open admin API would let anyone who
  reaches it read the store password and key, so such pushes are refused. Only
  a super admin can change that node's admin endpoint.
- Removing or distrusting a node does not take its copy of the credentials
  away. Change the Redis password, then save the new one in Settings. The
  panel does not rotate the encryption key.
- Keep `APP_SECRET`: it protects the stored password and encryption key.
- To turn it off, untick the node or clear the address. The node goes back to
  its local disk.

**Automatic failover** is off by default and controlled by one switch,
`failover.auto_enabled` (`Admin → Settings → Failover`; until the setting is
first saved, the `ENABLE_AUTO_FAILOVER` environment variable decides, and only
`1` turns it on). With the switch off, no route is moved automatically - not
even off a node that has been down for hours; move them by hand (bulk move on
the hosts list, or node migrate). With it on, two paths run:

- **Route mover.** Every 2 minutes the leader moves serving
  routes (`active`, `dns_ok`, `pending_ssl`) off any node that has been
  `down` for more than 5 minutes, in node groups of every mode. A route that
  already has a copy on a healthy peer moves there; otherwise it goes to the
  least-loaded healthy node in its group that still has capacity. Routes
  bound to a WireGuard tunnel are skipped and reported
  (`route.failover.skipped` webhook plus a customer notification). Each move
  emits a `route.failover` webhook.
- **Alert-driven failover.** The alert evaluator also moves active routes
  from a dead node to a healthy sibling in the same `mode=failover` node group
  and triggers a Caddy resync on the sibling. Each route it moves is recorded
  in the audit log as `node.failover.route_moved`.

A dry-run preview of what would be moved is available at
`GET /admin/nodes/{id}/failover-preview` (shown on the node detail page).

**Key rotation covers the whole peer group, not one row.** An HA tunnel
(`active_active` or `failover`) is several `customer_wg_peer` rows sharing one
`peer_group_id` and one customer keypair - `CreateHA` gives every row the same
keypair so a single `.conf` can hold one `[Interface] PrivateKey` and one
`[Peer]` block per node. Rotating the key (**Admin → Tunnels → <peer> →
Rotate key**, or the scheduled rotation job) now writes the same fresh keypair
to every live row of the group in one transaction. Before v1.5.0, rotation
only updated the single row (`WHERE id = ?`): the customer's new `.conf`
carried a fresh private key, but every sibling node still authorized the old
public key, so every failover path silently stopped working while the
primary kept serving traffic.

**The customer must re-download the `.conf` file after any rotation** -
manual or scheduled - because the private key changes; the old key keeps
working until the new file is installed. This was already true before
v1.5.0, but now matters for the whole group at once rather than one node.

**Upgrading to v1.5.0 heals a group that diverged under the old bug.** The
next rotation of an HA group - manual or the next scheduled one - re-applies
one keypair to every live member, overwriting whatever stale key a sibling
was still holding. Revoked peers in the group are left alone.

---

## 10. Troubleshooting

### WireGuard handshake not established

**Symptom:** `wg show wg0` on the node shows `latest handshake: (none)`.

1. Check that the manager's UDP 51820 is reachable from the node:
   ```bash
   nc -zu manager.example.com 51820 && echo "open" || echo "blocked"
   ```

2. Check the manager's WG interface is up:
   ```bash
   # On manager:
   wg show wg0
   ```
   If the interface is missing, the sidecar container may not be running:
   ```bash
   docker compose -f deploy/docker-compose.yml ps
   docker compose -f deploy/docker-compose.yml --profile mesh up -d
   ```

3. Check whether the node's public key appears in the manager's peer list:
   ```bash
   # On manager:
   wg show wg0 peers
   ```
   If it is missing, the manager-side WG config was not rewritten after join.
   Go to **Admin -> Caddy nodes -> {node} -> Apply WG config** or manually
   append the `[Peer]` block and call `wg syncconf` (see Section 7.7).

4. On Oracle Cloud: the default iptables policy is `INPUT DROP`. Add:
   ```bash
   iptables -I INPUT -p udp --dport 51820 -j ACCEPT
   # Make persistent:
   apt-get install -y iptables-persistent
   netfilter-persistent save
   ```

### Node shows offline in the panel

1. Verify WG handshake is up (step above).
2. Check the node's admin endpoint is reachable from the manager over WG:
   ```bash
   # On manager - :2021 is the node-agent admin proxy (401 without the key is
   # the healthy answer); :2019 only on a legacy, unmigrated node.
   curl -o /dev/null -w '%{http_code}\n' http://10.66.0.X:2021/config/
   ```
   `connection refused` - the agent (or Caddy) is not running on the node.
3. Check Caddy is running on the node:
   ```bash
   # On node:
   cd /opt/hostyt-node && docker compose ps
   docker compose logs caddy
   ```
4. Confirm the Admin API bind in `Caddyfile.bootstrap` is `admin 0.0.0.0:2019`
   - that is the container's namespace. A WG address cannot be bound from
   inside a bridge container; the `ports:` mapping decides reachability.

### Node is approved but receives no routes / domains return 503

1. The bootstrap Caddyfile is still active - the manager has not pushed a JSON
   config yet. Verify that the API URL points to the running node-agent proxy
   (Section 12), then click **Resync** on the node in the admin UI.
2. If resync fails, check the manager application logs for the error. Common
   causes: WG tunnel down, Caddy Admin API returning 4xx/5xx, or a malformed
   JSON config (check the `caddyapi` logs).

### DNS not resolving on the node (On-Demand TLS fails)

The Caddy `on_demand_tls` gate calls `/internal/ask` on the manager via the WG
tunnel. If the manager is unreachable at `10.66.0.1:8080` from inside the
Caddy container, On-Demand TLS will refuse all new certificates.

1. Test from inside the Caddy container:
   ```bash
   docker exec <caddy-container> wget -qO- http://10.66.0.1:8080/internal/ask?domain=test.example.com
   ```
   Expected: `{"allow":true}` or `{"allow":false}` (either is fine - `{"error":...}` or a timeout is not).

2. If unreachable: the Docker bridge gateway may not route to the WG interface.
   The `remote-node/docker-compose.yml` pins the bridge to `172.18.0.0/16` with
   gateway `172.18.0.1` and uses `extra_hosts: host.docker.internal:172.18.0.1`
   so Caddy can reach the host's `wg0`. Verify the subnet is not in use by
   another Docker network:
   ```bash
   docker network ls
   docker network inspect bridge
   ```

3. If the bridge gateway is correct but traffic still does not reach `wg0`,
   check [IPv4 forwarding on the Linux host](#ipv4-forwarding-on-the-linux-host)
   where the packet must cross between interfaces.

### wg syncconf fails silently after a new node joins

The manager-side sidecar logs to Docker. Check:

```bash
docker logs <wg-sidecar-container-name>
```

If it reports `ERR reload of mtime ... failed, keeping the applied marker`,
check that the config file is not empty (the app writes atomically via
temp-file + rename; a partial write cannot cause a corrupt file but a missing
keypair can cause the render to fail). Confirm WireGuard settings are saved:
**Settings -> WireGuard** should show a public key. The sidecar retries the
whole reload every 10 s until it succeeds, so the message repeats.

A reload also fails when a preshared key that the config no longer carries
cannot be removed from the live interface - logged as
`ERR SECURITY the preshared key of peer <pubkey> is STILL LIVE`. That key is
still in use even though the panel considers it gone; clear it by hand with
the command the log line prints, or restart the sidecar.

### Peer stats not updating

The `customer_wg_peer` table tracks `rx_bytes`, `tx_bytes`,
`last_handshake_epoch`, and `endpoint` (migration `00036`). These are updated
by the `hpg-node-agent` stats POST. If they stay at 0:

1. Confirm `hpg-node-agent` is running on the node:
   ```bash
   docker ps | grep hpg-node-agent
   ```
2. Check agent logs:
   ```bash
   docker logs <hpg-node-agent-container>
   ```
3. Verify `HPG_NODE_TOKEN` and `HPG_PANEL_URL` are set correctly in the
   node-agent environment (from `deploy/node-agent/docker-compose.example.yml`).

### Cleared WAF / access events keep reappearing

After clearing events in the panel, old events flood back on the next
node-agent restart.

Cause: the agent persists its log read offset to a `.hpgpos` sidecar, but the
Caddy log volume is mounted read-only, so the write fails silently and every
restart re-reads the whole log from the start and re-ships it.

Fix (per node):

1. Give the agent a writable state dir and point it there:
   ```yaml
   hpg-node-agent:
     environment:
       HPG_AGENT_STATE_DIR: /var/lib/hpg-node-agent
     volumes:
       - caddy_logs:/var/log/caddy:ro          # keep logs read-only
       - node_agent_state:/var/lib/hpg-node-agent   # writable offset store
   # ...
   volumes:
     node_agent_state:
   ```
2. Redeploy the node-agent, then clear events once - they stay cleared.

The bundled composes (`deploy/docker-compose.yml`, `deploy/portainer-external-db.yml`,
`deploy/node-agent/docker-compose.example.yml`) already include this; only custom
stacks need the manual edit. The panel side is also idempotent (a `waf_seen_events`
ledger drops replays), so this only affects efficiency once the offset persists.

---

### Decommission and Force decommission

**Admin -> Nodes -> row menu.** Decommission moves the node's routes to a peer in the
same group, clears the node's Caddy config, then deletes the node. If the node cannot
be cleared (offline), it aborts after the move with an error and the node stays.

**Force decommission** deletes the node even when clearing fails. Use it only for an
unreachable node; stop Caddy on that server by hand, since it keeps its last config.

## 11. Colocated Panel + Edge (Single Host)

Running the panel and its Caddy edge on the **same** box, with that Caddy
carrying real customer traffic, is a supported, default topology - not a
workaround. Everything below already happens when you deploy
`deploy/docker-compose.yml` (or `docker-compose.lite.yml`) and complete the
install wizard; there is no separate "colocated" compose file or wizard step.

### 11.1 Why this needed calling out

Sections 1-10 of this guide describe adding **remote** nodes over a
WireGuard mesh, which can read as "a Caddy node always lives on its own
host, reachable only via WireGuard." That's true for remote nodes, but the
panel's own bundled `caddy` service never goes through that path:

- `deploy/docker-compose.yml` binds `caddy` to `80`, `443`, `443/udp` and
  binds `app` to `127.0.0.1:8080` only (loopback).
- The install wizard's Caddy step defaults `api_url` to `http://caddy:2019`
  - the compose service name, reached over the plain `internal` Docker
  bridge network, no WireGuard involved - and inserts it as the first row
  in `caddy_nodes`.
- On success the wizard pushes a self-bootstrap route for the panel's own
  hostname to that node (`internal/domain/routes.Service.panelRoute`,
  `internal/httpserver/handlers/wizard.go` `CaddySubmit` -> `ResyncNode`),
  so `https://<panel-domain>` works immediately.
- That route is synthesized at config-build time, not stored as a `hosts`
  row, so it never shows up in (and can't be deleted from) the normal Hosts
  UI - it is effectively a protected system route already.

From here, node-1 is a normal node: create Hosts and pick it as the target
like any other. If an operator instead reaches for
`deploy/remote-node/docker-compose.yml` (built for a **separate**,
WireGuard-tunneled VPS) and runs it on this same box, it binds the same
80/443/443-udp ports the panel's own `caddy` already holds and fails to
start - the likely reason anyone concluded "the panel host can't also be a
traffic node" and re-deployed split.

### 11.2 Port layout (single host)

| Port | Bind | Service | Purpose |
|------|------|---------|---------|
| 80 | `0.0.0.0` | `caddy` | HTTP, ACME HTTP-01 challenge, customer + panel traffic |
| 443/tcp | `0.0.0.0` | `caddy` | HTTPS, customer + panel traffic |
| 80/udp, 443/udp | `0.0.0.0` | `caddy` | Free for one UDP stream each (e.g. WireGuard); HTTP/3 is off |
| 2019 | `internal` bridge only (never published) | `caddy` | Admin API; panel reaches it at `http://caddy:2019` |
| 8080 | `127.0.0.1` (loopback) | `app` | Panel UI; reached only through caddy's self-bootstrap route |
| 3306 | `internal` bridge only | `mariadb` | Database |
| 6379 | `internal` bridge only | `redis` | Sessions, rate limits, cache |
| 51820/udp | manager host, public | `wireguard` sidecar (`--profile mesh`) | Control-plane WG mesh - only if you also add remote nodes later |
| 51821/udp (default) | host network | `hpg-node-agent` (`--profile node`) | Customer VPN tunnel (`wg-tun0`), unrelated to the mesh above |

`docker compose -f deploy/docker-compose.yml --env-file .env up -d` starts
`app`, `mariadb`, `redis`, `caddy`; the `node` and `mesh` profiles stay off
until you opt in (see `docs/DEPLOY.md`).

### 11.3 Growing into multi-node later

Adding remote nodes afterwards (Sections 3-7) doesn't touch this host's
setup - node-1 keeps serving both the panel and whatever customer Hosts are
assigned to it. One caveat: the panel's self-bootstrap route uses a single
global upstream (`APP_INTERNAL_HOST`/`APP_INTERNAL_PORT`, default
`app:8080`) that is pushed to **every** node in the fleet, including remote
ones. Remote nodes can't resolve `app` (it's a Docker service name on the
manager's own bridge network), so they receive a harmless, unreachable copy
of that route. This only matters if the panel's own hostname's DNS is ever
pointed at a remote node instead of the local one, which isn't the
supported pattern.

### 11.4 Re-adding the local node manually

If a pre-existing install predates the wizard's self-registration, or
node-1 was deleted, register it the same way as any manual node - no
WireGuard needed since it shares the `internal` Docker network with the
panel:

1. **Admin -> Caddy nodes -> Add node.**
2. Name: anything (e.g. `node-1`). API URL: `http://caddy:2019`. Public
   hostname: the panel's own domain (or leave for a customer domain).
3. Save, then click **Resync**.

### 11.5 Limitations

- **Upgrade note:** existing split deployments (panel and edge on separate
  hosts) are unaffected - this section describes the default single-host
  compose, nothing about remote-node deployments changed.
- **One Caddy per host owns 80/443.** You cannot run a second, independent
  Caddy container on the same host bound to the same ports - that's the
  `deploy/remote-node` conflict in 11.1, not a limit on how much traffic
  one Caddy can carry.
- **Panel restart is a config-push gap, not a traffic gap.** Caddy keeps
  serving its last-loaded config independently once the `app` container
  restarts or is briefly down; already-configured Hosts keep working. Only
  *new* route pushes and any on-demand-TLS `/internal/ask` calls that miss
  the Redis verdict cache queue until the panel is back.

---

## 12. Authenticating the node's admin API

Caddy's admin API has no authentication of its own. Published on a node's
WireGuard address, anything that can route to `<wg-ip>:2019` can replace that
node's entire configuration - every tenant on it. See
[SECURITY.md](SECURITY.md#caddy-admin-api---known-limitation).

**This is now required for remote nodes.** `deploy/remote-node/docker-compose.yml`
publishes Caddy's admin port on host loopback only, the node-agent example has
the proxy switched on, and the panel refuses to register a node whose API URL is
a raw remote `:2019` (`/admin/nodes` and `POST /api/v1/nodes`). It also refuses
a single-label host (`http://node2:2021`) other than the bundled Caddy
(`caddy`, `localhost`, or the host in `CADDY_ADMIN_URL`), on every registration
path including the install wizard - name a remote node by FQDN or tunnel IP.
`HPG_ALLOW_UNAUTHENTICATED_NODE_ADMIN` does not lift this.

Registration and pushing are two separate gates:

- `HPG_ALLOW_UNAUTHENTICATED_NODE_ADMIN=1` on the panel re-opens *registration*
  of a legacy API URL while a fleet migrates. It does not authorize a push.
- The push itself is per node: **Allow pushing to this node over an
  unauthenticated admin API** on `/admin/nodes/{id}/edit`
  (`caddy_nodes.allow_unauthenticated_admin`). It is off for every node
  registered from this version on; nodes that had no key when the column was
  added were grandfathered on so an upgrade does not stop a fleet mid-flight.
  A direct remote URL needs this allowance even after **Enable tunnel** or
  **Rotate** issues a key. Neither action changes the URL. The panel sends
  no bearer key to a direct remote URL. It clears the allowance when it
  selects the proxy URL with a decryptable key, before contacting the proxy.
- `HPG_ADMIN_PROXY_PORTS` (comma-separated) declares the port(s) this
  deployment runs the admin proxy on when it is not `2021`, so a node
  registered on that port counts as the authenticated path.

`server doctor` warns for every node still on the legacy path.

The node-agent goes **in front of the admin API**:

```
panel ──(bearer key, over the WG mesh)──▶ node-agent :2021 ──(127.0.0.1)──▶ Caddy admin :2019
```

The agent checks a per-node key issued by the panel, and refuses anything
outside the small set of admin calls the control plane actually makes - so even
a leaked key cannot `POST /stop`, `/adapt`, or patch the node's admin block
directly. It can still `POST /load` a whole config, admin listener included
(that is how the panel migrates the listener), so treat the key like the
panel's own access to the node and rotate it if it leaks.

### Migrating a node

Plan a brief interruption when recreating Caddy. Finish the port change
before saving the proxy URL so the scheduled push can reach Caddy.

1. **Get the key.** In the panel, open the node's tunnel modal and click
   **Enable tunnel** (or **Rotate** if the node already has agent credentials).
   The one-shot credentials modal now includes `HPG_ADMIN_PROXY_KEY`. Rotating
   re-issues the node token and the WG key as well, so copy the whole block.

2. **Start the proxy on the node.** In the agent's environment:

   ```yaml
   HPG_ADMIN_PROXY_LISTEN: "10.66.0.2:2021"      # this node's WG IP - never 0.0.0.0
   HPG_ADMIN_PROXY_KEY: "<from the panel modal>"
   HPG_CADDY_ADMIN_URL: "http://127.0.0.1:2019"  # where Caddy's admin listens
   ```

   Restart the agent. It logs `admin proxy listening` on success and exits with
   a config error rather than starting something that only looks authenticated
   (a key under 32 characters, or a wildcard bind, is refused).

3. **Close the direct port.** In the node's compose, change the `caddy`
   service's mapping from `"10.66.0.2:2019:2019"` to `"127.0.0.1:2019:2019"`
   and run `docker compose up -d caddy`. Leave `admin 0.0.0.0:2019` in the Caddyfile: that is the
   *container's* namespace, and the host-networked agent reaches the published
   loopback port. Binding `127.0.0.1` inside the container would hide the admin
   API from the agent too.

4. **Point the panel at the agent.** Edit the node in `/admin/nodes` and set its
   API URL to `http://10.66.0.2:2021`. Saving schedules a push with the key.

5. **Verify.** `docker compose exec app /app/server doctor` should still report
   the node's admin API as reachable, and a **Resync** from the panel should
   succeed. From another host on the mesh, `curl http://10.66.0.2:2021/config/`
   without the key must return `401`, and `curl http://10.66.0.2:2019/config/`
   must now fail to connect.

### Notes

- The key lives in `caddy_nodes.admin_proxy_key_enc`, encrypted with
  `APP_SECRET`. Restoring a backup onto an installation with a different
  `APP_SECRET` makes it undecryptable: pushes to that node then fail with a
  decrypt error rather than dropping to an unauthenticated connection, and
  `server doctor` reports it. Rotate to re-issue.
- Rotating agent credentials issues a new admin-proxy key; update the agent's
  environment in the same pass or the panel will start getting 401s from it.
- To keep the stored direct URL when editing the per-node allowance,
  leave the API URL field blank.

### Moving a node off the TCP admin port

Authenticating the admin API narrows *who* may call it. This step removes the
port: Caddy's admin endpoint becomes a filesystem socket, so there is no
address for anything to connect to - not from the host, not from the mesh, and
not from inside Caddy's own process, where a proxy handler would otherwise be
able to dial its own loopback.

Supported since Caddy 2.8 and verified against the pinned 2.11.4:

```
admin unix//sockets/caddy-admin.sock|0666
```

The `|0666` suffix is the socket's file mode. The panel (or the node-agent)
reaches the socket over a volume shared with the Caddy container.

**Opt in per node.** The panel pushes `HPG_CADDY_ADMIN_LISTEN` to every node
unless `HPG_CADDY_ADMIN_LISTEN_NODES` names the node IDs it applies to:

```dotenv
HPG_CADDY_ADMIN_LISTEN=unix//sockets/caddy-admin.sock|0666
HPG_CADDY_ADMIN_LISTEN_NODES=3          # empty = every node
```

#### Remote node (node-agent in front)

The panel's API URL for the node does not change: it keeps talking to the agent
over the mesh, and only the agent's own hop to Caddy moves onto the socket.

1. **Share a directory.** `mkdir -p /opt/hostyt-node/admin` and mount it into
   both containers at the same path - the `caddy` service in
   `deploy/remote-node/docker-compose.yml` already has the line, the agent has
   it commented out. Restart both. Nothing has changed yet.
2. **Point the agent at the socket.** Set
   `HPG_CADDY_ADMIN_SOCKET=/opt/hostyt-node/admin/caddy-admin.sock` and restart
   the agent. It keeps using `HPG_CADDY_ADMIN_URL` until something is actually
   listening on that socket, so this step is safe in either order.
3. **Push the socket bind.** On the panel, set `HPG_CADDY_ADMIN_LISTEN` and add
   the node's ID to `HPG_CADDY_ADMIN_LISTEN_NODES`, restart the panel, then
   **Resync** that node. The bind changes with that push; Caddy closes the TCP
   listener and the agent follows it onto the socket.
4. **Verify before removing anything.** Both of these must pass:
   - `hpg-node-agent doctor` on the node - the `caddy: admin socket` row must
     say *live*. A warn here means the agent is still on TCP.
   - `docker compose exec app /app/server doctor` on the panel - the node's
     `admin endpoint` row must read *filesystem socket*, and its `admin API`
     row must still be green. That row is read back from the node, so it is
     proof the whole path works.
5. **Remove the port.** Delete the `"127.0.0.1:2019:2019"` line from the node's
   compose and set the same socket value in the `caddy` service's
   `HPG_CADDY_ADMIN_LISTEN` (that is the bootstrap bind a restart falls back
   to). `docker compose up -d caddy`, then re-run both doctors.

Use `|0660` on a remote node: the agent container runs as root, like Caddy.

#### Central / colocated stack

Here the panel itself is the client, so its API URL for the node does change.

1. `docker compose up -d` once on the current release - `deploy/docker-compose.yml`
   already declares the `caddy_admin` volume, mounts it into `app` and `caddy`,
   and has the init container create the directory as the app's UID. Nothing
   changes yet.
2. In `.env`:
   ```dotenv
   HPG_CADDY_ADMIN_LISTEN=unix//sockets/caddy-admin.sock|0666
   HPG_CADDY_ADMIN_LISTEN_NODES=1        # the ID of the bundled node
   ```
   `docker compose up -d app caddy`, then **Resync** node 1.
3. Repoint the panel: `/admin/nodes` → the node → **Admin API URL** →
   `unix:///sockets/caddy-admin.sock` → save. The panel dials the socket from
   the next push on.

   Between steps 2 and 3 the panel cannot reach the node: the bind has moved
   and the stored URL has not. Caddy keeps serving its current routes
   throughout - only config pushes are blocked - and step 3 is a database edit
   that does not need the node. Do the two together.
4. Verify with `docker compose exec app /app/server doctor`: `admin endpoint`
   must read *filesystem socket* and `admin API` must be green.
5. Set `CADDY_ADMIN_URL=unix:///sockets/caddy-admin.sock` in `.env`. It is what
   the install wizard prefills as the node's Admin API URL, so a fresh install
   of this stack starts on the socket instead of migrating to it later.

`0666` on the socket is deliberate: the panel runs as UID 65532 and Caddy as
root, so a mode that depends on a shared owner cannot work. The directory
around it is `0750` and owned by the panel's UID, and the volume is mounted
into those two services only.

#### Rollback

The two ends are independent, and neither depends on the other being restarted
first, so rolling back is the reverse of step 3 alone:

- Remove the node's ID from `HPG_CADDY_ADMIN_LISTEN_NODES` (or clear
  `HPG_CADDY_ADMIN_LISTEN`), restart the panel, **Resync** the node. Caddy
  reopens the TCP listener, and the agent falls back to it on the next request
  - the socket file is left behind on disk, which is why the agent tests the
  socket rather than trusting the file.
- Central stack: set the node's Admin API URL back to `http://caddy:2019` in
  `/admin/nodes` first, or the panel has no way to reach the node to push the
  revert. If you have already removed a remote node's published port, put the
  line back and `docker compose up -d caddy`.
- Last resort on a node you cannot reach at all: restore the port mapping and
  restart Caddy. It comes up on the bootstrap Caddyfile's bind
  (`HPG_CADDY_ADMIN_LISTEN` in the node's compose, default `0.0.0.0:2019`) with
  no routes, and the next push from the panel restores them.

#### What this does and does not fix

- It removes the admin endpoint from the network and from every address-shaped
  reference. A tenant backend of `127.0.0.1:2019` now reaches nothing.
- Caddy can also dial a socket upstream (`unix//...`), so a socket path is
  still a *spelling* the config format can express. The panel never builds one:
  every tenant target is emitted through `net.JoinHostPort`, and
  `caddyapi.ScreenDialTarget` rejects any upstream that is not a plain
  host:port.
- Anything with root on the node, or the ability to write into the shared
  directory, still reaches the endpoint. This is a blast-radius change, not a
  privilege boundary against the host.



---

## 13. Mesh preshared keys (rekeying an existing node)

WireGuard's handshake is classical X25519 with no hybrid mode. Because the mesh
carries Caddy config pushes - including manual-certificate private keys - a
recorded session is worth storing until quantum computers can break X25519. A
`PresharedKey` mixes 32 symmetric bytes into every handshake and removes that
risk. Background and the wider picture: [POST_QUANTUM.md](POST_QUANTUM.md).

Nodes joining a panel that supports mesh preshared keys get one automatically. Nodes that joined
earlier need a one-time rekey, run per node, and the same flow rotates an
existing key.

### 13.1 Enable or rotate

1. **Admin -> Caddy nodes -> <node> -> Mesh WireGuard PSK -> Enable PSK**
   (or **Rotate PSK**). This only *stages* a key and mints a 30-minute token;
   the mesh keeps running on the current key.
2. Run the printed command **on the node**:

   ```bash
   curl -fsSL https://panel.example.com/install/node-psk.sh | sudo bash -s -- \
     --panel https://panel.example.com
   ```

   and paste the 64-hex token when prompted (or use `--token-file PATH`;
   never put it on the command line).

   Needs root and `curl`, `jq`, `wg`, `wg-quick`, and the panel reachable over
   public HTTPS - the same requirements as the join script. `--interface`
   defaults to `wg0`.
3. The script backs up `/etc/wireguard/wg0.conf`, rewrites only the `[Peer]`
   block belonging to the manager (matched on the manager's public key, which
   the panel returns alongside the key), applies it with `wg syncconf`, and
   confirms with the panel. The panel promotes the staged key and re-renders
   its own config only after that confirmation, and only drops the staged
   marker once that render succeeded - so a repeated confirm always reports the
   state that is actually live.
4. The script then waits up to 130 s for a fresh handshake and prints the
   outcome.

Verify on both sides:

```bash
sudo wg show wg0
# the peer line should now read: preshared key: (hidden)
# and 'latest handshake' should be recent
```

The node list shows a green `PSK` pill once the key is active, and
`PSK pending` while a staged key is waiting for confirmation.

### 13.2 If it goes wrong

- **Re-running the exact same command is always safe.** Confirm is idempotent
  (a committed key keeps answering `204` even after the token expires), so the script retries on `5xx`/timeouts and
  only rolls back on a definite `4xx`. If it reports an unknown outcome it
  keeps the new key on the node and asks you to re-run.
- **Nothing happens for two minutes, then the node goes offline.** WireGuard
  holds an established session until the next handshake (120 s), so a mismatch
  is always delayed. Config pushes to that node stop; traffic the node is
  already serving does not. See
  [TROUBLESHOOTING.md](TROUBLESHOOTING.md#mesh-psk-mismatch-node-goes-offline-about-2-minutes-after-enabling).
- **Emergency exit.** **Clear PSK** on the node page removes the key on the
  panel side only. The node still has its line, so finish on the node:

  ```bash
  sed -i '/^PresharedKey/d' /etc/wireguard/wg0.conf
  wg set wg0 peer $(wg show wg0 peers) preshared-key /dev/null
  ```

  `wg syncconf` cannot remove a preshared key - an absent line means "keep
  the current one" - so the `wg set` is what actually clears the running
  interface, and the `sed` is what keeps it gone after a restart.

  This requires shell access to the node - if the panel is only reachable
  *through* the mesh on your install, that is the only way back.

### 13.3 Notes

- **Multi-replica panels.** `wg0.conf` is replica-local and each replica feeds
  its own WireGuard sidecar, so the confirm alone would only fix up the replica
  that happened to serve the request. Every replica therefore re-renders the
  mesh config from the database every 60 s - well inside WireGuard's 120 s
  rekey window, so the other replicas are on the new key before a handshake is
  due. Allow for that lag before treating a stale handshake as a mismatch. A
  render whose output is unchanged is skipped, so this does not reload the
  sidecar.
- A node bootstrapped from an older cached `node-join.sh` joins without a PSK
  and keeps working; the join request declares the capability and the panel
  never stores a key the node would not install.
- The key is stored encrypted (`caddy_nodes.wg_psk_enc`, envelope purpose
  `wg`). Losing `APP_SECRET` makes it unrecoverable - clear and re-enable.
- Customer tunnels (`wg-tun0`) are a separate plane with their own per-peer
  preshared keys, handled automatically by `node-agent`; nothing in this
  section applies to them.
