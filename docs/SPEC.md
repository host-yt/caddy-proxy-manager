# Hostyt Proxy Gateway - Functional Specification

## Overview

Hostyt Proxy Gateway (HPG) is a self-hosted multi-tenant control plane for a fleet of Caddy reverse-proxy nodes. A single Go binary manages plans, services, domains, and tunnels; translates them into Caddy JSON configs; and pushes configs over WireGuard to every node in the fleet.

Target use case: hosting providers, homelabs, and small teams that want an NPM-style UI with multi-tenancy, API access, and WireGuard tunnel management.

---

## Roles

| Role | Description | Key Permissions |
|------|-------------|-----------------|
| `super_admin` | Platform owner | All operations, global settings, plan management, impersonation |
| `admin` | Staff operator | Client and node management, impersonation, no global settings |
| `client` | End user | Own services and routes only; no backend IPs visible |
| `support` | Read-only staff | View clients and routes; no write access |

Role is stored in the `users.role` column and re-checked on every request - no caching in session or API key.

---

## Core Entities

### Nodes

Caddy proxy nodes registered with the manager. Each node has:
- WireGuard peer entry (key + allocated IP in the mesh)
- `max_routes` capacity and `current_routes` counter for placement heuristics
- Group membership for multi-node deployments
- Health polling via Caddy Admin API (`:2019`)

### Hosts (Services)

NPM-style flat host records owned by admin. Each host maps a domain to an upstream. Backed by a `services` row linking a client, a plan, and a node group.

### Routes

Per-service routing rules created by clients or admins. A route maps a hostname (+optional path prefix) to an upstream. Features per route:
- TLS (auto ACME or custom cert)
- HTTP redirect
- Static response
- WebSocket gating
- Basic auth
- SSO forward-auth
- ACL (IP allowlist/blocklist)
- Cache (Souin, if module loaded); shared caching is opt-in per route
- gzip/zstd encoding
- Custom response headers
- Rate limiting
- Force HTTPS redirect

Every hostname a route serves - the primary domain and each alias - needs its
own DNS-TXT ownership proof at `_hpg-verify.<host>`; unproven hostnames are not
emitted into the Caddy host matcher and are not certificate-eligible. Raw Caddy
handler JSON is restricted to an allow-list and is platform-admin only. See
[ROUTES.md](ROUTES.md).

### Tunnels

Customer-facing WireGuard tunnels. Each tunnel is a WireGuard peer with:
- Auto-allocated IP in the customer subnet
- Key negotiation (panel generates keypair; client downloads config)
- Handshake health reporting
- Optional WireGuard-over-WebSocket (wstunnel) for firewalled networks

### Clients

User accounts with role `client`. Linked to a `services` record (plan + node group). Admins can impersonate clients.

### Plans

Named quota sets defining:
- `max_domains` - maximum active routes
- `max_ports` - maximum L4 stream endpoints
- `rate_limit_rpm` - per-host rate limit cap, requests per minute per visitor
  IP (`0`/unset = unlimited). Every route of the plan's services is limited
  to it: a route without its own limiter gets this limit, a route limiter
  above it is rejected on save and clamped at config build. Needs the
  caddy-ratelimit module on the node; elsewhere it is not emitted
- Route type permissions (`restricted` vs `npm`)

### Resellers

A white-label tenant that owns a set of clients (and optionally its own plans + branding). A reseller has:
- Identity/branding: `name`, `slug` (unique), `brand_name`, `logo_url`, `support_email`, `primary_color`
- `status` - `active` or `suspended`; suspending a reseller revokes every session belonging to its users and fails closed (its admins immediately lose access, never fall through to unrestricted)
- An owner account (`owner_user_id`) - a user with `role = 'reseller'` created atomically with the reseller
- A subscribed package (`reseller_plan_id`, see ResellerPlan below); new resellers default to the "Unlimited" package
- Policy flags: `overselling_allowed` (real-usage vs allocation-based domain enforcement) and `can_create_plans` (whether the reseller may author its own service `Plans`, bounded by its package's grants)

Ownership is expressed by `clients.reseller_id` / `plans.reseller_id` / `users.reseller_id` (all `NULL` = platform-direct). A reseller-admin user (`role = 'reseller'`, or a legacy `role = 'admin'` with `reseller_id` set) sees only clients owned by its own reseller - never platform-global infrastructure or another reseller's tenants.

A service can use a global plan or one owned by its client's reseller. Transfer or release a client only after changing incompatible services to a global plan. A reseller cannot edit a legacy plan while another tenant uses it. Moving a service to a different client retains global and destination-client portal groups. Protected routes with no valid groups deny access.

### ResellerPlan

A reseller package: the aggregate quota + resource grant tier a reseller subscribes to (analogous to a Plesk "reseller plan" or WHM "account limits"). Distinct from a `Plan`, which caps a single client `Service`. A ResellerPlan defines:
- `max_clients`, `max_domains_total`, `max_services_total` - aggregate caps across every client/service/route owned by the subscribed reseller (`0` = unlimited)
- `rate_limit_rpm_cap` - ceiling a reseller's own authored plans may not exceed
- Node pool grants (`reseller_plan_node_groups`) - which node groups the reseller's services may be placed on
- Feature grants (`reseller_plan_features`) - which features (`ssl`, `wildcard`, `websocket`, `path`, `external`, `waf`, `geo`, `l4`, `cache`, `rate_limit`, `dns01`, `weighted_lb`, `egress`) a package includes

Host and stream creation and edits check package grants for reseller admins, scoped admins and clients, including on global service plans. Platform admins are exempt. Existing hosts and streams continue running. Edits may keep or narrow existing features. Adding a hostname, expanding a path or listener match, or changing the listener port requires grants for the expanded use. Wildcard certificates require both `wildcard` and `dns01`. Custom outbound addresses require both the `egress` grant and the service plan entitlement. An absent package grants no features.

A reseller with plan authoring enabled and a package assigned can retain a previously granted pool or feature on an existing plan. Changing pools, adding features or raising the RPM limit requires current grants. New host, clone and listener placements must use a granted pool.

The platform reserves `_admin-self` and numeric pool suffixes for self-provisioning. New internal plans support external origins. A failed host, import or stream creation rolls back any new service.

Host clones require self-provisioning permission and current feature grants. A clone starts disabled with a fresh DNS challenge and reserves node capacity and, for internal proxies, a free service port. Check the port, save the hostname, verify the TXT record and enable the host. Hosts with an expiration date cannot be cloned.

Package management is platform-admin only; a super_admin must grant a package before a reseller can author its own plans.

### Aggregate quota enforcement (`internal/quota`)

A business limit, not a security boundary - tenant isolation is a separate concern (see Roles/scoping). Enforced at three create surfaces for any client/service/route owned by a reseller with a subscribed package:
- **Client creation** - rejected once the reseller's client count reaches `max_clients`
- **Service creation** - rejected once the reseller's service count reaches `max_services_total`. When `overselling_allowed` is off, the new service's plan `max_domains` must also fit the package's remaining `max_domains_total` allocation
- **Route creation and cloning** - the service route count is checked against the plan's `max_domains` and the reseller's total route count against `max_domains_total`

Self-provisioned clients count like any other client. Client and service transfers check the destination's totals. Changes to a reseller's service plans and subscriptions check increases in allocated capacity when overselling is off. Lowering a quota leaves existing resources running, and edits may keep or reduce usage even above the new limit.

A reseller without a package and a platform-direct client (`reseller_id IS NULL`) have no aggregate quotas.

---

## Auth Flows

### Password Login

1. POST credentials → Argon2id verify
2. Enrolled accounts complete a TOTP, email or SMS challenge unless device trust is current.
3. Session ID (24-byte random, Redis-backed, 12 h TTL) set as `HttpOnly` cookie
4. CSRF synchronizer token issued on first GET

### WebAuthn / Passkey

Registration requires HTTPS, a discoverable credential with user verification and confirmation by password or a single-use email code. See [login methods](SECURITY.md#adding-login-methods) and [legacy key support](SECURITY.md#webauthn--passkey).

### OAuth2 / OIDC

Optional OIDC provider (Google, etc.) configured via env. Redirects to `/auth/oidc/callback`. Linked identities take precedence. Matching by email requires a verified local address. Enrolled one-time codes require a challenge and explicit linking. A first automatic client link by email [retires prior credentials](SECURITY.md#oauth2--oidc). The default role is `client`.

### API Key Auth

Bearer token: `Authorization: Bearer hpg_live_<random>`. Key stored as Argon2id hash with HMAC pre-screen. Per-key RPM cap enforced via Redis sliding window.

### SSO Jump Token

External systems sign single-use links to `/auth/sso/jump` with HMAC-SHA256.
Links expire within 600 seconds. Only the `client` role is eligible by default.
All other roles, including `support` and `api`, require `sso_jump.allow_admin_login=1`.
Enrolled two-factor checks still apply.

### Admin 2FA Enforcement

When admin 2FA is required by environment or settings, admins, super_admins and resellers without a factor are directed to enrollment after any grace period. Those with only a passkey must sign in with it to use local authentication.

---

## Caddy Integration

The panel drives Caddy exclusively through the Admin API (`:2019`). It never modifies Caddyfile on disk.

Config delivery modes:
- **Full load** (`POST /load`) - replaces the entire running config; used on node join and forced resync
- **Incremental** (`PATCH /id/<tag>`) - single-route update; used on route create/edit/delete to avoid full reload

Config builder (`internal/caddyapi/config.go`) assembles:
- `apps.http.servers.srv0` with all routes for the node
- `apps.tls.automation` with ACME issuers and DNS-01 wildcard policies
- `apps.cache` block (requires Souin module)
- `apps.layer4` block (requires caddy-l4 module)

On-demand TLS: Caddy calls `/internal/ask` before issuing a cert. The panel verifies the hostname is a known active route.

Module availability is gated by env flags (`CACHE_HANDLER_AVAILABLE`, `LAYER4_AVAILABLE`, `WAF_MODULE_AVAILABLE`, `MTLS_AVAILABLE`) so a stock Caddy build runs without those config blocks.

---

## WireGuard Tunnels

The manager maintains its own WireGuard identity (mesh key) for node-to-manager communication. Customer tunnels are a separate WireGuard interface.

Platform admins can place customer tunnels on any tunnel-enabled node. Resellers
can use only node groups granted by their package. Clients and client-scoped
admins need an active service for the selected client in the node's group.
All selected HA nodes must qualify. Existing tunnels keep their placement.

Under **Settings > WireGuard**, a super admin can set the maximum number of
tunnels per client on each node (`wireguard.max_tunnels_per_client_per_node`).
The default is 256. Use 0 for unlimited. Each HA peer counts on its own node.
The admin tunnel list shows each client's count and limit on that node.
Pending, active and revoked peers all reserve addresses. Clients can revoke
tunnels. An admin must delete a tunnel to free its quota slot. Lowering the
limit blocks creation until the count falls below it. Existing tunnels remain
usable. Deleting a peer queues a full config push to its node. The allocator
can reuse the address when it wraps, once that node has loaded the new config.

With Redis available, the client portal accepts five creation attempts per
client per minute. The database limit applies independently of Redis.

The customer endpoint accepts a hostname (including underscores) or IP address,
with an optional port from 1 to 65535. Use brackets around IPv6 addresses with
a port. A blank endpoint uses the node's public hostname. An omitted port
uses the listener port. Correct invalid stored endpoints in node tunnel
settings before rotating credentials or downloading a configuration that
includes that node.

Key operations:
- Key generation: pure Go `golang.org/x/crypto/curve25519`, no shell calls
- Private keys AES-256-GCM encrypted at rest in `settings` table
- Peer config files written to disk; WG sidecar container picks them up via `wg syncconf`
- Node-agent binary on remote nodes pulls peer lists from the manager

WireGuard-over-WebSocket: wstunnel sidecar forwards WG UDP over WSS for networks that block UDP. Panel generates client installer scripts.

---

## L4 Streams

Requires `caddy-l4` module. Admin defines TCP/UDP stream endpoints:
- Port number + protocol
- Upstream address
- Optional TLS termination / passthrough

Emitted as `apps.layer4` routes in the Caddy config. Guarded by `LAYER4_AVAILABLE` flag.

SNI and HTTP host modes require distinct valid host matchers. Names are
normalized to lowercase ASCII. Publishing combines equivalent stored names
and quarantines only streams with missing or invalid matchers. Extra upstream
ports are stored and emitted in decimal without signs or leading zeros.

Match mode `rdp` matches a Remote Desktop Connection Request. On listen port 80
or 443 it does not bind a listener: it is emitted as a `layer4` listener
wrapper on the HTTP server (`[proxy_protocol,] layer4, tls`), matched on the
local port (and, when set, the login prefix in the `mstshash` cookie), and
unmatched connections fall through to HTTP/HTTPS. Ports 80/443
are refused for every other mode. See
[DEPLOY.md](DEPLOY.md#rdp-on-the-http-ports-80443).

Destinations are screened against an infrastructure deny set (managed node
addresses, the WireGuard control-plane subnet, tunnel gateways, port 2019
anywhere) on write and again at emission; an unsafe row is quarantined rather
than emitted. See [SECURITY.md](SECURITY.md#l4-stream-target-screening).

---

## AI Assistant

AI chat is enabled by default for existing and new clients. Admins can change **AI chat access**
under **Clients > Edit** or PATCH `/api/v1/clients/{id}` with `{"ai_chat_enabled": false}`.
Resellers can edit only their own clients. Disabling chat hides the bubble and blocks new
conversations and messages (403). Existing transcripts remain available through the client
session read and delete endpoints. Admin chat is independent of these settings.

Configure the shared provider and optional daily message limit under **Settings > AI assistant**.
An unset, blank or zero `ai.client_daily_limit` allows unlimited messages per day (the default).
A positive value limits each client user separately and resets at midnight UTC.

Tools follow the caller's client scope. After reading route logs or WAF events, the assistant finishes
that turn without further tools. Only root-relative panel paths render as clickable links, including
in saved replies.

Both chat surfaces have a per-IP rate limit. Client users can have one reply in progress across all
conversations even with no daily limit. Deleting a transcript leaves the Redis daily counter intact.
Setup failures refund the reservation. Once a provider request starts, the turn counts even if the
provider returns an error. A busy stream or exhausted allowance returns 429. If Redis or the limit
is unavailable, client sends return 503.

Client messages are limited to 16 KiB, with up to 40 previous messages totaling at most 64 KiB
replayed per turn. Each client user can keep 100 conversations with up to 200 messages each,
including assistant replies. Existing records count toward these limits and remain intact. Start
a new conversation when a thread lacks space for both messages, or delete an old conversation
to free a slot.

---

## Analytics

Prometheus scrape from each Caddy node, stored or proxied. Surfaces:
- Request rate, error rate, latency percentiles per route
- Top countries (GeoIP, Country-level only - no city)
- World map view (country-level choropleth, available to both admin and client)
- KPI dashboard with big-number cards and time-series charts

GeoIP database loaded from `GeoLite2-Country.mmdb`. City-level data is not loaded or stored.
