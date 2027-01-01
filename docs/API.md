# Hostyt Proxy Gateway - REST API v1 Reference

> Infrastructure-as-code: see [TERRAFORM.md](TERRAFORM.md) for the Terraform
> provider resource mapping. The machine-readable spec is served at
> `GET /api-docs/openapi.json`.

## Base URL

```
https://your-panel.example.com/api/v1
```

---

## Authentication

Most `/api/v1` endpoints require a **Bearer API key**.

```
Authorization: Bearer hpg_live_xxxxxxxxxxxx
```

**Admin keys** - issued at `Admin → API Keys`.  
**Client keys** - issued at `App → API Keys`.

Role enforcement is per-endpoint. Keys that belong to a disabled or demoted user are rejected on every request (roles are re-checked live, not cached in the token).

A key in the older (pre-HMAC) format may occasionally get `429` instead of a
credential verdict, if that verification path is temporarily over capacity:

```
HTTP 429 Too Many Requests
Retry-After: 60
{"error":"api key verification throttled; retry"}
```

This is not a rejection of the key - wait the given number of seconds and
retry the same request.

### IP allowlist

A key can be limited to chosen addresses, when it is created or later with
**Change** in the key list. Only the key's owner can change its list.

- Enter up to 32 IPv4/IPv6 addresses or CIDR ranges, one per line or separated
  by commas. Host bits are cleared (`203.0.113.7/24` becomes `203.0.113.0/24`).
- An empty list allows any address. This is the default.
- A caller with both IPv4 and IPv6 may connect over either one. List both.
- A call from any other address gets the usual answer for a bad key,
  `401 {"error":"invalid token"}`, and is recorded in the audit log as
  `api_key.ip_denied`.

The panel compares the address it resolves for the request. Behind a reverse
proxy, set `APP_TRUSTED_PROXIES` correctly, or every call appears to come from
the proxy. The key form shows the address the panel sees for your browser.

### Key scope (multi-tenant)

An admin key's reach is derived from the owning user, not the token:

| Owner | Data reach | Global infra (nodes / pools / plans) | Client provisioning |
|-------|-----------|--------------------------------------|---------------------|
| `super_admin` / unrestricted `admin` / `api` | all clients | allowed | allowed |
| Reseller-admin (`users.reseller_id` set, reseller active) | only that reseller's clients | denied (`403 global admin scope required`) | allowed (client owned by its reseller) |
| Suspended-reseller admin (`resellers.status != 'active'`) | none - hard fail-closed | denied | denied |
| Client-scoped admin (`users.is_restricted=1` + `admin_client_scope` rows) | only assigned clients | denied | denied |
| `client` | only its own client | n/a | n/a |

Reseller management (`/resellers`, `/reseller-plans`) is narrower than global infra: it needs a
`super_admin` or `api` key, as in the panel. An unrestricted `admin` key gets `403 super_admin role required`.

List endpoints return only in-scope rows; single-resource reads and mutations
return `403` for out-of-scope ids. A reseller-admin key may create and delete
clients owned by its reseller, but never touches shared node infrastructure.
Plan management via API key is platform-admin only (a reseller-admin manages its
own plans through the panel UI, not the API); global plans stay platform-only.

---

## Client deletion

`DELETE /api/v1/clients/{id}` requires an admin key with access to the client.
It removes the client login, services, routes and streams in one transaction,
releases the routes' slots on every assigned node and queues configuration
updates. It revokes the login's sessions. A client linked to a staff login
returns `403`. Manage that login under Users.

## Common Response Format

All responses use `Content-Type: application/json`.

**Success** - status varies by operation (200, 201, 204).

**Error**

```json
{ "error": "human-readable message" }
```

---

## Rate Limiting

Authenticated `/api/v1` endpoints share a per-key requests-per-minute cap stored on the key record. Exceeding the cap returns:

```
HTTP 429 Too Many Requests
Retry-After: 60
{"error":"rate_limit_exceeded","cap_rpm":120}
```

Unauthenticated endpoints (WireGuard bootstrap, node join) are rate-limited per source IP. Those limits are documented per-endpoint below.

---

## Pagination

`GET /api/v1/services` and `GET /api/v1/routes` accept opt-in keyset pagination:

- `?limit=` - page size, `1`-`500`. Omit it and the endpoint returns the
  complete result set (unchanged legacy behavior).
- `?cursor=` - a row id from the previous page's `next_cursor`. Results are
  ordered by `id` descending; the cursor is exclusive (rows with `id <`
  cursor).
- The response carries `next_cursor` only when more rows exist.
- `?limit=` outside `1-500`, or a `?cursor=` that isn't a positive row id,
  returns `400`.
- Without `?limit=`, a result set over 5000 rows returns `413 Request Entity
  Too Large`: `{"error":"result set exceeds 5000 rows; page it with ?limit= and ?cursor="}`.

No other list endpoint paginates. Every list/detail endpoint now returns
`500` instead of a shortened list if a row fails to read - a read failure is
never silently truncated into a smaller-but-successful response.

---

## Idempotency

Any mutating call (`POST`, `PUT`, `PATCH`, `DELETE`) under `/api/v1` may carry
an `Idempotency-Key` header (max 128 chars) to make retries safe:

- The response always carries `X-Operation-Id` - a durable handle for that
  attempt, worth logging even when no key was sent.
- First use of a key: the call executes normally.
- A second request with the same key while the first is still running gets
  `409`: `{"error":"request with this idempotency_key is already in progress"}`.
- A second request with the same key, method, path and body, sent after the
  first completed: the original response is replayed verbatim, with
  `X-Idempotency-Replayed: true` added.
- The same key reused for a different method, path or body gets `409`:
  `{"error":"idempotency_key reused for a different request"}`.
- If the server cannot confirm whether the call actually ran, a retry gets
  `409`:
  ```json
  {
    "error": "operation with this idempotency_key was executed but its result was not recorded; reconcile before retrying",
    "code": "idempotent_operation_unresolved",
    "operation_id": "…"
  }
  ```
  Do not retry blindly here - check whether the operation's effect already
  happened (e.g. did the route get created?) before repeating the call, using
  `operation_id` to correlate with support/logs if needed.

Keys are scoped to the caller (one user cannot replay another user's key) and
expire after 24 hours.

---

## Webhooks

Outbound webhooks (Admin -> Webhooks) POST events as JSON. Each request carries:

| Header | Value |
|---|---|
| `X-HPG-Signature` | `sha256=<hex>`, HMAC-SHA256 of the body with the endpoint secret |
| `X-HPG-Delivery` | Numeric delivery id, stable across retries |

Delivery is at-least-once. Dedupe on `X-HPG-Delivery` to ignore retried events.
An endpoint without a signing secret is never called.

## Roles

| Role | Access |
|------|--------|
| `admin` / `super_admin` | All write operations |
| `client` | Read own services and routes; create/delete own routes |

---

## Endpoints

### Health

---

#### `GET /api/v1/health`

Returns API version and liveness status. No authentication required.

**Response `200`**

```json
{
  "status": "ok",
  "version": "1.9.0"
}
```

---

### Services

A service links a client to a backend IP address and an allowed port range (e.g. `30000-30019`). Routes are then mapped from domains to ports within that range.

---

#### `GET /api/v1/services`

List services.

**Auth:** Bearer token - admin only. A reseller/scoped admin key sees only in-scope services.

**Query parameters:** `limit`, `cursor` - see [Pagination](#pagination).

**Response `200`**

```json
{
  "services": [
    {
      "id": 42,
      "client_id": 7,
      "name": "Acme VPS #1",
      "backend_ip": "10.0.1.55",
      "allowed_port_start": 30000,
      "allowed_port_end": 30019,
      "plan_id": 3,
      "status": "active",
      "external_reference": "fossbilling-service-99",
      "created_at": "2026-01-15T08:30:00Z"
    }
  ],
  "next_cursor": "17"
}
```

`next_cursor` is present only when more rows exist.

**Errors**

| Code | Meaning |
|------|---------|
| 400 | Invalid `limit` or `cursor` |
| 401 | Auth required |
| 403 | Admin role required, or scope unresolved |
| 413 | Unpaginated result exceeds 5000 rows - retry with `?limit=` |
| 429 | Rate limit exceeded |
| 500 | Database error |

---

#### `POST /api/v1/services`

Create a service.

**Auth:** Bearer token - admin only.

**Request body**

| Field | Type | Required | Notes |
|-------|------|----------|-------|
| `client_id` | integer | yes | ID of the client to assign the service to |
| `name` | string | yes | Human-readable label |
| `backend_ip` | string (IPv4) | yes | Backend IP of the customer VPS |
| `allowed_port_start` | integer | yes | First port in allowed range (1-65534) |
| `allowed_port_end` | integer | yes | Last port in allowed range (2-65535) |
| `plan_id` | integer | yes | Global plan or plan owned by the client's reseller. Determines node group and domain limits. |
| `external_reference` | string | no | Billing system reference (e.g. `fossbilling-service-99`) |

```json
{
  "client_id": 7,
  "name": "Acme VPS #1",
  "backend_ip": "10.0.1.55",
  "allowed_port_start": 30000,
  "allowed_port_end": 30019,
  "plan_id": 3,
  "external_reference": "fossbilling-service-99"
}
```

**Response `201`**

```json
{ "id": 42 }
```

**Errors**

| Code | Meaning |
|------|---------|
| 400 | Missing required fields, invalid IP, or invalid port range |
| 401 | Missing or invalid bearer token |
| 403 | Admin role required |
| 429 | Rate limit exceeded |
| 500 | Database error |

---

#### `GET /api/v1/services/{id}`

Get a single service.

**Auth:** Bearer token. Admins can fetch any service; clients may only fetch their own.

**Response `200`**

```json
{
  "id": 42,
  "client_id": 7,
  "name": "Acme VPS #1",
  "backend_ip": "10.0.1.55",
  "allowed_port_start": 30000,
  "allowed_port_end": 30019,
  "plan_id": 3,
  "status": "active",
  "external_reference": "fossbilling-service-99",
  "created_at": "2026-01-15T08:30:00Z"
}
```

`status` values: `active`, `suspended`, `terminated`.

**Errors**

| Code | Meaning |
|------|---------|
| 401 | Auth required |
| 403 | Not your service (client accessing another client's service) |
| 404 | Service not found |
| 429 | Rate limit exceeded |

---

#### `PATCH /api/v1/services/{id}`

Update a service.

**Auth:** Bearer token - admin only.

All fields are optional; omit to leave unchanged.

**Request body**

| Field | Type | Notes |
|-------|------|-------|
| `status` | string | `active`, `suspended`, or `terminated` |
| `external_reference` | string | Billing system reference |
| `notes` | string | Internal admin notes |

```json
{
  "status": "suspended",
  "external_reference": "new-ref-123"
}
```

Setting `status` drives the service lifecycle, not a bare column write:

- `suspended` stops every route of the service from being served. Route
  definitions are not deleted - they flip to route `status: "disabled"`
  without touching their config, and every node holding one of them is
  rebuilt to drop it.
- `active` resumes a suspended service: only the routes that `suspended`
  disabled are re-enabled. A route an operator individually disabled by hand
  stays disabled. Resuming a service that is already active is a no-op, not
  an error.
- `terminated` is final: routes stop serving the same way `suspended` does,
  but no further status change is accepted and the service can never be
  resumed.

`PUT /api/v1/provisioning/service/{id}/suspend` (the FOSSBilling integration)
suspends through this same lifecycle, so both entry points behave
identically. For FOSSBilling suspend and `DELETE /api/v1/provisioning/service/{id}`,
send both original values as query parameters, e.g. `?client_id=12&external_ref=order-42`.
Missing or mismatched values return `404` for an in-scope service.

`POST /api/v1/provisioning/service` requires a nonblank `external_ref` of up to
128 characters. Keep it unique within the client and preserve case and spaces.
For an older subscription without a reference, verify the client and service
against billing records, then use the admin PATCH above to set `external_reference`
on that service before retrying hooks. Reprovisioning can create a duplicate.

**Response `200`**

```json
{ "id": 42, "updated": true }
```

**Errors**

| Code | Meaning |
|------|---------|
| 400 | Invalid `status` value |
| 401 | Auth required |
| 403 | Admin role required |
| 404 | Service not found |
| 409 | Service is terminated |
| 429 | Rate limit exceeded |
| 500 | Database error |

---

#### `POST /api/v1/services/{id}/ports`

Replace the allowed port range for a service.

**Auth:** Bearer token - admin only.

Existing routes that fall outside the new range must be deleted before calling this endpoint.

**Request body**

```json
{
  "allowed_port_start": 31000,
  "allowed_port_end": 31019
}
```

**Response `200`**

```json
{ "id": 42 }
```

**Errors**

| Code | Meaning |
|------|---------|
| 400 | Invalid port range |
| 401 | Auth required |
| 403 | Admin role required |
| 429 | Rate limit exceeded |
| 500 | Database error |

---

#### `GET /api/v1/services/{id}/routes`

List routes attached to a service.

**Auth:** Bearer token. Clients may only query their own services.

Use the `status` field to track SSL provisioning progress.

**Response `200`**

```json
{
  "routes": [
    {
      "id": 201,
      "domain": "app.example.com",
      "path_prefix": "/api",
      "upstream_port": 30005,
      "status": "active"
    }
  ]
}
```

`status` values: `active`, `pending_ssl`, `error`, `inactive`, `disabled`. A
service-level suspend or terminate flips a route to `disabled` instead of
deleting it - this endpoint keeps listing it.

**Errors**

| Code | Meaning |
|------|---------|
| 401 | Auth required |
| 403 | Not your service |
| 404 | Service not found |
| 429 | Rate limit exceeded |
| 500 | Database error |

---

### Routes

A route maps a domain (and optional path prefix) to a port on a service's backend. Caddy configuration is pushed asynchronously. SSL provisioning may take up to a few minutes after DNS propagates.

---

#### `GET /api/v1/routes`

List routes.

**Auth:** Bearer token. Admins see all in-scope routes; clients see only routes on services they own.

**Query parameters:** `service_id` (optional filter), `limit`, `cursor` - see [Pagination](#pagination).

**Response `200`**

```json
{
  "routes": [
    {
      "id": 201,
      "service_id": 42,
      "domain": "app.example.com",
      "path_prefix": "/api",
      "upstream_port": 30005,
      "ssl": true,
      "websocket": false,
      "force_https": true,
      "upstream_scheme": "http",
      "upstream_skip_tls_verify": false,
      "waf_enabled": false,
      "waf_blocking": false,
      "rate_limit_enabled": false,
      "status": "active",
      "caddy_node_id": 1,
      "created_at": "2026-01-15T08:30:00Z"
    }
  ],
  "next_cursor": "150"
}
```

`next_cursor` is present only when more rows exist.

**Errors**

| Code | Meaning |
|------|---------|
| 400 | Invalid `limit` or `cursor` |
| 401 | Auth required |
| 403 | Client or admin scope unresolved |
| 413 | Unpaginated result exceeds 5000 rows - retry with `?limit=` |
| 429 | Rate limit exceeded |
| 500 | Database error |

---

#### `POST /api/v1/routes`

Create a route.

**Auth:** Bearer token. Admins may create routes for services in their scope. Clients can only create routes for services they own. Reseller-scoped keys and clients of resellers need package grants for enabled features, including the default `ssl`. Missing grants return `403`.

**Request body**

| Field | Type | Required | Notes |
|-------|------|----------|-------|
| `service_id` | integer | yes | Service to attach the route to |
| `upstream_port` | integer | yes | Internal proxies require a free port within the service's allowed range. Disabled routes, including cloned drafts, reserve their ports. |
| `domain` | string | yes | Fully-qualified domain name |
| `path_prefix` | string | no | Optional sub-path routing (e.g. `/api`). Braces are rejected. Non-root prefixes that overlap `/hpg-portal` (case-insensitive) return `400`. |
| `ssl` | boolean | no | Default `true` - enables automatic HTTPS |
| `websocket` | boolean | no | Default `false` |
| `force_https` | boolean | no | Default `true` - redirect HTTP to HTTPS |
| `upstream_scheme` | string | no | `http` (default) or `https`; scheme used to reach the backend. External routes are always `https` |
| `upstream_skip_tls_verify` | boolean | no | Default `false`. Skip certificate verification on the backend hop ("Ignore invalid SSL on backend"); only takes effect with `upstream_scheme=https`. `true` needs a `super_admin` key (`403` otherwise) |
| `waf_enabled` / `waf_blocking` | boolean | no | Admin keys only. Per-route WAF; `waf_blocking=false` is detection only. `400` when the node's Caddy lacks the Coraza module |
| `rate_limit_enabled` | boolean | no | Admin keys only. `400` when the node's Caddy lacks the rate-limit module |
| `rate_limit_window` / `rate_limit_max_events` / `rate_limit_key` | string / integer / string | no | Defaults `1m` / `100` / `{http.request.remote.host}`. A nonempty window must be a positive Go duration. Invalid windows and rates above the plan's `rate_limit_rpm` return `400`. [Capped plans](ROUTES.md#12-tenant-placeholder-allow-list) use client IP at publish time for keys other than IP or global counters. |
| `upstream_url` | string | no | Admin keys only. External origin `https://host[:port][/path]` (no credentials, query or fragment). Replaces `upstream_port`; see [External and ephemeral routes](#external-and-ephemeral-routes) |
| `strip_path_prefix` | boolean | no | Default `false`. Strip `path_prefix` before proxying; the route then matches only `path_prefix` and `path_prefix/...`. Requires `path_prefix` |
| `ttl_seconds` | integer | no | `0` (default) = permanent. `1`-`86400`: the route is deleted automatically once it expires |

Admin keys can also set [load balancing and health checks](#route-load-balancing-and-health-checks).

```json
{
  "service_id": 42,
  "upstream_port": 30005,
  "domain": "app.example.com",
  "path_prefix": "/api",
  "ssl": true,
  "websocket": false,
  "force_https": true
}
```

**Response `201`**

```json
{ "id": 201 }
```

Caddy config is pushed in the background. Poll `GET /api/v1/services/{id}/routes` and watch `status` for SSL provisioning progress.

##### External and ephemeral routes

A short-lived proxy to a third-party HTTPS origin (e.g. a provider's
web console), served under your own domain:

```json
{
  "service_id": 7,
  "domain": "console.example.com",
  "path_prefix": "/console/3f9c...e1",
  "upstream_url": "https://kvm.provider.example/base",
  "strip_path_prefix": true,
  "websocket": true,
  "ssl": true,
  "force_https": true,
  "ttl_seconds": 900
}
```

- A request for `/console/3f9c...e1/vnc.html?x=1` reaches
  `https://kvm.provider.example/base/vnc.html?x=1`. The query string is kept.
- TLS to the origin is always verified; SNI and the `Host` header are the
  origin's host name. The inbound `Authorization` header is not forwarded.
- `websocket: true` passes upgrades through (noVNC / HTML5 KVM consoles). On
  external routes a live stream survives config reloads for up to 15 minutes
  (`stream_close_delay`), so pushing another route does not cut a session.
- The origin host must be on the external upstream allowlist
  (`Admin -> System -> External allowlist` or `EXTERNAL_UPSTREAM_ALLOWLIST`).
  An entry `*.zone` allows every subdomain of `zone`; a host matched only by
  a wildcard must resolve to public addresses (no loopback, RFC1918, CGNAT,
  link-local), and an IP literal must be listed exactly.
- The service's plan needs `external_proxy_enabled`, path routing and
  websocket; set `max_domains` to `0`, since each route counts.
- With `ttl_seconds`, the route stops being emitted the moment it expires and
  the leader deletes it within about 30 seconds. `DELETE /api/v1/routes/{id}`
  removes it earlier.

**Errors**

| Code | Meaning |
|------|---------|
| 400 | Invalid domain or port outside allowed range; invalid `upstream_url`; host not allowlisted, resolving to a non-public address, or naming control-plane infrastructure / a reserved port; invalid `strip_path_prefix` / `ttl_seconds`; path routing or websocket not in plan |
| 401 | Auth required |
| 403 | Service outside scope, missing feature or pool grant, reseller domain limit reached, client key with `upstream_url`, or external upstreams disabled by plan |
| 409 | Domain already mapped, no node available, or plan domain limit reached |
| 429 | Rate limit exceeded |
| 500 | Internal error |

---

#### `GET /api/v1/routes/{id}`

One route, with the same fields as an entry of `GET /api/v1/routes`, plus
`certificate`: the certificate the route's node actually serves. Owner
client or an admin in scope; other callers get 403. Both endpoints include
the [load-balancing and health-check settings](#route-load-balancing-and-health-checks)
that can be read back.

```json
{
  "id": 201,
  "domain": "app.example.com",
  "ssl": true,
  "status": "active",
  "certificate": {
    "id": "5f1c...9a0e",
    "status": "issued",
    "expires_at": "2027-03-01T02:00:00Z",
    "last_error": null
  }
}
```

`status: "active"` only means the configuration reached the node. Caddy
obtains the certificate on demand, at the first TLS handshake, so check
`certificate.status` to confirm issuance.

How the panel checks:

- It opens a TLS handshake to the route's primary node with SNI set to the
  domain. It connects only to nodes an admin approved, and only through the
  node addresses the panel stores: the `api_url` host, then the WireGuard
  IP, the public IP, the public hostname. Link-local and unspecified
  addresses are refused.
- It never connects to the public domain, so a CDN in front of the node
  does not hide the real certificate.
- For a route served by several nodes (fan-out, failover), only the
  primary node's certificate is reported.
- The first check can start issuance for a route nobody has visited yet.
- An issued route is checked again every 6 hours. A route without a valid
  certificate is checked again after 20 minutes, then 40, 80 and so on, up
  to every 6 hours.
- Checks run one at a time, at most 45 seconds per minute. A check that may
  start an ACME order is limited to one per minute, to stay inside the CA's
  order limits: a route without a valid certificate (newest route first), or
  a recheck that finds a different certificate or none. A recheck that finds
  the same certificate, or cannot reach the node, is free. A new route is
  normally checked within a minute or two; with a backlog of routes without
  certificates it can stay `pending` longer.

What the fields mean:

- `issued`: the node serves a certificate that covers the domain and is
  inside its validity period. It does not mean publicly trusted: the chain
  is not checked, so a certificate from Let's Encrypt staging, a custom or
  internal ACME CA, or a self-signed manual certificate also counts as
  `issued`.
- `pending`: not checked yet, or no valid certificate for less than 30
  minutes. This includes a node that serves a certificate for another name.
  It stays `pending` if the panel cannot reach the node on port 443: an
  unreachable node says nothing about the certificate, so it never turns
  `failed`.
- `failed`: no valid certificate for 30 minutes or more, or the node
  served an expired certificate, or one not valid yet. The `cert_failing`
  alert fires for these routes.
- `id`: the hex SHA-256 fingerprint of the leaf certificate (DER), as
  `openssl x509 -noout -fingerprint -sha256` prints it, but lowercase and
  without colons. `null` until a certificate has been seen.
- `expires_at`: the leaf's `notAfter`. After a failed check, `id` and
  `expires_at` still describe the last certificate seen.
- `last_error`: a generic reason when the last check found no valid
  certificate, otherwise `null`:
  - `node unreachable`
  - `handshake timeout`
  - `handshake failed`
  - `no certificate presented`
  - `certificate does not cover domain`
  - `certificate expired`
  - `certificate not yet valid`
  - `manual certificate expired`

  Admins see the detailed error, including the node address, on
  `/admin/certs`.
- After a domain change or a move to another node, the old result no longer
  counts: the route reads `pending` until the new node has been checked.
- A route with an attached manual certificate reports that certificate:
  `issued`, or `failed` once it has expired.
- `certificate` is `null` when `ssl` is false.

---

#### `PATCH /api/v1/routes/{id}`

Update a route.

**Auth:** Admin bearer token. Reseller-scoped edits that add or expand a feature require its package grant. Existing features may be retained or removed. Missing grants return `403`.

All fields are optional. Omit a field to leave it unchanged.
See [load balancing and health checks](#route-load-balancing-and-health-checks) for additional fields.

**Request body**

| Field | Type | Notes |
|-------|------|-------|
| `upstream_port` | integer | Internal proxies require a port within the service's allowed range. Another route on the service, including a disabled draft, cannot already hold the port. |
| `path_prefix` | string | Max 100 chars without braces. Requires the plan's path-routing feature. Non-root prefixes that overlap `/hpg-portal` (case-insensitive) return `400`. |
| `ssl_enabled` | boolean | Requires the plan's SSL feature; cannot be turned off while mTLS (`require_client_cert`) is set on the route |
| `websocket` | boolean | Requires the plan's websocket feature |
| `force_https` | boolean | |
| `upstream_scheme` | string | `http` or `https`; omitted = unchanged |
| `upstream_skip_tls_verify` | boolean | Skip backend certificate verification; omitted = unchanged. Enabling needs a `super_admin` key, disabling any admin key; sending back `true` on a route that already has it is allowed |
| `waf_enabled` / `waf_blocking` | boolean | WAF on/off and blocking vs detection; `400` when the node lacks the Coraza module |
| `rate_limit_enabled` | boolean | `400` when the node lacks the rate-limit module |
| `rate_limit_window` / `rate_limit_max_events` / `rate_limit_key` | string / integer / string | Positive Go duration (empty resets to `1m`), 1-1000000, Caddy placeholder. Invalid windows and rates above the plan's `rate_limit_rpm` return `400`. [Capped plans](ROUTES.md#12-tenant-placeholder-allow-list) use client IP at publish time for keys other than IP or global counters. |

```json
{ "upstream_port": 30006 }
```

The full resulting route state is validated against the service's plan and
port allocation - the same checks `POST /api/v1/routes` applies, so an update
can no longer move a route somewhere create would have refused. A request
that changes nothing on an existing, authorized route succeeds without
pushing a resync.

**Response `200`**

```json
{ "id": 201, "updated": true, "resync_required": true }
```

`resync_required: false` (with `updated: false`) means the patch was a no-op.

**Errors**

| Code | Meaning |
|------|---------|
| 400 | Invalid JSON; `upstream_port` out of range or already in use; `path_prefix` too long; the new state isn't permitted by the plan (path routing, SSL, websocket); or `ssl_enabled` turned off while mTLS requires it |
| 401 | Auth required |
| 403 | Not your route |
| 404 | Route not found |
| 429 | Rate limit exceeded |
| 500 | Internal error |

---

#### Route load balancing and health checks

Admin keys can send these optional fields on create and patch. Values follow
the web editor's normalization rules. The numeric ranges below are clamped.
An invalid health path or a missing header name or query key for the selected
policy returns `400`. The cookie secret is write-only and encrypted at rest.

| Field | Type | Default and behavior |
|-------|------|----------------------|
| `lb_policy` | string | Empty or unknown values use the Caddy default. Supported values are `round_robin`, `least_conn`, `ip_hash`, `uri_hash`, `header`, `cookie`, `random`, `random_choose`, `client_ip_hash`, `query`, `first` and `weighted_round_robin`. Weighted falls back to `round_robin` when unavailable. |
| `lb_header_field` | string | Header name for `header` or query key for `query`. Required for those policies. |
| `lb_cookie_name` | string | Cookie name for the `cookie` policy. Empty uses the Caddy default. |
| `lb_cookie_secret` | string | Cookie signing secret. Send an empty string to clear it. |
| `lb_try_duration_ms` | integer | Retry budget. Defaults to 5000 ms, clamped to 100–300000. |
| `lb_try_interval_ms` | integer | Retry interval. Defaults to 250 ms, clamped to 0–60000. Zero disables the delay. |
| `health_uri` | string | Active health-check path. A leading slash is added if needed. Empty disables active checks. |
| `health_interval` | integer | Active check interval. Defaults to 10 seconds, clamped to 1–300. |
| `health_timeout` | integer | Active check timeout. Defaults to 5 seconds, clamped to 1–60. |
| `health_expect_status` | integer | Expected HTTP status. Values outside 100–599 use the Caddy default. |
| `health_fails` | integer | Consecutive active failures. Defaults to 3, clamped to 1–10. |
| `health_passive` | boolean | Enable passive checks. Defaults to false. |
| `health_fail_dur` | integer | Passive failure window. Defaults to 30 seconds, clamped to 1–600. |
| `health_max_fails` | integer | Passive failure threshold. Defaults to 3, clamped to 1–10. |

---

#### `GET /api/v1/routes/{id}/access-logs`

Recent access-log entries of a route, newest first. `?limit=` (default 100, max 500).
Same tenant boundary as `GET /api/v1/routes/{id}`. New entries exclude the panel host.
Access logs and WAF events omit query strings under `/auth/` and `/api/wg/`.

```json
{ "access_logs": [ { "id": 1, "ts": "2026-01-15T08:30:00Z", "method": "GET", "uri": "/", "status": 200, "latency_ms": 12, "remote_ip": "203.0.113.5", "user_agent": "curl/8" } ] }
```

#### `GET /api/v1/routes/{id}/waf-events`

WAF events of a route, newest first. Same tenant boundary as `GET /api/v1/routes/{id}`.
Each reporting node retains its last 10,000 inserts for the route. Future event
times are capped at ingestion time.

Query: `limit` (1-500, default 50), `offset`, `severity`, `action` (`blocked`/`detected`),
`rule_id` (substring), `remote_ip`, `from` / `to` (RFC 3339 or `YYYY-MM-DD`, inclusive).
`total` counts every match, ignoring `limit`/`offset`. `suppressed` is `true` when an
active suppression (route or global) covers the event's rule.

```json
{
  "waf_events": [
    { "id": 812, "route_id": 201, "ts": "2026-11-08T15:02:11Z", "severity": "critical", "rule_id": "942100",
      "action": "blocked", "remote_ip": "203.0.113.5", "host": "app.example.com", "uri": "/search?q=1",
      "message": "SQL Injection Attack Detected", "suppressed": false, "acknowledged": false }
  ],
  "total": 1, "limit": 50, "offset": 0
}
```

#### `GET /api/v1/routes/{id}/waf-suppressions`

Active (unexpired) suppressions scoped to this route. Global suppressions are not listed.

```json
{ "waf_suppressions": [ { "id": 14, "route_id": 201, "rule_id": "942100", "reason": "false positive on search", "created_at": "2026-11-08T15:10:00Z", "expires_at": null } ] }
```

#### `POST /api/v1/routes/{id}/waf-suppressions`

Stop a WAF rule from firing on this route. **Admin keys only**; the key's scope must cover the route.
The node config is re-pushed automatically.

| Field | Type | Required | Notes |
|-------|------|----------|-------|
| `rule_id` | string | yes | Decimal ID from 1 to 999999999 without leading zeros or an inclusive range in ascending order, e.g. `942100-942199` |
| `reason` | string | no | Max 255 chars |
| `expires_at` | string | no | RFC 3339 or `YYYY-MM-DD` (end of that day); omitted = permanent |

Response `201` is the created suppression. `400` invalid input, `403` client key or route
outside scope, `404` route not found.

#### `DELETE /api/v1/routes/{id}/waf-suppressions/{sid}`

Delete a suppression so the WAF applies the rule to this route again. **Admin keys only.**
Only suppressions scoped to this route can be removed; a global suppression returns `404`.

```json
{ "id": 14, "route_id": 201, "deleted": true }
```

#### `DELETE /api/v1/routes/{id}`

Delete a route.

**Auth:** Bearer token. Clients may only delete routes on services they own.

Caddy config is updated asynchronously.

**Response `200`**

```json
{ "id": 201, "deleted": true }
```

**Errors**

| Code | Meaning |
|------|---------|
| 401 | Auth required |
| 403 | Not your route |
| 429 | Rate limit exceeded |
| 500 | Internal error |

---

#### `POST /api/v1/routes/{id}/verify-dns`

Queue a DNS verification check.

**Auth:** Bearer token. Clients may only verify routes on services they own.

Caddy issues a TLS certificate once DNS resolves to the node's IP. This call enqueues a background job.

**Response `200`**

```json
{ "id": 201, "queued": true }
```

**Errors**

| Code | Meaning |
|------|---------|
| 401 | Auth required |
| 403 | Not your route |
| 429 | Rate limit exceeded |
| 500 | Internal error |

---

#### `POST /api/v1/routes/{id}/retry-ssl`

Retry SSL certificate provisioning.

**Auth:** Bearer token. Clients may only retry routes on services they own.

Alias of `verify-dns`. Triggers a fresh DNS check and certificate retry on Caddy.

**Response `200`**

```json
{ "id": 201, "queued": true }
```

**Errors** - same as `verify-dns`.

---

### Nodes

Caddy nodes are the reverse-proxy servers that serve customer routes.

---

#### `GET /api/v1/nodes`

List all Caddy nodes, ordered by priority descending.

**Auth:** Bearer token - admin only.

**Response `200`**

```json
{
  "nodes": [
    {
      "id": 1,
      "name": "ams-node-01",
      "api_url": "http://10.8.0.2:2019",
      "public_hostname": "ams01.proxy.example.com",
      "public_ip": "185.10.20.30",
      "node_group_id": 1,
      "max_routes": 500,
      "current_routes": 127,
      "enabled": true,
      "health": "healthy"
    }
  ]
}
```

`health` values: `healthy`, `degraded`, `unknown`.

**Errors**

| Code | Meaning |
|------|---------|
| 401 | Auth required |
| 403 | Admin role required |
| 429 | Rate limit exceeded |
| 500 | Database error |

---

#### `POST /api/v1/nodes`

Register a Caddy node manually.

**Auth:** Bearer token - admin only.

Alternative to the automatic node-join flow. The node starts approved with `health: unknown`, and enabled (eligible for route placement immediately) unless `is_enabled` is `false`.

**Request body**

| Field | Type | Required | Notes |
|-------|------|----------|-------|
| `name` | string | yes | Unique node label |
| `api_url` | string | yes | Internal Caddy Admin API URL (e.g. `http://10.8.0.2:2019`) |
| `public_hostname` | string | no | Public DNS hostname |
| `public_ip` | string (IPv4) | no | Public IP address |
| `node_group_id` | integer | yes | Node group this node belongs to |
| `max_routes` | integer | yes | Maximum number of routes this node can serve |
| `priority` | integer | no | Higher value = preferred for new route placement (default `0`) |
| `is_enabled` | boolean | no | Default `true`. `false` registers the node disabled, so placement never selects it until it is enabled |

```json
{
  "name": "ams-node-01",
  "api_url": "http://10.8.0.2:2019",
  "public_hostname": "ams01.proxy.example.com",
  "public_ip": "185.10.20.30",
  "node_group_id": 1,
  "max_routes": 500,
  "priority": 10
}
```

**Response `201`**

```json
{ "id": 1, "is_enabled": true }
```

**Errors**

| Code | Meaning |
|------|---------|
| 400 | Missing required fields |
| 401 | Auth required |
| 403 | Admin role required |
| 429 | Rate limit exceeded |
| 500 | Database error |

---

#### `POST /api/v1/nodes/{id}/resync`

Rebuild and push the full Caddy route config from the database to a node.

**Auth:** Bearer token - admin only.

Use after manual DB edits or to recover from config drift. The operation is synchronous with a 15-second timeout.

**Response `200`**

```json
{ "id": 1, "resynced": true }
```

**Errors**

| Code | Meaning |
|------|---------|
| 401 | Auth required |
| 403 | Admin role required |
| 429 | Rate limit exceeded |
| 500 | Resync failed (message includes reason) |

---

#### `POST /api/v1/nodes/join`

Register a Caddy node via one-shot join token.

**Auth:** The `hpg_join_` token in the request body is the credential. No Bearer API key is needed. Rate-limited per IP.

This endpoint is called by the node bootstrap script (`/install/node.sh`). Do not call it manually unless you are building a custom provisioning tool.

**Request body**

```json
{
  "token": "hpg_join_xxxxxxxxxxxxxxxxxxxxxxxx",
  "public_hostname": "ams01.proxy.example.com",
  "public_ip": "185.10.20.30"
}
```

Both address fields are optional. `public_ip` must be an IPv4 or IPv6
address that is not unspecified, loopback, link-local or multicast.
`public_hostname` must be a DNS hostname (letters, digits, hyphens and dots,
at most 253 characters); when empty, the node name is used. A rejected value
does not use up the token.

**Response `200`**

```json
{
  "node_id": 1,
  "node_name": "ams-node-01",
  "fingerprint": "sha256:...",
  "wireguard": { }
}
```

**Errors**

| Code | Meaning |
|------|---------|
| 400 | Empty body, invalid JSON, or an invalid `public_ip` / `public_hostname` |
| 401 | Token invalid, already used, or malformed |
| 429 | Rate limit exceeded |

---

### Resellers

A reseller is a white-label tenant that owns a set of clients (and optionally its own plans + branding). Reseller management needs a **super_admin or api key**, same as the panel; any other key, including a plain admin or reseller-admin, gets `403 super_admin role required`. A reseller-admin manages its own tenants through the scoped `/clients`, `/services`, and `/routes` endpoints instead.

---

#### `GET /api/v1/resellers`

List all resellers.

**Auth:** Bearer token - platform-admin only.

**Response `200`**

```json
{
  "resellers": [
    {
      "id": 3,
      "name": "Acme Hosting",
      "slug": "acme-hosting",
      "status": "active",
      "brand_name": "Acme Cloud",
      "support_email": "support@acme.example",
      "reseller_plan_id": 2,
      "overselling_allowed": false,
      "can_create_plans": true,
      "owner_user_id": 41
    }
  ]
}
```

**Errors**

| Code | Meaning |
|------|---------|
| 401 | Auth required |
| 403 | Admin role required, or caller is not a global-scope admin (reseller-admin key) |
| 429 | Rate limit exceeded |
| 500 | Database error |

---

#### `GET /api/v1/resellers/{id}`

Get a single reseller, including current package usage.

**Auth:** Bearer token - platform-admin only.

**Response `200`**

```json
{
  "id": 3,
  "name": "Acme Hosting",
  "slug": "acme-hosting",
  "status": "active",
  "brand_name": "Acme Cloud",
  "support_email": "support@acme.example",
  "reseller_plan_id": 2,
  "overselling_allowed": false,
  "can_create_plans": true,
  "owner_user_id": 41,
  "usage": {
    "Clients": 4,
    "MaxClients": 10,
    "Services": 6,
    "MaxServices": 25,
    "Domains": 18,
    "MaxDomains": 50,
    "Overselling": false,
    "Limited": true
  }
}
```

`usage.Limited` is `false` when the reseller has no package subscribed (unlimited); the `Max*` fields are then `0` and not enforced.

**Errors**

| Code | Meaning |
|------|---------|
| 401 | Auth required |
| 403 | Admin role required, or caller is not a global-scope admin |
| 404 | Reseller not found |
| 429 | Rate limit exceeded |
| 500 | Database error |

---

#### `POST /api/v1/resellers`

Create a reseller and its owner login in one atomic operation.

**Auth:** Bearer token - platform-admin only.

**Request body**

| Field | Type | Required | Notes |
|-------|------|----------|-------|
| `name` | string | yes | Display name |
| `slug` | string | yes | Lowercase alphanumeric/dashes; unique |
| `owner_email` | string | yes | Login for the reseller-admin owner account |
| `owner_password` | string | yes | >= 12 characters, not a common password |
| `brand_name` | string | no | White-label brand name |
| `support_email` | string | no | Support contact shown to the reseller's own clients |
| `status` | string | no | `active` (default) or `suspended` |
| `reseller_plan_id` | int | no | Initial package; `0` = none, omitted = "Unlimited" |
| `overselling_allowed` | bool | no | Default `false` |
| `can_create_plans` | bool | no | Default `false` |

```json
{
  "name": "Acme Hosting",
  "slug": "acme-hosting",
  "owner_email": "owner@acme.example",
  "owner_password": "correct-horse-battery-staple",
  "brand_name": "Acme Cloud",
  "support_email": "support@acme.example"
}
```

The owner account is created with `role=reseller` and `users.reseller_id` set to the new reseller, and is subscribed to the default "Unlimited" package unless `reseller_plan_id` is given. Status and policy are applied in the same transaction.

**Response `201`**

```json
{ "id": 3, "owner_user_id": 41 }
```

**Errors**

| Code | Meaning |
|------|---------|
| 400 | Missing/invalid `name`, `slug`, `owner_email`, or `owner_password` too short or too common |
| 401 | Auth required |
| 403 | Admin role required, or caller is not a global-scope admin |
| 409 | `slug` or `owner_email` already exists |
| 429 | Rate limit exceeded |
| 500 | Hash or database error |

---

#### `PATCH /api/v1/resellers/{id}`

Update a reseller's identity, branding, status, and package policy.

**Auth:** Bearer token - platform-admin only.

All fields are optional; omit to leave unchanged.

**Request body**

| Field | Type | Notes |
|-------|------|-------|
| `name` | string | |
| `status` | string | `active` or `suspended` |
| `brand_name` | string | |
| `support_email` | string | |
| `reseller_plan_id` | integer | Subscribed package (see Reseller plans below) |
| `overselling_allowed` | boolean | Policy flag |
| `can_create_plans` | boolean | Policy flag |

```json
{ "status": "suspended" }
```

Setting `status: "suspended"` revokes every active session for that reseller's users (fail-closed - a reseller-admin cannot keep working through an already-open session).

**Response `200`** - same shape as `GET /api/v1/resellers/{id}` (without `usage`).

**Errors**

| Code | Meaning |
|------|---------|
| 400 | Invalid JSON, or `status` not `active`/`suspended` |
| 401 | Auth required |
| 403 | Admin role required, or caller is not a global-scope admin |
| 404 | Reseller not found |
| 429 | Rate limit exceeded |
| 500 | Database error |

---

#### `DELETE /api/v1/resellers/{id}`

Delete a reseller.

**Auth:** Bearer token - platform-admin only.

Owned clients, plans, and users have `reseller_id` reset to `NULL` (they become platform-direct) - deleting a reseller never cascades a delete of customer data. Sessions of the freed users are revoked.

**Response `200`**

```json
{ "id": 3, "deleted": true }
```

**Errors**

| Code | Meaning |
|------|---------|
| 401 | Auth required |
| 403 | Admin role required, or caller is not a global-scope admin |
| 404 | Reseller not found |
| 429 | Rate limit exceeded |
| 500 | Database error |

---

### Reseller plans

A reseller plan (package) is the aggregate quota + resource grant tier a reseller subscribes to - analogous to a Plesk "reseller plan" or WHM "account limits". It is distinct from a `Plan` (`plans` table), which is the quota a client's *service* uses; a reseller plan caps the reseller's totals across all of its clients/services/domains and grants which node pools and route features the reseller may use when authoring its own plans.

---

#### `GET /api/v1/reseller-plans`

List all reseller packages.

**Auth:** Bearer token - platform-admin only.

**Response `200`**

```json
{
  "reseller_plans": [
    {
      "id": 2,
      "name": "Growth",
      "max_clients": 10,
      "max_services_total": 25,
      "max_domains_total": 50,
      "rate_limit_rpm_cap": 600,
      "node_group_ids": [1, 2],
      "features": ["ssl", "wildcard", "websocket"]
    }
  ]
}
```

`0` on any `max_*`/`rate_limit_rpm_cap` field means unlimited/uncapped.

**Errors**

| Code | Meaning |
|------|---------|
| 401 | Auth required |
| 403 | Admin role required, or caller is not a global-scope admin |
| 429 | Rate limit exceeded |
| 500 | Database error |

---

#### `POST /api/v1/reseller-plans`

Create a reseller package.

**Auth:** Bearer token - platform-admin only.

**Request body**

| Field | Type | Required | Notes |
|-------|------|----------|-------|
| `name` | string | yes | Unique package name |
| `max_clients` | integer | no | `0` = unlimited |
| `max_services_total` | integer | no | `0` = unlimited |
| `max_domains_total` | integer | no | `0` = unlimited |
| `rate_limit_rpm_cap` | integer | no | `0` = uncapped |
| `node_group_ids` | array of integer | no | Node pools this package may place services on |
| `features` | array of string | no | Grantable set: `ssl`, `wildcard`, `websocket`, `path`, `external`, `waf`, `geo`, `l4`, `cache`, `rate_limit`, `dns01`, `weighted_lb`, `egress` |

```json
{
  "name": "Growth",
  "max_clients": 10,
  "max_services_total": 25,
  "max_domains_total": 50,
  "rate_limit_rpm_cap": 600,
  "node_group_ids": [1, 2],
  "features": ["ssl", "wildcard", "websocket"]
}
```

**Response `201`**

```json
{ "id": 2 }
```

**Errors**

| Code | Meaning |
|------|---------|
| 400 | `name` missing |
| 401 | Auth required |
| 403 | Admin role required, or caller is not a global-scope admin |
| 409 | Package name already exists |
| 429 | Rate limit exceeded |
| 500 | Database error |

---

#### `PATCH /api/v1/reseller-plans/{id}`

Replace a reseller package's limits and grant sets.

**Auth:** Bearer token - platform-admin only.

This is a full replace, not a partial patch: `node_group_ids` and `features` are wholesale-replaced with the arrays supplied, so omitting them clears the grant. Request body is the same shape as create.

**Response `200`**

```json
{ "id": 2, "updated": true }
```

**Errors**

| Code | Meaning |
|------|---------|
| 400 | `name` missing |
| 401 | Auth required |
| 403 | Admin role required, or caller is not a global-scope admin |
| 409 | Package name already exists |
| 429 | Rate limit exceeded |
| 500 | Database error |

---

#### `DELETE /api/v1/reseller-plans/{id}`

Delete a reseller package.

**Auth:** Bearer token - platform-admin only.

**Response `200`**

```json
{ "id": 2, "deleted": true }
```

**Errors**

| Code | Meaning |
|------|---------|
| 401 | Auth required |
| 403 | Admin role required, or caller is not a global-scope admin |
| 404 | Package not found |
| 409 | Package still in use - reassign resellers to a different package first |
| 429 | Rate limit exceeded |
| 500 | Database error |

---

### Reseller quota errors

Client, service and route creation enforce the target reseller's package quotas, including for platform keys. Exceeding a quota returns `403`. For example, a route that would exceed the aggregate domain limit returns the following response.

```json
{ "error": "reseller quota: domain limit reached" }
```

Every new route counts against the reseller's actual domain total. With `overselling_allowed` off, service creation also checks the sum of allocated plan capacities. Internal `npm` plans consume only actual domains. Platform-direct clients and resellers without a package have no aggregate quotas. Scoped writes still need grants for new placements and features.

---

## WireGuard Tunnel Endpoints

These endpoints serve customer-side WireGuard tunnel setup. They are **not** under `/api/v1` and use a different authentication scheme.

Authentication is via a single-shot **192-hex-char bootstrap token** sent as `Authorization: Bearer <token>`. It is never accepted from a query string: URLs end up in access logs, shell history and process listings. Tokens expire after one hour or the first successful configuration download. All endpoints are rate-limited to 10 requests per minute per source IP.

---

#### `GET /api/wg/bootstrap`

Download the WireGuard `.conf` file for a customer tunnel.

The token is consumed on the first successful download. Subsequent calls with the same token return `403`. If a primary or HA endpoint is invalid, the panel returns `500`. Correct the endpoint and retry with the same token before it expires. `POST` with a form field `token` is accepted too (the panel's .conf download button).

**Response `200`** - `text/plain` WireGuard configuration file

```
[Interface]
PrivateKey = ...
Address = 100.96.5.42/32

[Peer]
PublicKey = ...
Endpoint = ams01.proxy.example.com:51820
```

Response header: `Content-Disposition: attachment; filename="hostyt-tunnel-<id>.conf"`

**Errors**

| Code | Meaning |
|------|---------|
| 403 | Token invalid, expired, or already consumed |
| 429 | Rate limit exceeded |
| 500 | Internal error |

---

#### `GET /api/wg/install.sh`

Download the bash installer script.

Without a token this returns a small stub that asks for the bootstrap token on
the terminal (or reads `--token-file FILE`) and fetches this endpoint again with
it as a bearer header, so the token never appears in a URL, `argv` or shell
history. With the header it returns the installer, which installs
`wireguard-tools`, fetches `/api/wg/bootstrap`, and creates a systemd unit.

```bash
# Install - paste the token from the panel when prompted
curl -fsSL https://your-panel.example.com/api/wg/install.sh | sudo bash

# Unattended: token in a root-only file
curl -fsSL https://your-panel.example.com/api/wg/install.sh | sudo bash -s -- --token-file /root/wg-token

# Remove (no token needed)
curl -fsSL https://your-panel.example.com/api/wg/install.sh | sudo bash -s -- remove
```

The bootstrap token is consumed when the installer calls `/api/wg/bootstrap`. Running it a second time is safe - it detects the existing config and validates/repairs the tunnel instead of re-downloading.

**Response `200`** - `text/x-shellscript`

**Errors**

| Code | Meaning |
|------|---------|
| 400 | Missing or malformed token (must be exactly 192 chars) |
| 429 | Rate limit exceeded |
| 503 | Panel URL not configured or tunnel transport not ready |

---

#### `GET /api/wg/status`

Poll whether the customer WireGuard peer has established a handshake.

**Response `200`**

```json
{
  "status": "active",
  "last_handshake": "2026-06-24T10:00:00Z"
}
```

`status` values: `pending`, `active`.  
`last_handshake` is `null` when no handshake has occurred.

**Errors**

| Code | Meaning |
|------|---------|
| 400 | Missing or malformed token |
| 404 | Unknown token |
| 429 | Rate limit exceeded |

---

## Node Agent Endpoints

These endpoints are called by `hpg-node-agent` on each Caddy node. They are **not** under `/api/v1`.

**Authentication:** `Authorization: Bearer <agent_token>` (header only; query-string tokens are rejected).

The agent token is the per-node token stored as a SHA-256 hash in `caddy_nodes.agent_token_hash`. It is issued during node join or rotated via `Admin → Nodes → Rotate`.

---

#### `GET /api/node/wg/peers`

Pull the list of WireGuard peers this node should configure.

The agent normally polls every 30 seconds. By default it suspends local
peers and skips the pull while tunnel firewall isolation is unverified.
The panel retains the desired peer list.

**Response `200`**

```json
{
  "psk_managed": true,
  "peers": [
    {
      "pubkey": "abc123...==",
      "allowed_ip": "100.96.5.42/32",
      "status": "active"
    }
  ]
}
```

`status` values: `active`, `pending`, `revoked`.

Agents send `X-HPG-Agent-PSK: 1` to declare that they apply `preshared_key`;
the panel records that capability before building the answer (`500` if it
cannot) and echoes `psk_managed: true`, which tells the agent this is the
complete key set and a peer listed without one has really lost it. Omitted
for agents that do not declare the header - see
[POST_QUANTUM.md](POST_QUANTUM.md#the-pull-negotiates-capability-409-conflict).

**Errors**

| Code | Meaning |
|------|---------|
| 401 | Missing token |
| 403 | Invalid token |
| 503 | Database not ready |

---

#### `POST /api/node/wg/stats`

Report WireGuard peer stats parsed from `wg show <iface> dump`.

The panel ignores keys outside the reporting node's peer list and counts each
key once per report. If the panel cannot load the full peer list and counters,
it returns `503` so the agent can retry.

Supersedes `/api/node/wg/handshakes`. The panel stores reset-safe byte deltas and updates `wstunnel_healthy`, triggering a Caddy route resync on any health transition.

**Request body**

```json
{
  "stats": [
    {
      "pubkey": "abc123...==",
      "last_handshake": 1719216000,
      "rx_bytes": 1048576,
      "tx_bytes": 524288,
      "endpoint": "203.0.113.5:51820"
    }
  ],
  "node": {
    "ip_forward_enabled": true,
    "forward_policy_drop_detected": false,
    "docker_rules_installed": true,
    "firewall_backend": "nftables",
    "mtu": 1420,
    "listen_port": "51821",
    "last_setup_error": "",
    "wstunnel_healthy": true
  }
}
```

The `node` object is optional - older agents that omit it leave diagnostic fields as `NULL` in the database rather than overwriting with false negatives.

**Response `204 No Content`**

**Errors**

| Code | Meaning |
|------|---------|
| 400 | Malformed body |
| 401 | Missing token |
| 403 | Invalid token |
| 503 | Database not ready |

---

#### `POST /api/node/wg/handshakes` (legacy)

Report WireGuard handshake timestamps.

Superseded by `/api/node/wg/stats`. Kept live for rolling agent upgrades.

**Request body** (JSON or form-encoded)

```json
{
  "reports": [
    {
      "pubkey": "abc123...==",
      "last_handshake": "2026-06-24T10:00:00Z"
    }
  ]
}
```

**Response `204 No Content`**

**Errors**

| Code | Meaning |
|------|---------|
| 400 | Empty or malformed `reports` |
| 401 | Missing token |
| 403 | Invalid token |

---

## Async Operations

Caddy configuration changes (route create, route delete, node resync) are pushed to each node in a background goroutine. The API call returns as soon as the database row is committed.

SSL certificate provisioning is also asynchronous. After creating a route:

1. Point the domain's DNS A/AAAA record to the node's public IP.
2. Call `POST /api/v1/routes/{id}/verify-dns` to trigger a DNS check.
3. Poll `GET /api/v1/routes/{id}` until `certificate.status` is `issued`
   (or `failed`, with the reason in `certificate.last_error`). Route
   `status: active` only means the configuration reached the node; Caddy
   obtains the certificate at the first TLS handshake.

---

## Interactive API Docs

The panel ships a built-in Swagger UI at `/api-docs` (no login required when enabled by the operator). The OpenAPI 3.1 spec is available at `/api-docs/openapi.json`.
