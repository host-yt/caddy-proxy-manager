# Terraform Provider - Resource Reference

The Terraform provider lives in-repo at [`../terraform-provider-hpg/`](../terraform-provider-hpg/)
as a nested Go module (its own `go.mod`, built independently). It is a thin
client over the [REST API v1](API.md). To publish on the Terraform Registry,
split that directory into a standalone `terraform-provider-hpg` repo and tag
releases - the code is unchanged, only the repo layout.

This document is the contract the provider implements: resource/attribute
mapping, auth, and import semantics. The machine-readable source of truth is the
OpenAPI spec served at:

```
GET /api-docs/openapi.json
```

Implemented resources: `hpg_node_pool`, `hpg_node`, `hpg_plan`, `hpg_client`,
`hpg_service`, `hpg_route`, `hpg_reseller`, `hpg_reseller_plan`, `hpg_waf_suppression`. Ships with a GoReleaser config + release workflow so
publishing is just a repo-split + tag (see the provider README).

## Provider configuration

```hcl
provider "hpg" {
  endpoint = "https://panel.example.com" # base URL, no trailing /api/v1
  api_key  = var.hpg_api_key             # HPG_API_KEY env var also honoured
}
```

The endpoint must be `https://` (plain `http://` is accepted only for `localhost`/loopback, so the API key never crosses the network in cleartext) and must not carry credentials, a query, a fragment or the `/api/v1` suffix.

The key's reach follows [API key scope](API.md#key-scope-multi-tenant): a
platform-admin key manages global infrastructure; a reseller-admin key is
transparently scoped to its own clients/plans and cannot manage nodes.

## Resource mapping

Every resource maps 1:1 to an API v1 collection. `id` is the numeric primary key
returned by the API and is used verbatim for `terraform import`.

| Resource | Create | Read | Update | Delete | Notes |
|----------|--------|------|--------|--------|-------|
| `hpg_node_pool` | `POST /node-pools` | `GET /node-pools/{id}` | `PATCH /node-pools/{id}` | `DELETE /node-pools/{id}` | platform-admin key only |
| `hpg_node` | `POST /nodes` | `GET /nodes/{id}` | `PATCH /nodes/{id}` | `DELETE /nodes/{id}` | platform-admin key only; `node_group_id` -> `hpg_node_pool.id` |
| `hpg_plan` | `POST /plans` | `GET /plans/{id}` | `PATCH /plans/{id}` | `DELETE /plans/{id}` | platform-admin key only (reseller-admins manage plans via the panel, not the API) |
| `hpg_client` | `POST /clients` | `GET /clients/{id}` | `PATCH /clients/{id}` | `DELETE /clients/{id}` | reseller keys stamp `reseller_id` on create and may delete only their own clients |
| `hpg_service` | `POST /services` | `GET /services/{id}` | `PATCH /services/{id}` + `POST /services/{id}/ports` | `DELETE /services/{id}` | `client_id`/`name`/`backend_ip`/`plan_id` force-replace; ports patched via the dedicated endpoint; must be in key scope |
| `hpg_route` | `POST /routes` | `GET /routes/{id}` | `PATCH /routes/{id}` | `DELETE /routes/{id}` | `service_id` -> `hpg_service.id`; SSL is async |
| `hpg_waf_suppression` | `POST /routes/{id}/waf-suppressions` | `GET /routes/{id}/waf-suppressions` (list, filtered by id) | none (all attributes force replace) | `DELETE /routes/{id}/waf-suppressions/{sid}` | admin key whose scope covers the route; route-scoped only (global suppressions stay in the panel) |
| `hpg_reseller` | `POST /resellers` | `GET /resellers/{id}` | `PATCH /resellers/{id}` | `DELETE /resellers/{id}` | platform-admin key only (a reseller-admin key is denied); not yet implemented in the Go provider code, API surface documented above |
| `hpg_reseller_plan` | `POST /reseller-plans` | `GET /reseller-plans` (list only, no single-resource GET; provider reads via list + filter by id) | `PATCH /reseller-plans/{id}` | `DELETE /reseller-plans/{id}` | platform-admin key only; update is a full replace of `node_group_ids`/`features`; not yet implemented in the Go provider code |

<!-- coderabbit-ai-generated:v1 -->

<!-- coderabbit-ai-generated-section:v1:168381522e81beb2a8b8e309ca90e5954aa2984bd8b0a8ade1b4b5634a1ca5b8 -->

Creating or replacing an `hpg_node` with `is_enabled = false` requires a panel that supports `POST /nodes/disabled`. Upgrade the panel before applying those changes.

### Attribute reference (abridged)

<!-- /coderabbit-ai-generated:v1 -->

See the OpenAPI schema for the exhaustive list; these are the required/notable
attributes a provider must expose.

- **hpg_node_pool**: `name` (required), `mode` (`single`|`active_active`|`failover`).
- **hpg_node**: `name`, `api_url`, `node_group_id`, `max_routes` (required); `public_hostname`, `public_ip`, `priority`; only `name` + `is_enabled` are mutable in place, the rest force-replace; `current_routes` + `health_status` are computed. Backend/URL is SSRF-screened server-side.
- **hpg_plan**: `name`, `max_domains`, `max_ports`, `node_group_id` (required); `kind` (`restricted` default | `npm`); feature flags `ssl_enabled`, `path_routing_enabled`, `wildcard_enabled`, `websocket_enabled`, `external_proxy_enabled`, `allow_egress_ip`; `rate_limit_rpm`, `wg_key_rotation_days` (0 = unset).
- **hpg_client**: `email`, `name` (required); `password_wo` (>= 12 chars, write-only, Terraform >= 1.11) is sent once at create and never stored in plan or state - a later change is ignored, rotate in-panel, and it may be removed from config after the first apply. The legacy `password` attribute still works but is deprecated: its value stays in config and state in cleartext. `external_ref` for idempotent external mapping; `user_id` is computed.
- **hpg_service**: `client_id`, `name`, `backend_ip`, `allowed_port_start`, `allowed_port_end`, `plan_id` (required); `external_reference`. `client_id`/`name`/`backend_ip`/`plan_id` force replacement when changed; `status` is computed.
- **hpg_route**: `service_id`, `upstream_port`, `domain` (required; `service_id`/`domain` force-replace); `path_prefix`, `ssl`, `websocket`, `force_https`. Note the create/read payload uses `ssl` while update uses `ssl_enabled` for the same field. `upstream_scheme` (`http` default | `https`) and `upstream_skip_tls_verify` (default `false`; skips backend certificate verification, only with `https`; enabling it needs a `super_admin` key, disabling any admin key). `status` and `caddy_node_id` are computed; SSL provisioning is asynchronous (poll `status`).
- **hpg_waf_suppression**: `route_id`, `rule_id` (required; a number or `lo-hi` range); `reason`, `expires_at` (RFC 3339 or `YYYY-MM-DD`, end of that day UTC; omit for permanent). No in-place update: any change replaces it. `created_at` is computed. The API lists only active suppressions, so an expired one leaves state and is recreated on the next apply - move `expires_at` or drop the resource.
- **hpg_reseller**: `name`, `slug` (required, lowercase alphanumeric/dashes, unique), `owner_email` (required); `owner_password_wo` (>= 12 chars, write-only, Terraform >= 1.11) is sent once at create to provision the owner login and never stored in plan or state - a later change is ignored, rotate in-panel, and it may be removed from config after the first apply. The legacy `owner_password` still works but is deprecated: its value stays in config and state in cleartext. Exactly one of the two is required at create; `brand_name`, `support_email` optional; `status` (`active`|`suspended`), `reseller_plan_id`, `overselling_allowed`, `can_create_plans` are mutable in place. `owner_user_id` is **computed** (the id of the owner account created atomically with the reseller). Setting `status = "suspended"` revokes all sessions of that reseller's users.
- **hpg_reseller_plan**: `name` (required, unique); `max_clients`, `max_domains_total`, `max_services_total`, `rate_limit_rpm_cap` (`0` = unlimited/uncapped); `node_group_ids`, `features` (grantable set: `ssl`, `wildcard`, `websocket`, `path`, `external`, `waf`, `geo`, `l4`, `cache`, `rate_limit`, `dns01`, `weighted_lb`) - both are wholesale-replaced on update, not merged. Deleting a package still referenced by a `hpg_reseller.reseller_plan_id` returns `409`.

## Import

```
terraform import hpg_service.web 42
```

All resources import by numeric id, except `hpg_waf_suppression`, which
imports as `<route_id>/<suppression_id>` (`terraform import hpg_waf_suppression.x 201/14`).
`hpg_client` imports by the **client id**
(not the user id); the create call returns `user_id`, so capture the client id
from a follow-up `GET /clients` if you provision outside Terraform.

## Async & drift notes

- Route SSL/DNS is provisioned in the background. After `POST /routes` the
  `status` moves `pending_dns -> dns_ok -> pending_ssl -> active`. The provider
  treats non-`active` as "still converging", not an error. (The `verify-dns` /
  `retry-ssl` API actions are not yet surfaced as provider operations - future work.)
- Deleting a `hpg_node` with active routes returns `409`; reassign first.
- Deleting a `hpg_plan`/`hpg_node_pool` in use returns `409`.
- Updating a `hpg_route` is validated the same way `create` is: a change that
  would move it outside the service's port range, onto a port another route
  on the service already uses, or onto a plan feature (path routing, SSL,
  websocket) the plan doesn't grant is rejected. The rejection surfaces at
  `apply` as a Terraform error carrying the API's JSON error message, e.g.
  `hpg api PATCH /routes/123: 400 {"error":"port not in allowed range for this service"}`.
  There is no plan-time validation, so `terraform plan` cannot catch this in
  advance - only `apply` calls the API.

See [docs/terraform/main.tf](terraform/main.tf) for a full worked example.
