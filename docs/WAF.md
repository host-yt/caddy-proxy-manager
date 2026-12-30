# Web Application Firewall (WAF)

## Overview

HPG supports per-route WAF inspection powered by [Coraza](https://coraza.io) via the
`corazawaf/coraza-caddy` Caddy module. When enabled on a route the WAF handler runs
first in the handler chain, before any upstream proxying.

## Requirements

Coraza is not part of stock Caddy. You need a custom Caddy build that includes
`corazawaf/coraza-caddy` on every node in the fleet, and the env flag
`WAF_MODULE_AVAILABLE=1` set on the HPG process. Without the flag (or on a node whose
probe reports no coraza) no WAF block is pushed to Caddy, and what happens to the route
depends on its mode:

- **Detection-only** routes are served normally - they lose logging, not protection.
- **Blocking-mode** routes **fail closed**: that host answers `503 Service unavailable:
  the web application firewall is unavailable` until the module is back. Only that host
  is affected - the rest of the node's config loads as usual. The node's detail page
  lists it under *Module mismatch*, the host's WAF tab shows a warning, and every push
  logs it.

Serving blocking-mode hosts unfiltered instead is an explicit choice:
**Settings → mTLS → WAF fail-open** (`waf.fail_open`, super_admin only).
Earlier releases always did that silently.

Use the provided `deploy/caddy/Dockerfile` as the base; it already includes the module.

The lite stack (`deploy/docker-compose.lite.yml`) runs stock Caddy with no custom
modules and ships `WAF_MODULE_AVAILABLE=0`, so WAF is unavailable there - switch to
the full/custom-build stack to enable it.

## Enablement runbook

WAF is code-complete; turning it on is a deploy operation. Order matters - do NOT
flip the flag before every node runs the edge image.

1. **Build + roll the edge image to ALL nodes** (central panel node + every remote
   join node):
   ```bash
   make edge-push EDGE_IMAGE=ghcr.io/host-yt/caddy-proxy-manager-edge:latest
   ```
   Then redeploy each node onto that image. **Trap:** stock Caddy rejects the WAF
   (and cache/L4) config on `/load` and the node drops offline - identical to the
   `CACHE_HANDLER_AVAILABLE` gotcha. A node that has been capability-probed
   (`modules_probed_at` set, `has_waf=1/0`) is protected: the panel emits WAF
   config only to nodes whose probe reports coraza (`probedOr` in
   `internal/domain/routes/service.go`). The risk window is an **un-probed** node
   while the global flag is on - so probe/roll first.
2. **Flip the flag** on the HPG app process and redeploy the app:
   ```
   WAF_MODULE_AVAILABLE=1
   ```
3. **Start in detection-only** per route (default). Watch `Admin → WAF` events for
   false positives before switching any route to blocking mode.

## Configuration

### Per-route toggle

On the host edit page (Admin → Hosts → Edit) you will find the WAF section:

| Field | Meaning |
|-------|---------|
| **Enable WAF** | Injects the Coraza handler for this route |
| **Blocking mode** | On = block matching requests (default: detection only) |
| **Extra directives** | SecLang appended after the default ruleset include |

The base configuration HPG emits:

```
Include @coraza.conf-recommended
Include @crs-setup.conf.example
Include @owasp_crs/*.conf
<your extra directives>
SecRuleEngine DetectionOnly|On
```

Detection-only mode (`SecRuleEngine DetectionOnly`) logs events but returns 200 to
the client. Blocking mode uses the Coraza default action (typically 403).

### Extra directives

Free-form SecLang text, emitted **after** the CRS rule files are loaded. Use this to
tune rules, add exclusions, or set custom variables. Example:

```
SecRule REQUEST_URI "@contains /healthz" "id:9001,phase:1,pass,nolog"
```

The position matters for directives that reference an already-parsed rule.
`SecRuleRemoveById` is the common case:

```
SecRuleRemoveById 920420
```

Use positive decimal IDs up to 999999999 or inclusive ranges with the
lower bound first. The panel normalizes spacing and leading zeros in
`SecRuleRemoveById` before publishing. Suppression forms and the API require
IDs without leading zeros. Review old zero IDs and reversed ranges before
upgrading. They no longer produce suppression directives.

If a node refuses a config, the panel can retry without extra directives
and restore them in groups. Each successful probe changes the live config.
The panel tries up to three groups per push. If more work remains, it
attempts to restore the previous config and queues another push. The next
worker rechecks the accepted group against the latest routes before
continuing. Changes to the candidate routes or directives reset the search.
Only a refusal isolated to one route quarantines its extra directives and
applicable suppressions. The base CRS and engine mode remain active.
Changing the effective directives retries them on the next push. Otherwise
the panel retries on the first build after one hour. Older group quarantines
are retried on the next build.

Before v1.4.7 these were emitted before `Include @owasp_crs/*.conf`, so they
targeted rules that did not exist yet and were silently ignored. If you worked
around that by disabling the WAF on a route, re-enable it and use the exclusion.

### WebSocket routes

The WAF inspects every request on a WebSocket route, including the upgrade
handshake. Older HPG versions skipped the WAF for requests carrying WebSocket
handshake headers, because coraza-caddy before 2.6.1 broke hijacked connections
(the socket dropped seconds after the 101). Those headers are client-controlled,
so the skip let any request bypass inspection; it was removed once the edge image
shipped coraza-caddy 2.6.1, which passes the hijack through.

Nodes must run the v1.8.0 edge image or newer. On an older image, WebSockets on
WAF-enabled routes connect and then drop.

Traffic inside an established WebSocket is never inspected. Coraza does not
parse WS frames, so treat the upstream as responsible for validating messages.

### Streaming responses (SSE) - edge image before v1.4.9

coraza-caddy 2.5.0 (edge image up to v1.4.8) propagated `Flush()` with a plain
`http.Flusher` type assertion. Caddy wraps the response writer in a recorder
whenever access logging is on, and that recorder only exposes flushing through
`Unwrap()`, so every flush was silently dropped. HPG enables access logs on every
node, so any streaming response behind the WAF - Server-Sent Events, long-poll,
chunked progress output - stalled until the buffer filled or the handler returned.
Browsers showed a pending EventSource; the request never got its headers. Blocking
vs detection-only made no difference, only disabling the WAF on the host helped.

Fixed upstream in coraza-caddy 2.6.1 ("flush and hijack through the response
writer Unwrap chain", #344); the v1.4.9 edge image builds with it. Nothing to
configure - pull the new edge image on every node. One remaining quirk: 2.6.1
forwards the first flush only once the handler has written body bytes, so an
endpoint that sends headers and then stays silent delivers those headers with its
first event rather than immediately. Every mainstream SSE server sends an opening
comment or event, so in practice this is invisible.

### Blocking mode and JSON API false positives

Once streaming works, an app that only breaks in **blocking** mode has a CRS rule
matching legitimate traffic. The Events page shows which rule; suppress it for
that route.

Known case - PocketBase-based apps such as Beszel (#14): the dashboard opens its
`/api/realtime` event stream, then registers subscriptions with a POST whose JSON
body contains topics like `systems/*`. Rule `942100` (libinjection SQLi) reads the
`/*` as a SQL comment, the anomaly score reaches the blocking threshold and the
POST gets a 403. The SDK reconnects and retries forever. Suppress `942100` on that
route, or add the equivalent directive by hand:

```
SecRuleRemoveById 942100
```

## Events

Every rule match is stored in the `waf_events` table:

| Column | Description |
|--------|-------------|
| `node_id` | Authenticated reporting node, unknown for events stored before migration 00183 |
| `route_id` | Matched route, or NULL for unmatched events |
| `ts` | Event time in UTC, capped at ingestion time |
| `severity` | low / medium / high / critical (from Coraza) |
| `rule_id` | CRS rule ID (e.g. `949110`) |
| `action` | `detected` or `blocked` |
| `remote_ip` | Client IP |
| `host` | Host reported by the node |
| `uri` | Request URI with queries removed under `/auth/` and `/api/wg/` |
| `message` | Coraza rule message |
| `acknowledged_at` / `acknowledged_by` | Set when an admin marks the event reviewed |

Each node retains its last 10,000 inserts per route and 20,000 unmatched
events across that node. Earlier events with an unknown node stay separate.
Migration 00183 removes stored `/auth/` queries and resets future WAF timestamps
to the recorded insertion time. The panel skips timestamps before year 1000 UTC.
If the route index cannot load, the panel returns HTTP 503 so the agent can
retry the same batch.

The `waf_attack_surge` alert counts blocks per route across nodes and aliases.
The default threshold is 50 blocks in five minutes. Only matched routes count.
The title uses the route domain and the cooldown uses `route_id`.

View events at Admin → Security → WAF Events, filterable by route and severity.
Individual events can be acknowledged. Frequent false-positive rules can be suppressed
globally or per-route in `waf_rule_suppressions` (Admin → Security → WAF Suppressions).
A suppression does two things: it hides the rule's events, and it is emitted as
`SecRuleRemoveById <id>` on every affected route, so in blocking mode the rule stops
blocking as well. Saving or deleting a suppression re-pushes every node.

Export: the WAF Events page has an "Export CSV" button.

### Event forwarding (how events reach the panel)

Coraza writes a JSON audit log on each node (`/var/log/caddy/waf-audit.log`). The
`hpg-node-agent` sidecar tails it and POSTs new lines to `/api/node/waf/events`.
The agent records its read position in a `.hpgpos` sidecar so a restart resumes
instead of re-shipping the whole log.

Relevant node-agent environment variables:

| Variable | Purpose |
|----------|---------|
| `HPG_CADDY_WAF_AUDIT_LOG` | Path to the Coraza audit log to tail (e.g. `/var/log/caddy/waf-audit.log`). Empty disables WAF forwarding. |
| `HPG_CADDY_ACCESS_LOG` | Same, for the access log forwarded to `/internal/access-log`. |
| `HPG_AGENT_STATE_DIR` | Writable dir for the read-offset sidecars. **Required** when the log volume is mounted read-only (the default) - otherwise the offset cannot persist and every restart replays the log. |
| `HPG_FORWARD_TAIL_ONLY` | `1` = on first run skip the existing backlog and forward only new lines. Default forwards the backlog once. |

The panel ingest is idempotent: a `waf_seen_events` ledger fingerprints every
event it has stored, so a replayed line is dropped rather than duplicated. The
fingerprint is the node plus Coraza's transaction id, so identical requests in
the same second are still counted separately (node agents older than this
release send no transaction id and fall back to a per-second field hash).
**"Clear events" never touches that ledger**, so cleared events stay cleared even
if a node re-ships its log; genuinely new attacks (a new fingerprint) still
appear. The ledger is capped to its newest 100k entries and pruned automatically.

> If cleared events keep reappearing, the node-agent cannot persist its read
> offset (read-only log volume + no `HPG_AGENT_STATE_DIR`). Set the env to a
> writable volume and redeploy the agent. See `docs/MULTI_NODE.md` troubleshooting.

## Limitations

- Requires a non-stock Caddy build on every fleet node; deploying it to a mixed fleet
  (some nodes without the module) will cause Caddy to reject the config on those nodes.
- Country-level GeoIP blocking and WAF are independent features; WAF does not use the
  MaxMind DB.
- CRS ruleset is bundled with the Coraza module version in the image; updating rules
  requires a Caddy image rebuild.
- No streaming inspection for HTTP/2 or HTTP/3 request bodies beyond what Coraza
  buffers.
