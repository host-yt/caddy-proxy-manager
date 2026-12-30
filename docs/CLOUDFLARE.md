# Cloudflare integration

Admin → Settings → Infrastructure → Cloudflare configures two independent things:

1. An account-level **API token** the panel uses to call the Cloudflare API.
2. A **Trust `CF-Connecting-IP`** toggle that makes the panel *and* every proxy
   node resolve the real client IP when traffic is proxied through Cloudflare.

Neither is the same as the per-zone DNS credential used for ACME DNS-01 wildcard
certificates. Those are configured per-zone under Admin → DNS Providers (token needs
`Zone → Zone → Read` + `Zone → DNS → Edit`, bare token without quotes or `Bearer `); see
[`DNS_PROVIDERS.md`](DNS_PROVIDERS.md).

## API token

### Which token type

Use a **user API token**, created at
`https://dash.cloudflare.com/profile/api-tokens` ("My Profile" → API Tokens →
Create Token).

These do **not** work and are rejected on save:

| Credential | Why it fails |
|---|---|
| Account-owned API token | Created under Account → API Tokens; not visible to the user token endpoint the panel verifies against |
| Global API Key (legacy) | Authenticates with `X-Auth-Key` + `X-Auth-Email`, not `Authorization: Bearer` |
| Origin CA key | Different auth scheme entirely |

The reported error for all of these is
`Cloudflare token rejected: Invalid API Token`.

### Which scopes

Saving verifies the token with `GET /client/v4/user/tokens/verify`, which needs
no particular permission - **any active user token passes today**, including the
"Read all resources" template.

DNS steering and wildcard DNS-01 do not use this token: they use the per-zone
credential under DNS providers (`Zone → Zone → Read` + `Zone → DNS → Edit`), see
[`DNS_PROVIDERS.md`](DNS_PROVIDERS.md).

The token is stored encrypted at rest (`AES-256-GCM`, `settings` table,
`cloudflare.api_token`). Leave the field blank on save to keep the existing token.

## Panel caching

Panel responses default to `Cache-Control: no-store`, including admin and
client CSV exports. Respect origin headers on the panel hostname and purge
any previously cached exports when upgrading. Static assets keep their own
public cache policy.

## Trust CF-Connecting-IP

When your hostnames are proxied through Cloudflare (orange cloud), every request
reaches HPG from a Cloudflare edge IP. Without this toggle, that edge IP is what
gets logged, matched, and forwarded upstream - the real visitor IP is only in the
`CF-Connecting-IP` header, which nothing reads.

Enabling the toggle changes two layers:

- **Panel** - the `CloudflareIP` middleware rewrites `RemoteAddr` from
  `CF-Connecting-IP`, so admin audit logs, brute-force lockouts, and per-IP rate
  limits act on the real client.
- **Proxy nodes** - the generated Caddy config sets, on the HTTP server:

  ```json
  "trusted_proxies": { "source": "static", "ranges": ["173.245.48.0/20", "..."] },
  "client_ip_headers": ["CF-Connecting-IP"]
  ```

  Caddy then resolves `client_ip` from the header for access logs (and therefore
  for HPG's analytics, world map, and WAF events) and forwards the real client
  address upstream in `X-Forwarded-For`.

Saving the settings form re-pushes the config to every enabled node, so the
change takes effect without waiting for the drift reconciler.

### Spoofing

The header is only honoured when the immediate peer is inside a published
Cloudflare edge range - both in the panel middleware and, via `trusted_proxies`,
in Caddy. A client connecting directly to your origin cannot fake its IP by
sending `CF-Connecting-IP`.

That guarantee assumes traffic actually reaches the node through Cloudflare. If
your origin is reachable by IP, anyone can bypass Cloudflare entirely; restrict
the origin firewall to Cloudflare's ranges (or use Cloudflare Tunnel) if that
matters to you.

Cloudflare's ranges are shared by every Cloudflare customer, so "came from a
Cloudflare IP" does not mean "came through your zone". A Cloudflare Worker on
someone else's account that fetches your origin directly (not through your
zone) controls the `CF-Connecting-IP` it sends, and the origin cannot tell it
apart from your own edge traffic. Restricting the firewall to Cloudflare's
ranges does not stop this. It matters most for hostnames that are DNS-only
(grey cloud) on a node where the toggle is on: such a Worker can fetch them by
name and choose the client IP that IP deny lists, per-IP rate limits, the
panel's login lockout and metrics allow-list see. If IP-based decisions matter (IP allow/deny lists,
per-IP rate limits, login lockout, audit attribution), make the origin
reachable only by your own zone: put it behind Cloudflare Tunnel, or terminate
TLS in front of it with
[Authenticated Origin Pulls](https://developers.cloudflare.com/ssl/origin-configuration/authenticated-origin-pull/)
using your own certificate. HPG does not configure either for you. Otherwise
treat the trusted client IP as best-effort.

Because HPG cannot see whether either is in place, the settings page and
`/app/server doctor` show a warning for as long as the toggle is on. Nothing
is blocked; the warning is a reminder.

The edge range list is bundled in `internal/cloudflare/ranges.go` rather than
fetched at runtime. Cloudflare changes it rarely; when they do, update that file
and redeploy.

### Per-host header workaround no longer needed

Earlier versions required setting custom upstream headers per host:

```
X-Real-IP: {http.request.header.CF-Connecting-IP}
X-Forwarded-For: {http.request.header.CF-Connecting-IP}
```

With the toggle enabled this is handled globally, and those manual entries can be
removed. They are unconditional - they rewrite the header even for requests that
did not come through Cloudflare, which is exactly the spoofing hole
`trusted_proxies` closes.

## Not using Cloudflare's proxy

Leave the toggle off if your DNS records are grey-clouded (DNS-only) or you do
not use Cloudflare at all. Nodes then see the true peer IP directly and no
`trusted_proxies` config is emitted.
