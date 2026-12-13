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

## Trust CF-Connecting-IP

When your hostnames are proxied through Cloudflare (orange cloud), every request
reaches HPG from a Cloudflare edge IP. Without this toggle, that edge IP is what
gets logged, matched, and forwarded upstream - the real visitor IP is only in the
`CF-Connecting-IP` header, which nothing reads.

Enabling the toggle changes two layers:

<!-- coderabbit-ai-generated:v1 -->

<!-- coderabbit-ai-generated-section:v1:34141eab7720e1779cd7b851c679feaa097ef11e94b9e2d615cb50c562294f82 -->

- **Panel** - the Cloudflare hop, a valid `CF-Connecting-IP`, and a matching
  `APP_CLOUDFLARE_ORIGIN_SECRET` are all required before the panel uses the
  visitor address for allowlists, audit logs, lockouts, or rate limits.

<!-- /coderabbit-ai-generated:v1 -->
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

<!-- coderabbit-ai-generated:v1 -->

<!-- coderabbit-ai-generated-section:v1:53f3962783fe6c7b9d7b9e6fc4603ee29f99d16c3f8f4783425da716aec2e112 -->

### Authenticate the panel origin

Cloudflare's published ranges are shared. A range match does not identify your
zone. After upgrading, the panel keeps the peer address (or the address
verified by its trusted proxy chain) until the origin credential is set and
matches. This can put multiple visitors in one Cloudflare edge IP bucket.

1. Update the panel and push config to all managed nodes serving the panel
   before sending the credential. The updated Caddy config redacts
   `X-HPG-Origin-Auth` from its logs. Configure the same redaction on any
   external ingress, load balancer, or request tracing system.
2. Generate a dedicated secret with `openssl rand -hex 32`. Put it in the
   panel environment as `APP_CLOUDFLARE_ORIGIN_SECRET` and restart the panel.
   The secret must be at least 32 characters. Keep it separate from
   `APP_SECRET` and the Cloudflare API token.
3. In the operator's Cloudflare zone, create a
   [Request Header Transform Rule](https://developers.cloudflare.com/rules/transform/request-header-modification/)
   scoped to the panel hostname. Use **Set static** to overwrite
   `X-HPG-Origin-Auth` with that same secret. Use Full (strict) TLS from
   Cloudflare to the origin and keep any internal proxy hop private.

If Caddy sits between Cloudflare and the panel, `APP_TRUSTED_PROXIES` should
contain only operator-controlled proxies that append the actual peer to
`X-Forwarded-For`. Keep shared Cloudflare ranges out of this setting so the
panel can recognize the Cloudflare hop before checking the credential.

Generated node configuration still uses the shared ranges for proxied sites.
Before relying on those IPs for security decisions on a node, authenticate
origin traffic there as well, for example with
[zone or hostname Authenticated Origin Pulls](https://developers.cloudflare.com/ssl/origin-configuration/authenticated-origin-pull/)
and a certificate dedicated to your zone or hostname.

<!-- /coderabbit-ai-generated:v1 -->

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
