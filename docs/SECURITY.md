# Security Model

## Threat Model

A fuller, ranked model with assets, actors and trust boundaries is in [THREAT_MODEL.md](THREAT_MODEL.md).

Primary threats considered:

| Threat | Mitigation |
|--------|-----------|
| Credential theft / brute force | Argon2id hashing, Redis brute-force counter, TOTP/passkey 2FA |
| Session hijacking | HttpOnly cookie, 32-byte random session ID, 12 h TTL, optional idle timeout, rotated on login, self-service sign-out |
| CSRF | Synchronizer token (`crypto/subtle.ConstantTimeCompare`), checked on all non-safe non-API routes |
| Cross-tenant data access | Privilege changes revoke live sessions immediately; client handlers filter by `client_id`; backend IPs never exposed to clients |
| API key compromise | Argon2id hash + HMAC pre-screen; per-key RPM cap; optional per-key IP allowlist; key disable takes effect immediately |
| Config injection to Caddy | Panel is the only writer to Caddy Admin API; nodes are firewalled behind WireGuard; raw custom handler JSON is allow-listed and a failing chain is quarantined behind a 503 |
| Reaching the node control plane through tenant config | Custom-handler allow-list (no `reverse_proxy`/`templates`, no env/file placeholders); the same allow-list applies to every other tenant-editable field Caddy expands (redirect URL, upstream host header/SNI, custom headers, location rules) - see [ROUTES.md](ROUTES.md#12-tenant-placeholder-allow-list); L4 stream destinations screened against an infrastructure deny set incl. port 2019 - see "Caddy Admin API - known limitation" |
| Hostname takeover (claiming someone else's domain) | Per-route and **per-alias** DNS-TXT proof at `_hpg-verify.<host>`; unproven hosts are neither emitted into the host matcher nor certificate-eligible - see [ROUTES.md](ROUTES.md) |
| Compromised node agent poisoning other tenants' data | Node ingest (access log, WAF) attributes only to routes that node serves; mTLS RBAC checks need a panel-issued per-(node, route) token - see "Node ingest endpoints" |
| Harvest-now-decrypt-later (recorded traffic decrypted by a future quantum computer) | Hybrid X25519MLKEM768 key exchange on every TLS hop by default; WireGuard preshared keys on the panel-node mesh and on customer tunnels; optional PQ-only enforcement per host - see [POST_QUANTUM.md](POST_QUANTUM.md) |
| Supply chain / binary tampering | Single static Go binary; no runtime plugins; module flags disable non-stock blocks |
| Secrets at rest | AES-256-GCM for WG private keys and DB credentials in install state; `APP_SECRET` ≥ 32 chars enforced |

Out of scope: physical access to the host, kernel exploits, cloud provider compromise.

---

## Authentication

### Password

- Argon2id (PHC format): 64 MiB memory, 3 iterations, 2 threads
- No plaintext ever logged or stored

Public authentication forms accept up to 64 KiB. Panel and access portal
password sign-in accept email addresses of at most 254 bytes and require
the submitted and stored addresses to match after lowercasing, including
accents. For non-admin users, `oidc.password_login_disabled` blocks password
sign-in on the panel. The access portal has no OIDC flow, so it blocks
password sign-in for these users only when SSO-only mode is on and the
portal offers GitHub or Google sign-in. The `admin` and `super_admin` roles
are exempt from SSO-only mode. Mandatory 2FA still applies.

To enable SSO-only mode, save OIDC with password sign-in enabled, then
complete an OIDC sign-in on the panel, including any 2FA challenge. Return
to settings and enable SSO-only mode. Leave the secret field blank to keep
the tested secret. Changing the client, callback, secret, scopes or sign-in
policy requires another successful OIDC login.

When enabled, CAPTCHA applies to panel password sign-in, self-registration,
password reset requests and mailbox verification requests. The access portal
serves tenant hostnames outside the panel's CAPTCHA registration, so it never
loads or requires CAPTCHA.

Panel and portal password and recovery checks have separate pools of two
to four slots per process, sized from `GOMAXPROCS`. A client can have one
verification running or waiting across both pools. A request waits up to
2.5 seconds for a slot within its deadline. Busy checks return HTTP 429
without counting a failed password or recovery code.

### Password policy

A new panel password needs at least 12 characters and must not appear in the
bundled list of common passwords (46,146 entries of that length from the
SecLists top million, compared without letter case). The check runs offline
wherever a password is set: installer, signup, reset, access portal password,
staff and client forms, resellers and the API. Existing passwords keep
working. Basic Auth accounts on proxied hosts are not panel accounts and keep
their own minimum of eight characters.

### TOTP

- RFC 6238 HOTP/TOTP, 6-digit, 30-second window
- Secret encrypted at rest, never returned to client after setup

### Email OTP / SMS OTP

- One-time codes sent via configured SMTP / SMS provider
- Login codes are single-use and expire in Redis
- Login and enrolment SMS share a 60-second cooldown per account and
  a daily limit of 10 attempts per account (UTC). Only enrolment uses the
  additional limit of 10 attempts per phone number per day. Failed
  deliveries count. Enrolment requires Redis.

### Second-factor attempts

The panel and portal reserve up to 10 attempts per account in 15 minutes
before checking a code. Each panel ticket allows five attempts and each
portal challenge allows three. Verification requires a successful Redis
reservation. Success clears the account counter. Recovery codes use four
groups of four lowercase base32 characters separated by hyphens.

The panel remembers a trusted device for up to 30 days. Migration `00187` adds
a per-user trust generation. A dedicated HMAC binds trust to that generation,
the user, the authorization epoch and the expiry. Older cookies require a
fresh challenge. Enrolling, replacing, disabling or resetting a factor, or
changing an enrolled SMS number, invalidates device trust and pending panel
challenges. These changes alone leave sessions and API keys in place.

### Self-registration

When enabled, registration asks for an email address. Opening the emailed
link shows a password form. Submitting it within 30 minutes verifies the
address, sets the password and activates an untouched signup. A suspension
remains in effect. Migration `00178` invalidates links without a recorded
address. Register again to get a new link for a pending signup. Completing
one link retires all of that signup's links.

Each client IP can submit the form once per minute, counted in Redis for all
panel replicas together. IPv6 clients share the limit within a /64. If Redis
cannot be reached, registration returns 503. A failed CAPTCHA does not count.

### Password reset

A new reset link can be issued through the public form once per minute
per account. The database enforces the cooldown even without Redis.
The form gives the same confirmation during the cooldown and for unknown
addresses. Account lookup, token issuance and mail delivery run in the
background. If all four workers are busy, the request is skipped before
token issuance. A failed delivery can be retried after the cooldown.

Changing a login email clears email verification and retires outstanding
verification, reset and invitation links. Completing an emailed password reset
or invitation verifies the current address.
The upgrade retires existing links because their destination was never
recorded. Request a fresh link at the current address. A completed reset
or staff password replacement removes passkeys and linked providers,
revokes API keys and ends existing sessions. Add login methods again after
signing in. If the account's role cannot sign in with a password, the panel
refuses both operations and keeps existing sign-in methods and reset links
intact. Client invitations use reset links, so the panel rejects invitations
in SSO-only mode before creating the account. Use the linked provider or
passkey, or contact an administrator if you have lost access.
A matching provider email alone does not guarantee access to an unverified
local account. Users with the `admin` or `super_admin` role can
expand **Admin password sign-in** on the login page in SSO-only mode.

### Adding login methods

Use the account form to link a provider or the security page to register a
passkey. Both require the current password. For passwordless or SSO-only
accounts, submit the form with an empty confirmation field to request a
single-use email code, then repeat with the code within five minutes.
This requires SMTP. Redis holds the confirmation and the session-bound
registration or link state. Direct GET requests with `?link=1` no longer
start links. The panel emails the account when a method is added.

### WebAuthn / Passkey

- Standard Web Authentication API, requires HTTPS
- Credential stored in DB; no private key touches the server
- New passkeys must be discoverable and verify the user with a PIN or
  biometrics. A touch alone is insufficient.
- Before removing another passkey or unlinking a provider, use **Sign in
  with a passkey** once after upgrading if the passkey will be your only
  remaining login method. Using a security key after typing a password
  does not establish that it works on its own.

**Upgrade impact.** When mandatory admin 2FA is enabled, an `admin`,
`super_admin` or `reseller` whose only factor is a passkey must use it for
local sign-in. A correct password lets the browser offer older,
non-discoverable security keys that support a PIN or biometrics. An SSO
jump or a first provider match by email also prompts for passkey sign-in
and does not create a link. Previously linked providers remain available.
The enrollment grace period applies only to accounts without a factor.
Before upgrading, test passkey sign-in or enroll another factor such as TOTP.

If a legacy key cannot verify the user, use an existing session or a linked
provider to enroll another factor. Where password sign-in is allowed, use
**Reset your password to recover access** at `/auth/forgot`. Completing the
emailed reset removes all passkeys and linked providers, revokes API keys
and ends sessions. Sign in with the new password and enroll a new factor at
`/admin/2fa/required`. If password sign-in is disabled for your role or SMTP
is unavailable, contact the panel operator.

### Server-side admin recovery

`/app/server recover-admin` sets a new password for an `admin` or
`super_admin` and removes the account's second factors, passkeys, linked
providers, sessions and API keys. See
[Troubleshooting](TROUBLESHOOTING.md#lost-admin-password-or-second-factor).
It has no login of its own: access to the container, its `APP_SECRET` and the
database is the proof. Treat Docker access on the panel host as `super_admin`
access. Each recovery is written to the audit log as `admin.recovery.cli` in
the same transaction and forwarded to `AUDIT_SIEM_WEBHOOK` when set. A
forwarding failure does not undo the recovery.

### OAuth2 / OIDC

- On the panel, an existing link takes precedence over the provider email.
  Matching by email through GitHub, Google or OIDC requires a verified local address.
  For an active account, select **Verify your email for SSO** on the login
  page (`/auth/forgot?verify=1`), open the emailed link and confirm within
  30 minutes. Then retry sign-in with your provider. This works in SSO-only
  mode with self-registration disabled. It requires SMTP and allows one link
  per minute. Confirmation alone leaves credentials unchanged and grants no
  session. A different subject from the same provider needs an explicit
  link. Newly provisioned accounts record the provider's verification claim.
- If the account uses TOTP, SMS or email codes, an email match starts a
  local challenge. After signing in, link the provider from the account page
  to use it directly next time. The access portal also challenges email
  matches and never links accounts.
- For a client with no links or enrolled codes, the first automatic link
  retires the previous password, passkeys, reset links, API keys and sessions
  in the same transaction as the link. To keep existing methods, sign in
  locally and link the provider explicitly from the account page first.
- A failed identity write prevents sign-in. Retry the provider flow.
- Passwordless clients with a linked OIDC identity, including clients created
  by automatic provisioning, can open **Account → Access portal password**
  and confirm a password with that identity. Setup requires the original
  panel session. If the browser omits it on the callback, a same-site page
  resumes setup with a single-use ticket valid for two minutes. Setup
  preserves the link and invalidates outstanding reset links. The password
  also works on the panel when password sign-in is enabled. In SSO-only mode,
  the portal accepts client passwords only when neither GitHub nor Google
  is enabled.
- No OAuth tokens stored long-term

### API Keys

- Format: `hpg_live_<random>`
- Stored as Argon2id hash; HMAC pre-screen avoids full Argon2 on invalid keys
- Per-key RPM cap in Redis; disabling a key takes effect on the next request
- Optional [IP allowlist](API.md#ip-allowlist) per key, checked before the
  secret. It fails closed: an unreadable client address or a damaged stored
  list denies the request. Refusals are audited as `api_key.ip_denied`. It
  relies on the resolved client IP, so `APP_TRUSTED_PROXIES` must list only
  proxies you control

---

## Authorization (RBAC)

Base roles (`users.role`): `super_admin`, `admin`, `client`, `support`, plus `api` for machine keys.

The `admin` role has an explicit sub-hierarchy (`internal/adminscope/service.go` `resolveMode`):

- **Unrestricted platform admin** - access across clients, subject to owner and `super_admin` restrictions. Admin search shows only the caller's API keys unless the caller is a `super_admin`.
- **Reseller-admin** (`users.reseller_id` set) - scoped to its reseller's owned clients/plans only; a default-deny allow-list middleware (`reseller_boundary.go`) gates its panel routes, and its API key cannot touch global infra (`requireGlobalAPIAdmin`).
- **Client-scoped admin** (`users.is_restricted = 1`) - limited to its `admin_client_scope` assignments. Restriction is an **explicit opt-in flag**, not inferred from assignment-row count: this closes the old footgun where deleting a scoped admin's last client silently escalated it to full access. `is_restricted=1` with zero scope rows now means "sees nothing".

- Role stored in `users.role`. The API-key path re-reads `role`/`is_active`
  from the DB on every request. Cookie sessions cache the role in the Redis
  session record for speed, but that cache cannot go stale: every session
  carries an authorization epoch that is re-read from the database on every
  request (see "Authorization epoch" below)
- Route groups enforce role at the chi middleware level (`RequireRole` middleware)
- Client handlers use `client_id` from session context and apply `IN (...)` DB filters; never trust user-supplied IDs for scoping
- Admin impersonation sets `ImpersonatorUserID` in session; audit log records both IDs
- Only a `super_admin` can change admin 2FA enforcement in Settings. `REQUIRE_ADMIN_2FA=1` forces enforcement regardless of the panel setting.
- Restricted and reseller admins see the public endpoint and health of nodes connected to their visible routes or tunnels on the map. Fleet totals, node load, mesh details and raw push or purge errors require unrestricted scope.
- **Reseller suspension is fail-closed**: setting `resellers.status='suspended'` makes `resolveMode` return a hard-empty (`denied`) scope - the reseller-admin sees and manages nothing (never falls through to platform-wide access), and its live sessions are revoked on suspend.

---

## Authorization epoch

The guarantee an operator can rely on: **a privilege change takes effect on the
victim's very next request.** Revocation does not wait for a cache to expire,
for the 12-hour session TTL, or for a best-effort Redis purge to succeed.

Mechanism (`users.auth_epoch`, migration `00132`,
`internal/auth/epoch.go`):

- Every session record stores the epoch it was minted with (`Session.Epoch`).
- `LoadSession` runs on every request for every role - admin, reseller, client -
  and reads `SELECT auth_epoch FROM users WHERE id = ?` from the database. There
  is no cache in front of it; one was tried and removed.
- On mismatch the session record is deleted from Redis and the request proceeds
  with no session, i.e. the user lands on the login page. On a *deleted* user the
  same happens. If the epoch cannot be read at all (DB error, no epoch source
  wired) the request is still refused, but the session record is left alone -
  fail closed, non-destructive.
- Impersonation carries a second epoch for the impersonator, checked the same
  way.
- Sessions are also versioned (`hpg:sess2:`); any record older than the current
  session schema is deleted on load, so pre-epoch sessions cannot survive an
  upgrade.

Every one of these operations bumps the epoch **inside the same transaction as
the change itself**:

| Operation | Where |
|---|---|
| Role change, deactivate, or admin-set password | user update handler |
| Login email change | client API, client edit and staff edit |
| First automatic provider link for a client with no links | provider callback |
| Admin scope save (`admin_client_scope` / `is_restricted`) | scope editor |
| Activate / deactivate toggle | user list |
| Client bulk suspend | client bulk actions |
| Password reset completion | also revokes all of that user's API keys in the same transaction |
| GDPR mask / erase | GDPR handler |
| Reseller-admin assign / release | reseller handlers |
| Reseller suspend or delete via the API | `PATCH`/`DELETE /api/v1/resellers/{id}` |
| Promotion that clears confinement (`is_restricted`, `reseller_id`, scope rows) | user update handler |

Redis session purging is an optimisation. First provider login skips the
session scan and lets stale keys expire. The epoch check rejects old sessions
on the next request even if a purge fails. Provider notifications and
per-user Redis cleanup run in the background with separate timeouts.

### Active sessions

Every panel user can open **Account -> Active sessions** (`/admin/sessions`,
`/app/sessions`), see their panel and access portal sessions, end one of them
or end all others.

- The Redis key of a session contains the cookie value. Pages, URLs, logs and
  audit entries never carry it; the browser gets a SHA-256 of the key instead.
- A session can be ended only by its own user. An unknown and a foreign
  identifier get the same answer.
- An admin acting as a client appears in the client's list as "Support access",
  without the admin's e-mail, IP or browser. The client can end it.
- **Sign out all others** keeps the current session and does not touch API keys.
  If Redis fails part way, the page says that sessions may still be active.
  Devices remembered for 2FA stay trusted until the password changes, so change
  it when a device was lost or stolen.
- Ending a "Support access" session writes `admin.impersonate.end` with the
  reason under the admin's account. An impersonation that only expires leaves
  no end entry; it lasts at most 60 minutes from `admin.impersonate.start`.
- The session pages allow 30 requests a minute per source IP. They also work on
  a read-only slave instance.
- An impersonating admin can look at the list but not end sessions from it.

Limits on session lifetime:

- Impersonation ends after 60 minutes, checked on the server. The admin then
  signs in again. The banner shows the end time.
- **Settings -> Security -> Idle timeout** (`session.idle_minutes`, super_admin
  only) signs users out of the panel after 5 to 1440 minutes without activity;
  0, the default, turns it off. Instances cache the value for 30 seconds.
  Requests that a page sends on its own (`*.json` feeds, the live log stream,
  the backups page refresh, `/api/`) do not count as activity. If Redis or the
  setting cannot be read, the request is refused and the session is kept.
  Access portal sessions keep their own lifetime.

API keys are epoch-checked too (since 1.4.6, migration `00139`): a key carries
the owner's epoch from issue time, the lookup joins `users`, and any epoch bump,
`is_active = 0` or a deleted owner denies on the next request. Revoking an
operator's access therefore takes their API keys with it - though issuing them a
fresh key after a legitimate role change is then a deliberate step.

---

## Access portal

The built-in per-route login gate (`routes.portal_protect`,
`route_access_grants`) binds a check to the exact route a request lands on -
host **and** path, not hostname alone - and the identity it checks comes
from the gate config the panel itself wrote into the route, not from
anything the request can add. Two routes tying on path specificity is an
ambiguous match, and an ambiguous match denies rather than guessing.
Protection intent with nobody granted access is a misconfiguration and
denies the route; it never falls open. Full behaviour, the matching rule
and the public-paths exception: [ROUTES.md](ROUTES.md#10-built-in-access-portal).

A portal session carries the account's [authorization epoch](#authorization-epoch)
at mint time and is re-checked on every verify, so a disabled account or a
privilege change drops the session on its very next request - the same
guarantee admin and client sessions get.

---

## Customer tunnel ownership

The service client must own any customer WireGuard peer used as a destination.
This applies to all plans and to routes created by administrators. Route creation
checks the service group and current placements. Each config build checks the
address that the local node will dial, including cached DNS results. HA tunnels
use the selected group's local member. Configured subnets stay reserved while disabled.
Revoked peers count until removed. Review the [tunnel upgrade guidance](ROUTES.md#7-backend-address-pinning)
before moving routes or deleting nodes.

An HTTP route with a refused primary or SSO provider returns a terminal 503.
A refused proxy path stays blocked. The build removes refused pool members
and checks the primary again if the pool becomes empty. A stream with a refused
destination enters quarantine. Correct the destination and save the stream
before resyncing.

For names that remain subject to node-side resolution, the panel can check
only the answers visible to its own resolver. Use a selected tunnel peer for
node-local addressing.

## L4 stream target screening

An L4 stream forwards raw TCP/UDP from a public port to a destination. The
RFC1918 policy for stream destinations is deliberately permissive - tenants
legitimately proxy to private backends - so private addresses alone are not a
usable signal. `internal/streamguard` adds a second, independent screen for
**infrastructure** addresses on top of the generic SSRF policy.

### Deny set

Built fresh from the database on every screen (no cache):

| Source | Denied |
|---|---|
| `caddy_nodes.public_ip`, `public_hostname` | exact address or hostname after approval, even when disabled |
| `caddy_nodes.wg_ip` | exact address, including pending nodes |
| Panel, database and Redis | service names on all ports, resolved addresses on the service port. An explicit panel IP stays reserved on all ports. Database and Redis IP literals reserve only the configured port. |
| `caddy_nodes.api_url` | the host part of the URL |
| `caddy_nodes.tunnel_subnet` | the subnet's network base and the `.1` bridge - the node's own address inside a customer tunnel. Peer addresses are checked separately for ownership. |
| `settings.wireguard.control_ip` | exact address |
| `settings.wireguard.subnet` | the **whole** control-plane prefix, because node admin APIs bind their `wg_ip` inside it |
| any host | port **2019** - this repo publishes Caddy's unauthenticated admin API there |

Ordinary private-network backends and the client's own tunnel peers stay allowed.

HTTP and stream targets share these checks. The panel uses `APP_INTERNAL_HOST`
and `APP_INTERNAL_PORT` (default `app:8080`) and `REDIS_ADDR` (`redis:6379`).
The active MySQL connection supplies the database host and port, including
when the wizard settings differ from `DB_HOST` and `DB_PORT`. SQLite and
Unix sockets reserve no database port. DNS is best effort. A name stays
reserved when the lookup fails, and the next screen retries the lookup.

### Fail-closed

- On write (stream create, stream update, extra upstreams): if the deny set
  cannot be loaded the write is refused with `backend screening unavailable, try
  again` / `upstream screening unavailable, try again`.
- At emission: if it cannot be loaded, `buildStreamsForNode` returns an error and
  the **whole config push aborts**. A node is never pushed a config built without
  the screen.

### Resolve once, pin the literal

A hostname destination is resolved exactly once. Every address in that single
answer is checked against both the generic SSRF policy and the infrastructure
deny set; any hit rejects the whole target. The address that is stored and
emitted is a literal from that same validated answer, so Caddy never re-resolves
and a hostile DNS server cannot answer differently at dial time.

### Quarantine

Screening runs at emission as well as on write, so a row written before the
upgrade - or one whose destination only later became a node address - cannot be
re-emitted by boot push, manual resync or drift recovery. Such a row is
quarantined instead of silently dropped:

- `stream_routes.quarantined_at` / `quarantine_reason` (migration `00137`, which
  also backfills obvious cases: `upstream_port = 2019`, an upstream address
  ending in `:2019`, and a `services.backend_ip` matching a node's `public_ip`
  or `wg_ip`).
- The emission query skips any row with `quarantined_at IS NOT NULL`.
- The panel shows the stream's status as `quarantined` plus the stored
  `quarantine_reason` on the stream list and edit pages.
- Audit action `stream.quarantined` (entity `stream_route`, meta `reason` and
  `listen_port`), plus a `stream quarantined` log line.

### Release

Both release paths check the destination and any SNI or HTTP host matchers.

- **Edit and save.** The stream edit page exposes the destination (`backend_ip`,
  stored per stream in `stream_routes.backend_ip_override` from migration
  `00140`, and `upstream_port`). `saveStreamUpdate` screens the whole
  destination - primary backend plus every extra upstream - and writes the edit
  and the cleared quarantine columns in one transaction. A destination that
  fails is rejected outright, so the row keeps both the flag and a reason.
- **Re-check destination** (`POST /admin/streams/{id}/recheck`) for a stream
  whose destination became safe without the row changing (a decommissioned
  node). It re-runs the real screen over the stored destination; it never just
  clears the flag, and a still-rejected row gets a refreshed reason. Audit
  action `admin.stream.recheck`.

Both paths go through `scopeCheckStream`, so a scoped admin can only act on its
own streams and cannot clear a quarantine without fixing the destination.

---

## Secrets Storage

| Secret | Storage | Encryption |
|--------|---------|-----------|
| WireGuard private key | `settings` table | AES-256-GCM, key from `APP_SECRET` |
| Install-state DB credentials | `data/install_state.json` | AES-256-GCM, key derived via HKDF-SHA256 from `APP_SECRET` |
| TOTP secrets | `users` table | AES-256-GCM |
| WireGuard preshared keys (mesh) | `caddy_nodes.wg_psk_enc`, `wg_psk_pending_enc` | AES-256-GCM, envelope purpose `wg` |
| WireGuard preshared keys (customer tunnel) | `customer_wg_peer.psk_enc` | AES-256-GCM, envelope purpose `wg` |
| API key hashes | `api_keys` table | Argon2id hash |
| User passwords | `users` table | Argon2id hash |

`APP_SECRET` must be ≥ 32 characters.

For SFTP and FTP(S) backups, enter the password again when changing the host,
port, user, host key, transport security or private-network permission. Leave
the password blank to keep it when editing the path, name or enabled state.

### Rotating `APP_SECRET`

`cmd/rotate-secret` re-encrypts every at-rest blob under a new key. It is
**not** a zero-downtime operation, and it invalidates API keys:

1. **Stop the panel.** The tool rewrites rows the panel reads on boot; running
   it against a live instance is unsupported.
2. **Back up** the database and `data/install_state.json` anyway. An
   interrupted run leaves a `.rotate-journal` beside the state file and
   re-running the same command resumes from it, but a backup is what covers
   the cases the journal cannot.
3. Run `APP_SECRET_OLD=<current> APP_SECRET_NEW=<new> DB_PASSWORD=<password>
   hpg-rotate-secret --state ./data/install_state.json --db-host <host>
   --db-name <db> --db-user <user>` (add `--apply`; without it the run prints
   a dry-run summary and changes nothing). Pass secrets through these env
   variables (or `--db-pass-file`), not `--old-secret`/`--new-secret`/`--db-pass`:
   command-line arguments are visible to other local users, and those flags
   now print a warning. `--apply` refuses to run without
   database access: most secrets live in the DB, and rotating only the state
   file would leave them undecryptable. The tool connects with verified TLS
   when the state file has `db.tls` or `--db-tls` (default: env `DB_TLS`) is set,
   and like the panel refuses a plaintext connection to a non-local database
   host when `DB_REQUIRE_TLS=true`.
4. Set the new `APP_SECRET` in `.env` (or the orchestrator's secret store) and
   start the panel.
5. **Re-issue every API key.** Rotation revokes every live API key in the
   same database transaction (the dry run prints how many). Existing
   integration tokens stop working: create replacements in
   **Admin → API keys** and distribute them before the next automated run.

Node admin-proxy keys, WireGuard keys and TOTP secrets are re-encrypted in
place and need no operator action. A restored backup paired with a *different*
`APP_SECRET` is the failure mode to avoid - `server doctor` reports the node
keys it can no longer decrypt.

---

## HTTPS Enforcement

- The panel itself is served behind Caddy with auto-ACME or a custom cert
- `HSTS: max-age=63072000; includeSubDomains` header on all responses
- Force-HTTPS subroute wrapper can be enabled per route (emits Caddy redirect handler)
- WebAuthn requires HTTPS; passkey registration fails on plain HTTP

---

## Content Security Policy

Nonce-based CSP generated per request. Inline scripts require the per-request nonce. Static CSP header includes:
- `default-src 'self'`
- `script-src 'self' 'nonce-<random>'`
- `style-src 'self' 'unsafe-inline'` (inline template styles; nonce
  migration pending - see SECURITY.md "Known limitations")
- `frame-ancestors 'none'`

Additional headers set by `security_headers.go` middleware:
- `X-Frame-Options: DENY`
- `X-Content-Type-Options: nosniff`
- `Referrer-Policy: strict-origin-when-cross-origin`

---

## mTLS

Implemented via Caddy `tls_connection_policies`; works on stock Caddy, no
extra module needed. When enabled on a route:
- Caddy requests a client certificate during TLS handshake
- Panel emits the `client_authentication` block in the route's TLS config with the configured CA
- `MTLS_AVAILABLE` is a UI feature flag only (whether the option is offered),
  not a functional gate - see `docs/MTLS.md`

### Path RBAC checks (`/internal/mtls-rbac/{route_id}`)

Routes with mTLS path rules run a Caddy `forward_auth` subrequest against the
panel. The subrequest carries the client certificate's serial and fingerprint
in headers the node sets, so the endpoint must be sure the caller is a node the route is
actually placed on - reaching it from somewhere inside the mesh CIDR or from a
configured trusted proxy is not proof of that.

Each check therefore carries a panel-issued token:

- the token is `HMAC-SHA256(HKDF(APP_SECRET, "mtls-rbac"), node_id || route_id)`,
  written into **one** node's Caddy config next to the route it belongs to;
- the panel verifies it in constant time and then re-reads placement from the
  database, so a route that moved to another node stops being checkable from the
  old one without waiting for a config push;
- a check with no token, a token minted for another route, or a token from a
  node that no longer serves the route is refused with 403.

`MTLS_RBAC_ALLOW_UNSIGNED=1` accepts token-less checks. It exists only for the
upgrade window on a fleet whose pushed config predates signed checks (the next
push adds the token) and logs a warning on every accepted request; leaving it on
keeps the old "anyone on the mesh may query the RBAC oracle" trust model.

---

## Post-quantum

The threat is harvest-now-decrypt-later: traffic recorded today, decrypted once
a quantum computer exists. Key exchange is therefore hardened and signatures are
not (a signature only has to be unforgeable when it is verified).

- TLS, panel and edge: hybrid X25519MLKEM768 offered by default. CI fails the
  build on a `GODEBUG` that disables ML-KEM or a `CurvePreferences` in non-test
  Go code, and the release pipeline probes the freshly built edge image by
  digest before the `edge`, `latest` and semver tags are created: one that
  cannot negotiate it is never published.
- WireGuard has no hybrid mode, so both planes use a 32-byte `PresharedKey`
  mixed into every handshake: the panel-node mesh (automatic on join, one-time
  rekey script for older nodes) and customer tunnels (automatic once the node's
  agent declares support on its peer pull; an agent that does not, on a node
  with PSK-bearing peers, is refused rather than handed a peer set it would
  apply without the keys).
- Per-host PQ-only enforcement is opt-in and rejects clients without ML-KEM.
- Certificates, ACME account keys, OIDC tokens and image signatures stay
  classical - blocked upstream, and outside the harvest-now threat model.

Full detail, verification commands and rollout order: [POST_QUANTUM.md](POST_QUANTUM.md).

---

## Node ingest endpoints

Node agents authenticate with their per-node token (`caddy_nodes.agent_token_hash`,
SHA-256, header only - never a query string). Authentication alone is not
attribution: what a node may *write about* is scoped to the routes that node
serves, which is the anchor placement plus any active-active fan-out peer in
`route_node_assignments`.

- **Access log** (`POST /internal/access-log`): each batch resolves against an
  index of the authenticated node's own routes. Hosts match the primary domain
  and proven aliases only, and the longest matching `path_prefix` wins, so
  several path-routed routes on one domain are told apart. The panel host from
  `APP_URL` takes precedence over exact and wildcard tenant matches. Panel and
  unmatched lines are dropped. Malformed lines do not interrupt a batch.
- **WAF events** (`POST /api/node/waf/events`) use the same host reservation.
  The panel derives the source node from the bearer token and resolves the
  route server-side. Unmatched events remain available to unrestricted admins
  and are excluded from surge alerts. Each serving node has its own retention
  limit. Former nodes share a limit per route, separate from events with an
  unknown source node.

Both stores strip query strings under `/auth/` and `/api/wg/`. Migration 00183
also removes stored `/auth/` queries. Historical access logs lack a host field,
so their original route attribution stays unchanged. WAF events already stored
for the panel hostname remain visible under their original route attribution
until retention removes them.

The property both uphold: a stolen node token can lie about that node's own
traffic, and cannot touch another node's or another tenant's history.

---

## WAF

Requires `WAF_MODULE_AVAILABLE` Caddy module. When enabled:
- Emitted as a WAF handler at the front of the route handler chain
- WAF log events stored in `waf_events` table with route, IP, rule ID, and timestamp
- Admin can view WAF events per route

---

## Rate Limiting

Redis limits apply across panel replicas. Password failure counters, the
public POST limit and the per-process verification pools group IPv6 clients
by /64 and use individual IPv4 addresses.

| Scope | Limit |
|-------|-------|
| Panel and portal password failures | 10 per email and client IP in 15 minutes, shared across both forms. |
| Public POSTs, including second-factor verification | 60 per IP per minute. A live panel ticket exempts OTP delivery. |
| `/internal/ask` (on-demand TLS) | Per IP on cache misses. Above the limit, only names in the snapshot of eligible primary domains, verified aliases and configured WSS hosts receive a live check. |
| API key requests | Per key, set on key record (RPM) |
| AI assistant | Per IP per minute, plus [one active reply and an optional daily limit per client user](SPEC.md#ai-assistant) |

Exceeding the time-based limits on public POSTs, API key requests or AI
assistant requests returns HTTP 429 with a `Retry-After` header. Password
failure limits and the `/internal/ask` limit return HTTP 429 without that
header.

After 50 failures for one email across IPs in 15 minutes, the portal
lowers the limit to 3 failures per client IP for that email, including
failures already counted. It delays allowed attempts by two seconds
before taking a password verification slot. The panel retains its limit
of 10 and delays attempts only when CAPTCHA is disabled. The email count
alone never blocks sign-in from another IP.

Password failure counters use a fixed-size digest of the matched address
or, for unknown accounts, the submitted address. Password throttling
remains best effort during Redis outages.

---

## Audit Log

All write operations by admins and clients are logged to the `audit_log` table:
- Actor user ID (and impersonator ID if active)
- Action type and target entity
- Source IP
- Timestamp

The application never deletes individual audit rows. It changes them only for
a GDPR erasure, which replaces the user's email address, older addresses of the
account and linked sign-in addresses with `deleted-user-<id>@hpg.invalid`. It
blanks the IP and user agent of the user's own rows and of refused sign-ins with
those addresses, and removes the details of their API keys. Refused sign-ins name
no account, so they are changed only between the user's first and last logged use
of the address, and only if nobody else used it in that time. Rows that may
belong to another account stay unchanged. The `gdpr.delete` entry and the
deletion log identify the user by ID only. Copies already sent to a SIEM or
stored in backups are not changed.

A single bulk-purge exists (`POST /admin/audit/clear`, super_admin + CSRF only): it
wipes the table and, in the same transaction, writes an `audit.cleared`
tombstone recording the actor, IP, user agent and purged row count - so a
clear cannot itself go untraced. For tamper-evident retention beyond this,
ship audit rows to an external append-only sink.

---

## Caddy Admin API - known limitation

**Caddy's admin API has no authentication of any kind.** Anything that can open a
TCP connection to it can `POST /load` and replace the entire configuration of
that node - every route, every tenant, every certificate on it. There is no
token, no password and no client certificate in front of it.

The security model is therefore **network reachability only**:

- On the manager stack, `:2019` is reachable inside the compose network
  (`CADDY_ADMIN_URL: http://caddy:2019`) and the compose file deliberately never
  publishes the port to the host.
- On a remote node it is published on **host loopback only**
  (`deploy/remote-node/docker-compose.yml` binds `"127.0.0.1:2019:2019"`), and
  the node-agent fronts it with an authenticated proxy on the node's WireGuard
  address (`:2021`). Nodes deployed before 1.5.2 published `"<wg_ip>:2019:2019"`
  and are reachable from anything on the control-plane mesh until migrated -
  `server doctor` flags each one.

Two of the critical findings closed in 1.4.4/1.4.5 were paths into that API from
tenant-controlled configuration, not from the network:

- a `reverse_proxy` in a route's custom Caddy JSON pointed at `127.0.0.1:2019`;
- an L4 stream whose destination was a node's WireGuard address on port 2019.

The mitigations are the custom-handler allow-list
([ROUTES.md](ROUTES.md#4-custom-caddy-json-allow-list-and-quarantine)) and the
stream infrastructure deny set (above). Both are compensating controls. They
narrow the paths that reach the admin API; they do not authenticate it.

### Removing the port entirely

Both controls above screen *addresses*. The endpoint itself can be taken off
TCP instead: Caddy accepts a filesystem socket as its admin endpoint
(`admin unix//sockets/caddy-admin.sock|0666`, verified against the pinned
2.11.4), and the panel or the node-agent reaches it over a shared volume. There
is then no address for anything to name - inside the Caddy process included,
which is the one place no network boundary can help.

This is opt-in per node (`HPG_CADDY_ADMIN_LISTEN` plus
`HPG_CADDY_ADMIN_LISTEN_NODES`), verifiable with `server doctor` and the
agent's own doctor before the published port is removed, and reversible. The
rollout order is in
[MULTI_NODE.md](MULTI_NODE.md#moving-a-node-off-the-tcp-admin-port).

Caddy can dial a socket upstream as well as listen on one, so a socket path
remains something the config format can express. The panel emits every
tenant-controlled target through `net.JoinHostPort`, which cannot produce that
shape, and `caddyapi.ScreenDialTarget` rejects any upstream that is not a plain
host:port.

### Closing it per node: the agent's admin proxy

A node can now put its node-agent in front of the admin API, so reaching a port
is no longer authorization:

```
panel ──(bearer key, over the WG mesh)──▶ node-agent ──(127.0.0.1)──▶ Caddy admin API
```

- The key is per node, generated by **Enable tunnel** / **Rotate**
  (`/admin/nodes/{id}/tunnel/enable`), stored encrypted in
  `caddy_nodes.admin_proxy_key_enc`, and shown once with the other agent
  credentials. The panel sends it as a bearer token on every admin call; the
  agent compares it in constant time.
- The agent also enforces a method+path allow-list covering exactly what the
  control plane does - `POST /load`, `GET /config/...`, `POST /config/.../routes`,
  `PATCH`/`DELETE` on `/config/...` and `/id/route_<n>`, `POST /souin-api/...`.
  Partial writes to the config root or the `admin` block are refused. A leaked
  key therefore still cannot `POST /stop`, `/adapt`, or patch the node's admin
  configuration directly - but it can `POST /load` a whole config, admin
  listener included, because that is how the panel migrates the listener.
  Treat the key as equivalent to the panel's access to that node and rotate it
  if it leaks.
- It refuses to start bound to `0.0.0.0`, and refuses a key shorter than 32
  characters, rather than serving something that only looks authenticated.

It is required for remote nodes: the panel refuses to register a node whose
API URL is a raw remote `:2019`, in `/admin/nodes` and in `POST /api/v1/nodes`.
Set it up with `HPG_ADMIN_PROXY_LISTEN` + `HPG_ADMIN_PROXY_KEY` on the agent,
then point the node's API URL at the agent and publish Caddy's admin port on
host loopback - see
[MULTI_NODE.md](MULTI_NODE.md#12-authenticating-the-nodes-admin-api) for the
order, which matters.

Pushing to a node is authenticated by default. A node is pushed to over an
unauthenticated admin API only where there is no network to authenticate over
(loopback, a unix socket, the manager's own compose bridge) or where an
operator has ticked that single node's migration-window allowance. A key that
is present but will not decrypt (a restore under a different `APP_SECRET`)
fails the push instead of falling back. Two separate controls exist, and they
are not interchangeable:

- **`caddy_nodes.allow_unauthenticated_admin`** - the per-node allowance for
  the push itself. It is the **Allow pushing to this node over an
  unauthenticated admin API** box on the node's edit page, off for every node
  registered from this version on. Nodes that had no key when the column was
  added were grandfathered on so an upgrade does not stop a fleet mid-flight.
  Issuing or rotating a key leaves the direct URL subject to this allowance.
  Direct remote requests carry no proxy key. The panel clears the allowance
  when it selects the proxy endpoint with a decryptable key, before the request.
- **`HPG_ALLOW_UNAUTHENTICATED_NODE_ADMIN=1`** on the panel - re-opens
  *registration* of a legacy API URL while a fleet migrates. It authorizes
  nothing at push time.

`HPG_ADMIN_PROXY_PORTS` (comma-separated) declares the port(s) a deployment
runs the node-agent admin proxy on when it is not the documented `2021`, so a
node registered on that port is recognised as the authenticated path. The
auto-join script still onboards a node on the direct path (its agent, and
therefore its key, only exists after tunnel-enable). `server doctor` prints an
`admin API auth` row per node so the remaining ones are visible.

**Still outstanding.** Until a node is migrated, treat reachability of
`<wg_ip>:2019` as equivalent to root on that node and keep the control-plane
mesh restricted accordingly. Caddy's own `admin.identity` + `admin.remote`
(mTLS between panel and node, no proxy in between) remains the stronger end
state; the agent proxy is what gets authentication in front of the API today
without changing how nodes are deployed.

---

## Known Limitations

- No row-level encryption on route records (hostnames, upstreams stored plaintext in MariaDB)
- OIDC provider tokens are not revocation-checked after initial login
- **Caddy Admin API has no authentication of its own.** A node whose agent
  fronts it (see above) is authenticated by the panel-issued key; a node that
  has not been migrated still depends entirely on who can reach `:2019`
- API keys are bound to the owner's authorization epoch and `is_active`, so a
  privilege change or disable invalidates them on the next request (1.4.6)
- A quarantined L4 stream cannot be released from the panel; it must be
  recreated or cleared in the database
- City-level GeoIP is not loaded but Country-level data is processed
- SMS OTP security depends on the third-party SMS provider's delivery integrity
