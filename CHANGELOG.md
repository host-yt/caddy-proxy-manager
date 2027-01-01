# Changelog

All notable changes to this project. Format: [Keep a Changelog](https://keepachangelog.com).

## Versioning

Semantic versioning, decided by what a release actually contains:

- only fixes or security work -> **patch** (1.5.0 -> 1.5.1)
- anything under `### Added` -> **minor** (1.5.1 -> 1.6.0)
- upgrade notes that need manual operator work -> **minor**, or **major** if
  something that worked stops working

Minor numbers are not decimals: 1.9.0 is followed by 1.10.0, and 1.x can run
indefinitely. 2.0.0 is reserved for a break that forces every operator to act -
a config or API format change, a removed feature, an upgrade that needs more
than `docker pull`.

Released versions are immutable; tags and image tags are never renumbered.
This policy applies from 1.5.0 onward. Earlier history does not follow it
consistently - 1.4.2, 1.4.3 and 1.4.9 shipped features as patch releases - and
is deliberately left as published.

## [Unreleased]

**Plan a maintenance window.** Follow the [upgrade notes](#upgrade-notes)
before replacing any containers. Run the candidate panel's doctor before
startup and check SQLite integrations for 64-bit service IDs.

### Security

- **New panel passwords** are checked against a bundled offline list of common
  passwords, in addition to the minimum of 12 characters. This covers the
  installer, signup, reset, access portal password, staff, client and
  reseller forms, `recover-admin` and the API, which returns 400. Existing passwords keep
  working.
- **Self-registration** requires CAPTCHA when it is enabled. The limit of one
  attempt per minute and IP is now shared by all panel replicas through Redis,
  covers an IPv6 /64, and returns 429. Registration returns 503 while Redis is
  unreachable.
- A **GDPR erasure** no longer keeps the original email in its audit entry or
  in the deletion log. In earlier audit entries it masks that address, older
  addresses of the account and linked sign-in addresses, and removes the IP
  from the account's own rows and from refused sign-ins with those addresses.
  Audit details of the account's API keys are removed. It also removes access
  group memberships, saved filters and cached API responses. Migration 00210
  does the same to the audit log for users erased earlier and clears the
  addresses in the deletion log. This cannot be undone. Rows that may belong to
  another account are left unchanged, including refused sign-ins outside the
  time in which the log shows the user with that address.

- The SMS number can no longer be changed while SMS 2FA is on: turn it off
  first, which asks for your password. Impersonating admins cannot save the
  client account page.
- Manual certificate import refuses expired certificates and ones that do not
  cover the linked host, and stores certificate blocks only.
- The access portal now sets `X-Forwarded-User` and `X-Forwarded-Email` for
  the backend and removes client-supplied copies.
- mTLS path rules call the panel at the address each node can reach.

- mTLS path rules also apply regardless of letter case and to the directory
  itself; new rules must start with `/`.

- Cloning a host now keeps its extra Basic Auth users, mTLS path rules and
  path block rules. Check hosts cloned earlier.

- The tunnel installer is not served when `APP_URL` holds characters a shell
  would interpret.
- Without `INSTALL_TOKEN`, continuing past the **install wizard** welcome page
  requires a loopback connection, a loopback Host and no forwarding headers.
  The wizard accepts only the original active super admin's credentials
  when resuming an installation.
- Outside `APP_ENV=development`, the panel requires an HTTPS `APP_URL` and
  enforces Secure cookies for sessions and challenges. Plain HTTP requests
  to `/auth`, `/admin` and `/app`, including provider callbacks, return 403
  unless a trusted proxy reports HTTPS. Admin redirects with status messages
  stay on local paths.
- The panel reads all `X-Forwarded-For` lines from trusted proxies right to
  left. IPv4 and bracketed IPv6 hops can include ports. An invalid or empty
  hop before the visitor leaves the proxy IP in use. `APP_TRUST_REALIP_HEADERS`
  applies only to trusted proxies with an absent or fully trusted chain.
  Approved, enabled mesh nodes can relay visitor IPs for logging and limits
  on portal paths only. Relay approval alone does not enable these extra
  headers.
- Panel, portal and API responses default to `Cache-Control: no-store`,
  including CSV exports.
- **Panel and portal password sign-in** ignores email case but requires the
  stored spelling, including accents. Public auth forms accept 64 KiB and
  login addresses up to 254 bytes. Both forms share a limit of 10 failures per
  email and IP in 15 minutes. IPv6 clients share a /64. After 50 failures
  for one email in 15 minutes, the portal delays checks by two seconds and
  cuts the per-IP limit for that email to three. The panel keeps the limit
  of 10 and adds the same delay when CAPTCHA is off. Password throttling
  remains best effort during Redis outages.
- Per process, the panel and portal each allow two to four simultaneous
  password or recovery code checks, using up to 512 MiB combined at default
  Argon2 settings. Only one check per IP can run or wait across both.
  The wait for a slot is at most 2.5 seconds. Busy checks return 429
  without charging an attempt.
- **Second-factor checks require Redis** and share 10 attempts per account
  in 15 minutes, with five per panel ticket and three per portal challenge.
  Success resets the account counter. Recovery codes require four groups
  of four lowercase base32 characters, separated by hyphens. Verification
  counts toward the public POST limit of 60 requests per IP per minute.
  During 2FA, only panel OTP delivery with a live pending ticket is
  exempt. SMS enrollment requires Redis and shares the login
  cooldown of one minute and 10 sends per account per UTC day. Enrollment
  also allows 10 per number per day. Failed sends count.
- Changing or resetting a factor or changing an enrolled SMS number clears
  trusted devices and pending panel challenges. Sessions and API keys stay
  valid for factor changes alone. If Redis cannot delete a session at logout,
  the panel signs the user out everywhere while keeping API keys valid.
- **Self-registration** starts with email only. Follow the 30-minute link
  and enter the same password of at least 12 characters twice. Staff
  activation skips pending signups. Confirmation retires sibling links
  and activates the account only if its authorization epoch is still zero,
  preserving suspensions.
- Completing a reset or invitation verifies the current address. Changing
  a login email clears verification, outstanding links, sessions, device
  trust and API key access. Password reset and mailbox verification require
  CAPTCHA when enabled and share four background delivery workers. When
  all four are busy, requests return 503 with `Retry-After: 30` before
  issuing a token. The one-minute cooldown per account still applies if
  delivery fails. The portal remains CAPTCHA-free.
- An emailed password reset or staff password replacement removes passkeys
  and provider links, revokes API keys and ends sessions. The panel refuses
  both operations for roles barred from password sign-in. SSO-only mode
  also blocks client invitations and blocks non-admin portal passwords
  when GitHub or Google login is available. `admin` and `super_admin` retain
  password access.
- **Panel SSO** prefers linked identities. Matching by email requires
  a verified local address. A different identity from the same provider
  needs an explicit link. Enrolled TOTP, email or SMS codes require a local
  challenge on an email match, which leaves the provider unlinked.
  SSO jump links also honor enrolled factors and accept only `client` by
  default. All other roles, including `support` and `api`, require
  `sso_jump.allow_admin_login=1`.
- For a new client without enrolled codes, the **first automatic provider
  link** by email retires the password, passkeys, outstanding links, sessions
  and API keys. To keep them, sign in first and link the provider under
  Account. Unlinked clients with unknown SSO history can complete an
  email match with an enrolled local code without linking. Those without
  local codes need an explicit link.
- **Adding a passkey or linking a provider** requires confirmation in the
  original session. Impersonated sessions cannot add login methods.
  Confirm with your current password when password sign-in is available.
  Failed password confirmations count toward login limits. Passwordless
  and SSO-only users can leave confirmation blank to request a five-minute
  email code. This needs SMTP and Redis and shares the email OTP cooldown
  and daily allowance. A wrong code consumes the confirmation.
  Use the account forms. Direct `?link=1` links no longer start linking.
  The panel emails the user when a method is added
  and prevents removal of the last usable panel login. New passkeys must
  be discoverable and require a PIN or biometrics.
- Only a `super_admin` can change admin 2FA enforcement. With enforcement
  on, admins and resellers whose only factor is a passkey must use it for
  local sign-in, jump links and first provider matches. Already linked
  providers still work. The grace period applies only without a factor.
- **Access portal** password and social sign-in require a live protected
  route, a current group grant and any enrolled local code. Portal login
  never links providers. Sessions and challenges belong to the original
  hostname, including aliases. OAuth handoffs are single-use. Expired
  challenges return to the original path for a fresh access check.
- **Admin search** shows only the caller's API keys except for
  `super_admin`. Restricted and reseller admins see only relevant nodes'
  public endpoints and health on the map. Fleet totals, load, mesh details
  and raw push and purge errors require unrestricted scope. Scope edits
  preserve assignments outside the displayed list of up to 1,000 clients.
- **SFTP and FTP(S) backups** require the password again when changing the
  host, port, user, host key, connection security or private network access.
  Leave it blank to keep it when changing only the path, name or enabled state.
- Clients and scoped admins must prove **domain ownership** by DNS TXT,
  including for imports and provisioning calls. Each service can have
  one pending claim per domain and path. Pending claims consume capacity.
  Successful primary proof removes competing pending routes and their
  settings for that exact domain and path. A verified domain or alias
  reserves the name across paths against other tenants. Changing a domain
  or path in the client or scoped admin form requires fresh proof. Renaming
  an unverified draft generates fresh proof even for platform admins. DNS
  verification and SSL retry return 409 in the API for missing TXT proof or
  competing ownership. Legacy alias approval rechecks names and ownership.
- **Forward auth** strips incoming copies of configured SSO identity
  headers even outside the protected paths. Only successful auth responses
  supply those values to backends. Cookie and Authorization remain available.
  Custom headers require literal names. Caddy controls `X-Forwarded-For`
  and ignores stored overrides.
- **HTTP and stream destinations** are checked against
  panel, database, Redis, node and mesh addresses. Approved node public
  addresses stay reserved while disabled. Management IPs are reserved
  even before approval. Panel, Redis and database service names are reserved
  on every port, their resolved IPs on the service ports. Checks use the
  connected MySQL TCP endpoint, including wizard overrides. SQLite and
  socket-only connections reserve no database TCP endpoint. Ordinary
  private backends remain supported.
- Each node reserves its configured customer tunnel subnet even when
  disabled. Services can use only peers assigned to their client on the
  serving node. This covers all plans, overrides, pools, proxy paths, SSO,
  resolvers, DNS answers and streams. Only an unrestricted `super_admin`'s
  own client, with both outside reseller scope, may use another client's
  peer. Unassigned addresses are unavailable to everyone.
- To create **customer tunnels**, resellers need a granted node group.
  Clients and client-scoped admins need an active service in the group.
  Every HA node must qualify. Existing tunnels keep their placement. With
  Redis, the client portal allows five creation attempts per client per
  minute. Deleting a peer holds its address until that node loads a full
  configuration built after deletion (00177, `customer_wg_ip_hold`).
- The agent checks customer tunnel INPUT and FORWARD isolation on every
  poll. By default, if it cannot install or verify isolation, it takes the
  interface down or clears local peers and retries on later polls. The
  panel keeps the peers. With a WSS port configured, a failed firewall
  update stops WSS in `auto` mode. In forced WSS mode the agent exits
  with code 5, even if existing rules still protect UDP.
- Nodes explicitly declaring `rate_limit` limit `/wg-tunnel*` to 30 requests
  per visitor IP every three seconds. In the node editor, enable **Override
  fleet defaults for this node** and confirm all installed modules. With
  the override off, ordinary routes inherit fleet defaults. Older forms
  preserve existing declarations.
- **Reseller package grants** apply to scoped admins and clients in the
  panel, API, Nginx Proxy Manager imports and FOSSBilling, even on global
  service plans. Check pools and features before adding hosts, widening
  paths or listener matches, changing ports or raising plan RPM limits.
  New routes need `ssl` by default, wildcard certificates need both
  `wildcard` and `dns01`, and streams need `l4`. Widening effective stream
  access through allow or deny ranges also requires `l4`. Host and stream
  saves recheck client scope. Custom egress also requires the current
  service plan's permission. Missing feature grants return 403 in the API.
  A reseller without a package has no aggregate limits and no feature grants.
- After a package downgrade, existing use can continue or shrink. Unrelated
  edits keep an unchanged wildcard zone regardless of case. RDP prefix
  comparisons also ignore case. Narrowing a location subtree to its base
  path is allowed. Re-enabling a disabled member of a weighted pool
  requires `weighted_lb`.
- Nginx Proxy Manager imports and previews require self-provisioning and
  use the group of the lowest-ID eligible approved, enabled node.
- Client, service and actual domain totals apply even to platform operations,
  self-provisioning and transfers. With overselling off, increases in
  allocated plan capacity must also fit. Internal host plans count actual
  domains only. Services require a global plan or one owned by the client's
  reseller. Switch incompatible services to global plans before transfer.
  A reseller cannot edit a plan used by another tenant.
- **Deleting users, clients, services, routes or certificates** cleans up
  dependent records and links. Deleting a route removes basic-auth accounts
  and detaches manual certificates. Client deletion removes the login,
  services, routes, streams and peers together, releases capacity and queues
  node updates. Manage staff logins under Users. Moving a service to a new
  client clears access logs and rollups, detaches WAF history and keeps only
  global and destination-client portal groups. Protected routes without
  valid grants deny access.
- The panel attributes **access logs and WAF events** to routes served
  by the reporting node at the time, caps future timestamps and strips
  queries under `/auth/` and `/api/wg/`. Ambiguous records go to
  `telemetry_quarantine` outside tenant views, rollups and alerts.
- The panel discards new access records for its own hostname and keeps
  panel-host WAF events as unmatched events for unrestricted admins.
  Historical access records and previously attributed panel-host WAF
  events retain their original attribution until retention removes them.
- The API reference loads Scalar 1.89.0 with an integrity check. CI and
  release scans use a pinned image digest.

### Changed

- Users who never picked a theme no longer get dark by default: the panels
  follow the system setting. A theme picked earlier is kept.

### Fixed

- The AI assistant's system summary counted backup storage as 0 bytes.
- **Admin -> API keys -> View all** no longer comes back empty: on SQLite always,
  on MySQL/MariaDB when sorted by creation date.
- The API reference (`openapi.json`) matches the served routes: service delete
  is listed at `DELETE /api/v1/services/{id}` (and no longer claims a 409 for
  active routes, which are deleted with the service), route listing at
  `/api/v1/routes`, and the node PSK rekey endpoints and the form variant of
  the WireGuard bootstrap download are documented. A test now fails on drift,
  and CI runs the SQLite end-to-end scenario.
- Admins who are not super admins no longer see forms and buttons the panel
  refuses (sign-in, mail, SMS, WireGuard, mTLS, SSO jump and instance
  settings, global access groups, test alert, impersonate, deployment mode); they can now name
  the owning client when creating an access group, and must link a manual
  certificate to a route.
- With the panel set to Polish, much more of the English left in the page
  templates and inline scripts (mTLS, access logs, manual certificates, two-factor
  setup, NPM import, confirm dialogs and more) is now translated.
- With the panel set to Polish, page titles in the top bar, the dashboard
  "needs attention" list and the node detail header and summary cards are now
  translated.
- `/readyz` returns HTTP 503 within two seconds when a dependency check stalls.
- SMTP, AI and branding settings save completely or not at all. A failed write
  now reports an error.
- Nginx Proxy Manager imports accept both `true`/`false` and `1`/`0` flags.
- Host export respects the group filter.
- Access log retention deletes in batches and runs at startup, then hourly.
- Webhooks retry after 1, 5 and 25 minutes and survive a brief database error.
- The database pool alert counts only connections in use.
- Sign-in, password reset and verification messages follow the chosen language.
- UDP streams now reach their upstream over UDP. The generated node config
  did not name the network, so the proxy dialed the upstream over TCP.
- Automatic failover moves eligible TCP and UDP streams to healthy peers in
  their failover group. Recovery and fleet-wide refreshes include nodes that
  serve only streams.
- Certificate probes check the primary and assigned peers of each route,
  with independent results and retry schedules for each node.
- Automatic failover in an `active_active` node group no longer drops the down
  node from the route: it gets the route back as soon as it returns.
- A backend that stops answering in a pool of two or more is now skipped and
  the request retried, including with sticky and hash policies. Such pools use
  a 3s dial timeout and eject a backend for 10s after a connection error,
  unless the route sets its own values.
- Upstream weights now work by default on the lite profile and fresh `.env`
  files, which silently fell back to plain round robin. Set
  `WEIGHTED_LB_AVAILABLE=0` to keep the old behaviour.
- A node added to an `active_active` group, or a group switched to that mode,
  now receives the group's existing routes (within its route capacity).
- A Caddy node restarted between two health probes gets its config back within
  about 30 seconds instead of at the next 5-minute drift check.
- DNS steering matches IPv6 addresses regardless of how they were typed.

- TCP streams with several backends now retry another one, and unreachable
  backends are taken out of rotation.
- WireGuard over 443: the `.env` block and agent compose example now set
  `HPG_WSTUNNEL_BIND_ADDR`. Without it Caddy could not reach wstunnel.
- **`hpg-restore` printed MariaDB steps for SQLite backups.** It now follows the
  dump's dialect, and `docs/DEPLOY.md` describes restoring a panel backup.
- **Stopping the panel cut requests after 10 seconds.** The compose files now
  set `stop_grace_period: 45s`; add it to a custom stack file. Backup jobs left
  "running" by a restart are marked failed after two hours.
- **Restored backups kept wrong timestamps.** On SQLite every date column came
  back in a form SQLite cannot parse or compare; on MariaDB `TIMESTAMP` values
  moved when the dump was replayed from a session outside UTC. Archives made
  before this fix still carry the problem: take a new backup after upgrading.

- API: repeating a reseller, policy, plan or node pool update with unchanged
  values no longer fails on MySQL (Terraform apply did this).
- API: an unknown `reseller_plan_id` is rejected instead of leaving the
  reseller without limits, and updating a missing reseller package returns 404.
- API: duplicate names and in-use deletes return 409 on SQLite.
- FOSSBilling: a retried client order with the same `external_ref` returns the
  existing client.
- Nodes with thousands of hosts receive their configuration again: a build for
  10000 hosts took minutes and missed every push deadline, and now takes about a
  second. Slow configuration writes are no longer reported as failed after 10
  seconds.
- The install wizard no longer interrupts database migrations after 10 seconds.
  On a slow disk that left a half-migrated database that no retry could finish.
- A login flood no longer makes admin pages slow or takes a healthy panel out of
  rotation through `/readyz`.
- The host list, dashboard and node pages stay fast as traffic history
  grows; the host list used to come back empty. The first start after
  the upgrade builds an index on `log_rollups`, which can take a few minutes on
  a large history.
- The user list is split into pages.
- The country lookup cache no longer grows with every visitor address.
- Support users land on the infrastructure map after sign-in instead of a 403
  page, can open the WAF events they were already allowed to read, and can
  manage their own account, 2FA, passkeys and linked sign-ins.
- Menus and pages no longer show resellers, client-scoped admins and support
  links or buttons that end in a 403.
- **WAF events** opens from the menu for unrestricted admins and support.
- The clients CSV export works on SQLite.
- Resellers and client-scoped admins can save client filters.
- Panel errors show a page with a way back instead of a line of plain text.
- Opening the panel root of another role redirects to your own start page.
- Result messages on **Settings** sections (instances, SSO jump, mTLS, custom
  fields) are shown again.
- List filters, sorting and paging survive row and bulk actions.
- The client portal remembers the chosen palette after a reload.
- **Settings in `.env` that the compose files did not name never reached the
  panel**, among them `REQUIRE_ADMIN_2FA`, `AUDIT_SIEM_WEBHOOK`, `CAPTCHA_*`,
  `EXTERNAL_UPSTREAM_ALLOWLIST`, `CADDY_ACME_STAGING`, `APP_INTERNAL_HOST` and
  `ALERT_*`. All stacks now pass them. `.env.example` no longer lists variables
  that nothing reads (SMTP, OIDC and others are set in the panel).
- ACME email and staging saved in the panel survive a restart.
- The node join script checks for Docker Compose v2, a running Docker daemon
  and free ports 80/443 before it uses the join token. Joined nodes run the
  edge image and start Docker after `wg0` at boot.
- The documented `app_data` backup command used a volume name that does not
  exist by default and archived an empty volume.
- Container logs are rotated, and the panel and databases get enough time to
  stop. Optional memory limits: `APP_MEM_LIMIT` and others in `.env`.
- Caddy starts when `CADDY_ACME_EMAIL` is not set.
- `install.sh -- remove` also stops background loops that lost their pid file.
- Caddy uses the resolved visitor IP for empty rate keys at publish time
  and for limits imposed by a plan. The editor and API still save
  `{http.request.remote.host}` by default, which can group visitors behind
  a proxy. Plans with an RPM cap retain recognized IP keys and `static`
  on enabled limits. Other keys use the visitor IP until the cap is removed.
  Panel and forward-auth requests receive the resolved IP in `X-Real-IP`.
- `RATE_LIMIT_ASK_PER_MIN` counts only uncached TLS decisions. Over budget,
  eligible primary domains, verified aliases and WSS hosts in the shared
  snapshot still get a live check. Remote nodes use `APP_URL` for TLS asks
  when `APP_INTERNAL_URL` is unset, local or the bundled `http://app:8080`.
- An installed panel stops on database reconnect or migration failure.
  Startup logs give a reason without printing raw database or URL errors.
  Retrying the wizard's database step reconnects tunnel, SMS and AI services.
- Invitations and the GitHub and Google callbacks shown in Settings use the
  runtime `APP_URL`. Authorization and token exchange use the same callbacks.
- Failed host, import and stream creation rolls back any new service.
  Cloning requires self-provisioning permission, current grants and free
  node capacity. Clones start disabled without aliases, custom JSON, invalid
  upstream headers or extra WAF directives. Check the allocated port, save
  the domain, verify the fresh TXT challenge and enable the host. Expiring
  hosts cannot be cloned.
- Internal proxy creation, cloning and upstream port edits check the actual
  destination and port against infrastructure reservations. If the upstream
  changes during an API port edit, refresh and retry after a 409.
- Successful TXT verification releases all competing claims' node slots
  for the same domain and path. **Retry** reports newly verified domains.
- API route updates preserve concurrent edits to omitted fields. Internal
  proxies require a free port within the service range. Disabled drafts
  reserve ports. Suspension also stops verified routes awaiting DNS checks.
  Resume restores only routes disabled by suspension and returns unverified
  ones to `pending_dns`. Expiry cleanup preserves renewed routes.
- Caddy publishes protected hosts, manual certificates and host TLS policies
  with a full node reload. An unreadable linked certificate or key stops
  publication. Pushes to one node are serialized across replicas and retry
  unfinished work without discarding newer changes.
- HTTP backend DNS lookups use up to 16 workers, three seconds per name
  and five seconds per node build. The panel checks every answer and
  prefers a stable IPv4 address unless IPv6 is requested. It caches
  successes for 30 seconds and failures for a minute.
  On failure it rechecks the previous pin. A refused primary or SSO target
  returns 503 and logs `route.blocked_target`. A failed proxy path stays
  blocked. Refused pool members drop out. A usable HTTP pool takes priority
  over a stored resolver. An empty pool falls back to the checked primary.
- Stream DNS lookups have a separate six-second budget with eight workers.
  An interrupted refresh may reuse earlier answers after screening them
  again. A completed lookup failure closes the affected route until retry,
  including RDP prefixes that would otherwise reach the default listener.
  A configured stream pool replaces the primary. Only pool members are
  checked and used, with no fallback to the unused primary.
- Failover and its preview account for healthy capacity, existing standbys
  and usable local tunnel peers. Alert-driven failover can move a bound
  route to a sibling with a usable HA peer. Periodic automatic failover
  skips routes with primary tunnel bindings. Health checks restore missing
  standbys. A locally blocked admin connection marks health unknown and
  cannot by itself trigger failover. DNS steering keeps the last address
  until a healthy replacement is confirmed.
- **Node drain and decommission** save progress across restarts (00195).
  Draining nodes keep management access while new route and stream
  placements, failover and background pushes skip them. A completed drain
  disables the source. If interrupted, retry the operation on the source
  to finish the handoff, rollback or cleanup before disabling or deleting
  the node. The API returns 409 when a migration blocks node deletion or
  an attempt to disable a draining node.
- WAF retention now keeps 10,000 events per route per reporting node and
  20,000 unmatched events per node. Former nodes share a separate limit
  per route. Pre-00183 events have their own unknown-source allowance.
  `waf_attack_surge` shares a threshold and cooldown per route
  across nodes and aliases. Webhooks include `route_id` and use the route
  domain for `host`. SQLite error-rate alerts now count partial failures.
- Access and WAF forwarders resume from saved offsets across restarts
  with retained, uncompressed rotations. Access retries preserve the original
  batch, targeting 1 MiB. Records exceeding the 8 MiB read window and
  incomplete final lines of rotated files may be skipped. WAF ingest
  returns 503 for retry when route attribution is unavailable.
- Agent statistics reports contain at most 256 peers and 64 KiB each.
  The panel counts each known peer once per report. Incomplete lookups
  return 503.
- Customer key rotation measures age from creation or the latest rotation.
  Unfetched-key alerts include links issued in the rotation second.
  `node-join.sh` refuses an existing `wg0` or configuration and checks the
  loaded fingerprint. If PSK confirmation is uncertain, `node-psk.sh` keeps
  the new key. Check the panel and retry if pending.
- Scheduled backups retain their deadline across restarts and leader changes.
  Changing the interval replaces the saved deadline. A new leader runs
  overdue work. Orphaned temporary files older than two hours are removed
  even when scheduling is off.
  Retention keeps successful backups until that destination has a replacement
  within the window. Restore drills select the latest successful local backup.
  SQLite restores preserve retired service IDs. MySQL dumps respect
  `max_allowed_packet` and report a row too large to restore.
- `POST /api/v1/clients` returns both `id` and `user_id`. Terraform retains the
  client ID even if the first read fails and supports older panels.
- Refreshed the Caddy 2.11.9 builder and the Debian Bookworm slim image
  used by the PSK integration node.

### Added

- **IP allowlist for API keys** (admin and client): limit a key to chosen
  IPv4/IPv6 addresses or CIDR ranges when creating it or later. Calls from
  other addresses get the same `401 invalid token` as a bad key and are
  audited as `api_key.ip_denied`. Existing keys keep working from any address.
- **Recover a locked-out administrator** from the server with
  `/app/server recover-admin`. It sets a new password, removes second factors,
  passkeys and linked sign-ins, marks the e-mail as unverified for SSO, ends
  sessions and revokes API keys. No SMTP or
  manual SQL needed, see
  [Troubleshooting](docs/TROUBLESHOOTING.md#lost-admin-password-or-second-factor).
- **Account -> Active sessions** in the admin panel and client portal lists
  where you are signed in, including access portal sessions, and ends one
  session or all others. API keys and the current session keep working.
- **Settings -> Security -> Idle timeout** signs users out of the panel after
  5 to 1440 minutes without activity. Off by default; super admins only.
- The impersonation banner shows when the impersonation ends.
- Polish versions of the confirmation and error messages that clients and
  resellers see in the panel and on the sign-in pages.
- Password, verification, code and notification e-mails in English or Polish,
  in the recipient's language. Migration 212 adds `users.lang`, filled from the
  panel language at the next visit.
- The admin and client panels follow the system light/dark setting, also when
  it changes while the page is open. The account menu has a System / Light /
  Dark choice.
- The route API exposes load-balancing and health-check settings. Admin keys
  can set them when creating or updating a route.
- The certificate alert now also fires when a served certificate is close to
  expiry and has not been renewed.
- **Shared certificate storage** for multi-node groups, off by default. A
  super admin sets a separate Redis under **Settings -> ACME / TLS** and opts
  nodes in on their edit page: they then share certificates and answer each
  other's HTTP-01 and TLS-ALPN-01 challenges (migration 00207). Needs this
  release's edge image, which adds `caddy-storage-redis`. Every opted-in node
  can read every private key in the store. See
  `docs/MULTI_NODE.md#shared-certificate-storage`.
- **Settings -> Alerts** sets where alerts go: e-mail, SMS number and Telegram
  chat and bot. Saved values override `ALERT_ADMIN_EMAIL`, `ALERT_ADMIN_PHONE`,
  `ALERT_TELEGRAM_CHAT_ID` and `ALERT_TELEGRAM_BOT_TOKEN` without a restart.
  Only a super admin can see or change them.
- The test alert waits for the result and shows it for every channel.
- New `backup_failed` alert: one critical alert for each failed backup or
  verification, including runs interrupted by a restart. While every channel
  fails, it is sent again after the cooldown for up to 24 hours.
- **Redesigned lists** in the admin panel and client portal: hosts are grouped
  by domain, lists filter while you type, dropdowns are searchable, countries
  show flags, and the tables fit phone screens better.
- A plain UDP stream (match mode Any) can listen on 80 or 443, for example to
  carry WireGuard through networks that only allow web ports. Only a super
  admin can put a stream there. Existing
  installs must add `"80:80/udp"` to the Caddy service's `ports` to use 80/udp.
- A host proxied by Cloudflare (orange cloud) no longer stays in pending DNS:
  if its ownership is already proven it goes live and is marked "Behind
  Cloudflare", with SSL mode and client IP advice. Unreviewed legacy domain
  claims (`review_required=1`) stay held. The badge refreshes only when the DNS
  check runs again.
- **Clients -> Edit -> AI chat access** and `ai_chat_enabled` on the client
  API. Chat stays on by default (00184). Disabling it blocks new chats and
  messages while preserving transcript access and deletion. Admin chat is
  independent. Tools respect client scope. After reading logs or WAF events,
  they finish the current batch and allow only a text response. Only panel
  paths are clickable in replies.
- **Settings -> AI assistant** can cap messages per client user per UTC day
  (`ai.client_daily_limit`, maximum 2147483647). Blank or 0 allows unlimited
  sends without accumulating daily usage. Sends require Redis and only
  one reply can stream per user. Setup failures refund the reservation.
  With a cap, a message counts once the provider request starts, even on
  failure or deletion.
- Client chat limits include existing conversations. Each user can keep
  100 conversations of 200 messages each. At 199 messages, the thread
  refuses another send to reserve room for the reply. Inputs are limited
  to 16 KiB. The provider receives up to 40 prior messages totaling 64 KiB.
- **Settings -> WireGuard** sets the tunnel limit per client per node
  (`wireguard.max_tunnels_per_client_per_node`, maximum 2147483647,
  0 for unlimited). Missing or malformed values default to 256.
  Pending, active and revoked peers count, each HA member on its own node.
  Lowering the limit keeps existing tunnels.
  An admin must delete a peer to free its slot. Address allocation wraps
  through the IPv4 pool, removing the previous 2,000-attempt limit.
- Reseller packages and Terraform support the `egress` grant for custom
  outbound IPs. The service plan must also allow it. Migration 00180 grants
  it to Unlimited. Migration 00185 enables external origins only on global
  `npm` plans named exactly `_admin-self` or `_admin-self-<node_group_id>`.
  Downgrading leaves this grant in place. If both names are taken, new
  internal plans use `_admin-self-0-<node_group_id>-<n>` and still count
  only actual domains toward reseller capacity. Reserve these names.
- **Verify your email for SSO** on the login page works with registration
  closed and in SSO-only mode. Active users confirm within 30 minutes and
  then sign in separately. Where portal passwords are allowed, passwordless
  OIDC clients can set an **Access portal password** under Account. Enter
  the same password of at least 12 characters twice and confirm with the
  linked identity in the original session. Setup keeps the link
  and invalidates reset links. The password also works on the panel where
  password sign-in is enabled.

### Upgrade notes

#### Before starting the upgraded panel

- **Back up the database first.** Migration 00210 masks the audit rows of users
  erased earlier (GDPR), and that cannot be undone.
- **Stop every panel replica of the old version before starting the new one.**
  An old replica can still write the original address of an erased user. Start
  one new replica and let it finish before the others. Migration 00210 reads the
  whole audit log, so the first start can take longer. A replica that waits more
  than a minute stops with "another panel instance is running the database
  migrations"; start it again afterwards.
- **Scripts that create clients or resellers through the API** must not send a
  common password such as `password1234`. The API now refuses it with 400.
- **Review `.env` before using the new compose files.** Values that were
  ignored so far take effect, for example `REQUIRE_ADMIN_2FA=1`,
  `CADDY_ACME_STAGING=true` or `ENABLE_AUTO_FAILOVER=1`. Compare with
  `docker compose -f deploy/docker-compose.yml --env-file .env config app`.
- **Check your `app_data` backups** if you followed the old backup command:
  list the archive with `tar tzf` and make sure it is not empty.
- **Run the candidate image's `/app/server doctor` against the installed
  database.** Doctor reads database settings from the environment independently
  of the wizard's saved configuration. Verify the database and migration
  version. For SQLite, set `DB_DRIVER=sqlite3` and point `DB_SQLITE_PATH`
  at the installed file inside the container. Resolve stored route, tunnel,
  WAF and node access issues first. The leader automatically republishes
  configuration about ten seconds after startup.
- **Check SQLite integrations for 64-bit service IDs before provisioning.**
  Migration 00189 rebuilds `services` with `AUTOINCREMENT` and preserves
  existing IDs. Migration 00190 raises the next ID to at least
  281474976710656 (2⁴⁸). Check billing adapters, external databases and
  any integration that stores service IDs.
- **Before upgrading FOSSBilling installations**, pause provisioning,
  suspend and delete hooks, including retries. [Update the adapter and
  reconcile subscriptions](docs/INSTALL.md#fossbilling) before the panel.
  Give every service a stable, nonblank reference unique within the client
  (128 characters maximum), including suspended and terminated services.
  Backfill `external_reference` with `PATCH /api/v1/services/{id}`.
  Send `external_ref` on creation and URL-encode both `client_id` and
  `external_ref` on suspend and delete. Matching is byte-exact, including
  case and spaces.
- Blank or oversized provisioning references return 400. For duplicates,
  the panel prefers active services, then suspended services, choosing
  the lowest ID within each status. Creation retries return 200 with the
  existing service ID or 409 if only terminated matches remain. Missing
  or mismatched hook references return 404 for in-scope services.
  Out-of-scope services return 403.
- **Check production HTTPS.** Set an HTTPS `APP_URL` without credentials.
  If a proxy terminates TLS, include its immediate address as seen by the
  app in `APP_TRUSTED_PROXIES` and have it overwrite `X-Forwarded-Proto`
  with a single `https` value for HTTPS requests. Production enforces
  `SESSION_COOKIE_SECURE` and `SESSION_COOKIE_SECURE_STRICT`. Use
  `APP_ENV=development` for local HTTP testing.
- **Impersonation now ends after one hour**, also for impersonations already
  running during the upgrade. The admin then has to sign in again. Until now
  it lasted as long as a normal session (12 hours).
- Match provider registrations to the exact public callback URLs. GitHub
  and Google use `APP_URL` plus `/auth/github/callback` or
  `/auth/google/callback`. Recreate the app after environment changes.
  Save the HTTPS OIDC redirect separately, since changing `APP_URL` leaves
  it intact. Redirects must be absolute HTTP(S) URLs without credentials
  or fragments.
- OIDC discovery and saving SSO-only settings require valid HTTPS
  authorization, token and signing-key endpoints. Token and key hosts
  must pass outbound checks. The key endpoint must return usable signing
  keys.
- **Check sign-in first.** Test SMTP, Redis and an alternate factor for
  staff using legacy passkeys. Older keys with user verification can still
  work after a password. Use standalone passkey sign-in after upgrade before
  relying on that key as the last login method (00191). Check that clients
  can sign in before enabling SSO-only mode. Save OIDC with passwords
  enabled, complete an OIDC login including 2FA, then enable SSO-only mode
  with the secret field blank. Discovery alone is insufficient. Repeat
  after changing the client, secret, callback, scopes or sign-in policy.
- **Before 00192**, run doctor with the intended SSO-only policy in place.
  Stop if the database or inventory check fails or `clients: SSO-only upgrade`
  is missing. For each listed client with no provider link and unknown
  SSO history, verify passwordless access and arrange linking in Account
  or [independently verified recovery](docs/INSTALL.md#panel-oauth-and-oidc-through-migration-192).
  A registered passkey alone may still require a password.
- **Prepare the stack.** Follow the [production upgrade steps](docs/DEPLOY.md#production-upgrade-steps).
  Keep the `TRIGGER` privilege on the panel database for the MySQL/MariaDB
  app account. Startup checks it and restores missing triggers. SQLite
  needs no grant. Keep `MARIADB_ROOT_PASSWORD` on the host and database
  service. Doctor checks it with a host environment file, and the app
  container needs no copy. Set `INSTALL_TOKEN` for Compose or any
  installation behind a proxy. Purge previously cached CSV exports from CDNs.
- Update copied Compose files along with the images. Standard Compose and
  Portainer pass `DNS01_AVAILABLE` to the app with a default of `0`. Lite
  fixes it at `0`. Portainer now accepts `APP_INTERNAL_URL`, defaulting to
  `http://app:8080`.

#### Mesh and agent preflight

- **Upgrade the app and WireGuard sidecar together.** All three bundled
  stacks pass `APP_PORT` to the panel (1–65535, default 8080). Forwarded
  IPv4 traffic from the mesh is limited to replies and TCP callbacks to
  the manager's mesh IP and published `APP_PORT`. The default
  `APP_BIND_HOST=127.0.0.1` cannot receive mesh callbacks. Publish a
  reachable listener restricted to the intended sources. Protect host
  input and IPv6 separately.
- Check remote ask and ingest URLs and preserve node source IPs. For
  remote portal callbacks, explicitly pass `APP_INTERNAL_HOST` and
  `APP_INTERNAL_PORT` into the app container with a reachable destination.
  The bundled stacks omit both variables, leaving the default `app:8080`.
- Reserve the IPv4 mangle and filter chains named `HPG-WG0` for the
  sidecar. It flushes existing contents. Legacy hooks allow only forwarded
  replies until the panel renders updated hooks at startup or on its
  60-second refresh. Address or firewall hook changes restart `wg0`.
  Peer-only changes sync live. Restart the sidecar if a firewall reload
  removes its rules.
- **Before replacing any containers**, run the candidate agent image with
  [`-tunnel-preflight`](docs/MULTI_NODE.md#customer-tunnel-firewall) on
  every agent host with its real environment, host networking, `NET_ADMIN`
  and JSON-capable iproute2. Resolve any interface, key or firewall failure
  first. Preflight checks the configured private key even if the interface
  is absent. `HPG_POLL_INTERVAL` must be a positive duration.
  `HPG_WG_INTERFACE` rejects leading hyphens, `.`, `..`, `all` and `interfaces`.
- Bundled agents default `HPG_REQUIRE_NFTABLES` and
  `HPG_ALLOW_UNFILTERED_TUNNELS` to `0`. This still suspends unprotected
  peers. `HPG_REQUIRE_NFTABLES=1` overrides the external firewall exception
  and can abort initial setup with exit code 3. Only for
  externally enforced and verified INPUT and FORWARD isolation, use
  `HPG_TUNNEL_TRANSPORT=udp`, `HPG_REQUIRE_NFTABLES=0` and
  `HPG_ALLOW_UNFILTERED_TUNNELS=1`. WSS needs nftables.
- Standard, Lite and Portainer default `HPG_WSTUNNEL_BIND_ADDR` to
  `172.18.0.1`. Match it to Caddy's `host.docker.internal` gateway.
  Standalone agents fall back to the tunnel gateway and then loopback.
- Keep `HPG_AGENT_STATE_DIR` writable and persistent. Restrict access to
  it and its backups. Pending `.hpgpos` files can contain raw access-log
  records before panel redaction. Retain uncompressed log rotations and
  allow disk space for them.
- **Check node access.** Verify join fingerprints and public
  addresses before approval. Start the agent admin proxy, restrict direct
  Caddy access to loopback and save `http://<wg-ip>:2021` as the node API
  URL to schedule a push. `HPG_ADMIN_PROXY_PORTS` replaces the default
  list, so include `2021` explicitly to retain it. URLs without a port
  use 80 for HTTP or 443 for HTTPS in this check.
  `HPG_ALLOW_UNAUTHENTICATED_NODE_ADMIN=1` permits legacy registration only.
  Direct pushes carry no proxy key and still need the per-node allowance
  even after key issuance. Selecting the proxy with a usable key clears
  that allowance before the first request.
- **Check customer tunnels.** Enabling or rotating requires a valid subnet
  CIDR and a normalized endpoint of at most 255 bytes. Remove surrounding
  whitespace. Use decimal ports from 1 to 65535 without leading zeros and
  bracket IPv6 when specifying a port. Missing ports use the listener port.
  Validate stored primary and HA endpoints before rotation or download.
  A failed download endpoint check returns 500 and leaves the one-hour
  bootstrap token usable.
- Ordinary startup refuses a different or missing key on an existing
  interface. For [server key rotation](docs/MULTI_NODE.md#rotate-a-customer-tunnel-key),
  **record and independently verify the old public key before selecting
  Rotate**. Stop the agent, select Rotate and install the newly displayed
  credentials. Run `-rotate-from-public-key <old-public-key>` once, skipping
  this command if the host interface is absent. Repeat preflight, recreate
  the agent and reinstall customer configurations.

#### Route checks before startup

- Doctor checks stored tunnel addresses, peer bindings and path matchers.
  Its tunnel inventory does not resolve backend names. Check [DNS and tunnel
  placement](docs/ROUTES.md#7-backend-address-pinning) on each copy. Bind
  HA tunnels to use the local member. A missing required peer can keep
  a route off that node.
- Move or delete stream listeners before a node drain or decommission.
  Drain leaves tunnel-bound anchors and replicas on the source.
  Decommission can remove a bound replica only if another usable copy
  survives. Rebind remaining routes and retry. A referenced peer prevents
  node deletion even when its route runs elsewhere. After a forced partial
  decommission, an offline source may still serve moved routes when it
  reconnects. Keep it out of traffic until its configuration is cleared
  or synchronized.
- A custom resolver alone no longer enables node-side DNS. Only a
  `super_admin` can enable it. A bound backend name otherwise dials the
  local peer. Tunnel nodes pin resolvable names where possible and retain
  exact external origin answers across restarts. Wildcard-only origins
  need public addresses. Ordinary DNS pins are lost on panel restart.
- Move application prefixes overlapping `/hpg-portal` (including shorter
  prefixes such as `/hpg`, regardless of case). Root catch-alls still work.
  After sync the portal takes priority on protected hosts and aliases,
  preserving HTTPS redirects. Conflicting public routes can return 503 on
  reserved paths. Public root catch-alls with a portal destination reserve
  `/hpg-portal/oauth/complete` and can return 503 there.
- Correct [stored route settings](docs/ROUTES.md#editing-and-republishing-older-routes).
  New path matchers and basic-auth names reject braces. Basic-auth names
  also reject colons and control characters. The limit is 128 characters
  in the account list or 64 bytes for the legacy single username. Invalid active
  placeholders, usernames or deny ranges can return 503 for that route.
  Invalid primary domains are skipped, as are individual invalid aliases.
  An invalid SSO host list applies the gate to all hosts. Invalid allow
  exceptions grant no access. Supply positive rate windows even when
  saving disabled limits. Empty windows reset to `1m` and nonpositive
  event counts default to 100. Use 1 to 1,000,000 events, valid probe
  paths and named header or query balancing keys. Invalid stored windows
  fall back to one minute. Invalid probe paths disable active probes and
  invalid balancing keys fall back to round robin. The editor accepts up
  to 50 extra backends per save.
  Leave the sticky cookie secret blank to keep it or explicitly clear it.
- Check **mixed-owner RDP listeners**. Scoped changes require
  default and prefixed streams on a shared port to belong to the same
  reseller or, for client-scoped admins, the same client. Existing listeners
  keep routing. SNI and HTTP Host matchers reject duplicates after
  normalization and accept up to 65,535 bytes of comma-separated normalized
  names. Use unpadded CIDR masks. Stored padded masks are normalized.
  Invalid access or active PROXY protocol trust lists close the stream.
- New **WAF suppressions** require canonical decimal IDs from 1 to 999999999
  or ascending ranges without leading zeros. Stored padded IDs are normalized.
  Zero IDs and reversed ranges no longer apply. Review
  [extra directives](docs/WAF.md#extra-directives). Old group quarantines
  retry immediately. Up to three isolation probes per push change live
  configuration and can temporarily omit extras. The panel resumes across
  pushes (00186), quarantines only the failing route's extras and
  suppressions, keeps base rules active and retries on change or the first
  build after one hour.

#### Drain and restart

Fleet generation advances to 3 while session schema stays at 2. Generation
3 can finish older passkey challenges, but generation 2 cannot finish new
ones. Avoid mixed-version traffic. Remove old replicas that restart after
the generation fence shuts them down.

1. **Pause traffic, route edits, sign-ins and account changes** on all
   replicas. Keep them paused through migration and verification. Repeat
   the SSO inventory before crossing 00192.
2. **Before 00189 or 00193**, keep the old panel and agents running until
   every enabled access and WAF forwarder has [finished rotated files and
   caught up](docs/MULTI_NODE.md#drain-telemetry-before-migrations-00189-and-00193),
   even after deleting the last route. Verify each committed `.hpgpos`
   against the active file. If no forwarders are enabled, confirm there is
   no backlog. Postpone if any agent is offline or behind.
   Drain once for both migrations, or again before 00193 if already on
   00189 through 00192.
3. **Stop all old panel replicas and back up the database.** When crossing
   00189 or 00193, confirm the drain and start **one** upgrading app with
   the embedded runner and `HPG_TELEMETRY_DRAINED=1`. Wait for migrations
   to finish. Keep the flag out of `.env`. Fresh installs and
   subsequent boots need no confirmation.
4. **Recreate the stack without the flag** for all upgrades. Use the same
   panel version on every replica and include the `node` profile where
   enabled.

Allow extra startup time for 00183 on large log tables. It adds
`waf_events.node_id`, leaves historical sources unknown, strips stored
`/auth/` queries and corrects future WAF timestamps. Migrations 00189,
00190 and 00193 track when routes, host and path matches and serving nodes
change. Review and prune quarantined records separately according to your
retention policy (00194).

#### Before resuming traffic

- Review [legacy domain claims](docs/ROUTES.md#upgrading-older-primary-domains)
  in `route_domain_legacy_claims`. Migration 00182 resets proof on some old
  HTTP and TLS routes pending DNS or disabled by suspension with no deployment
  evidence. Claims with only a DNS timestamp retain verification. Review
  ownership for `review_required=1` before resetting proof or resuming service.
  For `proof_reset=1`, publish the TXT value and choose Re-check or Retry.
  A first check creates any missing token. Review retained names before
  enabling them. Resolve duplicate pending claims before downgrading past
  00181.
- **SQLite users must sign in again** (00179). Portal users sign
  in again on each hostname. Request fresh verification, reset and invitation
  links and expect a new trusted-device challenge (00178, 00187, 00188).
- Migration 00188 preserves pending inactive, unverified client signups
  with unused signup links, including expired ones. Renew them through
  `/auth/forgot?verify=1` even after registration closes.
- Migration 00192 recognizes existing links and retained panel SSO evidence.
  Backfill unknown history only with independent proof of earlier panel SSO.
  For SSO-only clients still unable to sign in, follow the [verified linking
  procedure](docs/INSTALL.md#panel-oauth-and-oidc-through-migration-192)
  with writes paused. Verify ownership and the exact OIDC issuer and
  subject before using `scripts/link-legacy-oidc.sql`. Test sign-in over
  public HTTPS before reopening access.
- Migration 00179 recounts node slots and removes orphaned links. Check
  basic-auth accounts, manual certificates, traffic history and mTLS CAs
  where IDs may have been reused. Missing CAs leave enforcement on and deny
  access unless `mtls.fail_open` is set.
- Updated agent images set `HPG_TUNNEL_READINESS=1`. Bundled health checks
  require the agent to create `/run/hpg-tunnel-ready` after fetching and
  synchronizing peers at startup or after suspension. Keep the marker
  writable. Suspension fails these checks even while logging continues.
  Older images retain process-only checks.
- Check that Caddy can reach `HPG_WSTUNNEL_BIND_ADDR` and resync WSS nodes.
  Review host status and fix or recheck quarantined streams with invalid
  matchers or refused destinations. Verify panel readiness, agent health
  and customer connections. Resume traffic and edits only after the
  migration cutoff second has passed.

## [1.19.2] - 2026-12-26

### Fixed

- The customer tunnel installer now works on hosts without systemd (Alpine,
  OpenRC, sysvinit and similar): the tunnel, the WebSocket transport and the
  container DNS sync come back after a reboot. To repair an installed peer,
  remove it and install again with a fresh URL from the panel. The installer's
  dnsmasq config now uses `bind-dynamic` (unless the host already sets
  `bind-interfaces`), so dnsmasq no longer depends on the tunnel being up first.

## [1.19.1] - 2026-12-16

### Fixed

- The WireGuard mesh container starts with host networking in both the
  standard and Lite Compose stacks. Configure IPv4 forwarding on the Linux
  host when needed. Deployments using a copied Compose file should update it
  as well as pulling images ([#402](https://github.com/host-yt/caddy-proxy-manager/issues/402)).

### Security

- Build the panel, node agent, and custom Caddy image with Go 1.27.5. Update
  `golang.org/x/net` for custom Caddy and the Terraform provider to address
  CVE-2026-97044 and CVE-2026-97047.

## [1.19.0] - 2026-12-13

### Added

- Admin -> Settings -> Database (super_admin): switch the panel's MySQL /
  MariaDB connection to TLS without reinstalling. The panel fetches the CA
  the database server presents (or takes a pasted PEM) and shows its SHA-256
  fingerprint to compare; after you confirm with your password it tests a
  TLS connection pinned to that CA and saves it only if the test works. The
  pin also works for servers with a self-signed or auto-generated
  certificate (MySQL 5.7, shared hosting), whose name does not match the
  host. Takes effect when the panel restarts. The backup drill and
  `hpg-rotate-secret` use the pinned CA too.
- `DB_TLS_OFF=true` starts the panel without the saved database TLS setting,
  the way back if the database certificate changes and the panel cannot
  connect.

## [1.18.0] - 2026-12-13

### Added

- Customers can issue a fresh install link for their own tunnel from
  `/app/tunnels` ("New install link"), for example after a WireGuard key
  rotation spent the old one. Keys are unchanged; the action is rate limited.
- With Trust `CF-Connecting-IP` on, the Cloudflare settings page and
  `/app/server doctor` warn that the client IP can be spoofed by a Cloudflare
  Worker on any account unless the origin sits behind Cloudflare Tunnel or
  Authenticated Origin Pulls.

### Fixed

- Tunnel byte counters and last-handshake times were never recorded on
  SQLite installs.
- Purging the cache of a node behind the node-agent admin proxy was refused
  by the agent. Needs the updated node-agent on that node.

- A service plan's rate limit (`rate_limit_rpm`) was stored but never
  enforced. It now caps every route of the plan's services, in requests per
  minute per visitor IP: a route without its own rate limit gets the plan
  limit, and saving a route limit above it is rejected. Needs the
  caddy-ratelimit module on the node, like any route rate limit.
- The route mover that shifts routes off a node down for more than 5 minutes
  ran even with automatic failover switched off. It now obeys
  `failover.auto_enabled` (and `ENABLE_AUTO_FAILOVER` until that is saved),
  like the alert-driven failover already did.
- The node module preflight and the stats module-mismatch list read a
  `rate_limit_rpm` column that routes do not have; they now check the
  route's rate limit switch.
- A stream that was fixed while a push was rendering its old config is no
  longer parked by that stale verdict; the quarantine only applies when the
  stream is unchanged since the config was rendered.
- Access-log and WAF events are attributed to routes that are in
  `pending_dns` (domain verified), instead of being stored without a route.
- The admin failover preview now uses the same route selection as
  auto-failover, so it no longer shows routes as movable that a sibling cannot
  serve (missing SSO/DNS/backend tunnel peer).
- A route whose SSO or DNS tunnel peer is not on a node is no longer pushed to
  that node, where it fell back to public DNS for the IdP or backend name.
- `sso-jump-gen` no longer echoes the shared secret typed at its prompt.
- Deleting a service now removes its routes and the service row in a single
  transaction; a failure leaves the service whole instead of half-deleted.
- Deleting a route unlinks its WAF event history, so a reused route id (SQLite)
  can no longer inherit another route's events.
- Upgrading a node agent to one that sends WAF transaction ids no longer
  re-ingests events the previous version already shipped.
- One-time codes sent before an email change or a 2FA factor change (TOTP,
  SMS, email, passkey add/remove, admin 2FA reset) no longer work: pending
  enrollment codes are cleared and login codes issued earlier are rejected.
- Logout now logs a failed session delete and, when Redis cannot delete the
  session, bumps the account's auth epoch so the session stays dead once Redis
  returns. The cookie is cleared either way.
- Narrowing a service's port range now also counts pool members and proxy
  location rules, not only each route's main port.
- The admin AI chat loads the newest 200 messages of a session with a "Load
  older messages" link instead of the whole transcript.

### Security

- SMS gateway settings (save and "Send test SMS") and the OIDC "Test
  discovery" probe now need a super_admin, like SMTP and OIDC saving.
- The WireGuard endpoint setting must be `host:port` (IP or DNS name, port
  1-65535). A node join is refused, with an error in the panel log, when the
  stored value is not.
- The remaining login, 2FA, portal and node rate-limit counters set their
  expiry atomically, so a Redis hiccup can no longer leave a counter without
  a TTL and lock its caller out for good.
- New `DB_REQUIRE_TLS=true` refuses a plaintext connection to a MySQL/MariaDB
  host that is not local (the panel, the install wizard, the backup drill and
  `hpg-rotate-secret`). Without it such a connection still works and a
  warning is logged on every connect.

### Upgrade notes

- Platform admins (not super_admin) no longer see the Save and Test buttons
  for SMS and OIDC; a super_admin has to make those changes.
- If Settings -> WireGuard holds an endpoint that is not plain `host:port`,
  node joins fail until it is corrected there.
- SMS: gateway URLs (SMSAPI base URL, webhook URL) must be `https://`. The
  settings form rejects `http://`, and a gateway already stored as `http://`
  stops sending (the log says why) instead of sending the token and message
  in clear, even with another provider selected. Change the URL to
  `https://`.
- S3 backups now connect to the endpoint directly and ignore `HTTP_PROXY` /
  `HTTPS_PROXY`. If the panel can reach your S3 endpoint only through an HTTP
  proxy, backups to it fail; allow the direct connection.
- With Cloudflare IP trust on, allow lists (host access lists, maintenance
  allow list, geo-block allow CIDRs) match the visitor's IP, like deny lists
  already did, instead of the Cloudflare edge. Lists that named Cloudflare
  ranges must list the visitors' IPs instead.
- Plans with a rate limit set now actually limit traffic. Routes on such a
  plan whose own limit is higher are clamped to the plan limit (as a 1-minute
  window) on the next config push; routes with no limit of their own get the
  plan limit. Set the plan to `0` for no cap. A changed plan limit reaches
  the nodes at the next drift check (within about 5 minutes); resync the
  nodes to apply it at once.
- Automatic failover: the route mover now honours the failover switch.
  Migration 00176 switches it on for an existing install that never saved
  it, so routes keep moving off down nodes as before; a saved choice is kept,
  and a fresh install starts with it off. If you had saved it off, routes on
  a down node now stay put.
- Routes that use an SSO or DNS-resolver tunnel peer and fan out to nodes
  that hold no peer of that tunnel are now skipped on those nodes (the same
  rule backend tunnel peers already followed). If such a copy was serving,
  give that node a peer in the same HA group or bind the route to a node that
  has one. Migration 00175 adds `stream_routes.revision`.
- Changing a client's email, from the admin panel or the REST API, signs the
  client out everywhere and invalidates any pending verification link sent to
  the old address. Tell clients to expect a fresh login after an email change.
- Logging out while Redis is failing signs the user out of all their sessions
  (auth epoch bump), not only the current one.
- Narrowing a service's port range is now refused while a pool member or
  location rule uses a port outside the new range; move or delete them first.

## [1.17.0] - 2026-12-13

### Security

- Rotating `APP_SECRET` now revokes all API keys; old tokens no longer keep
  working through the legacy hash check.
- `hpg-rotate-secret` uses verified TLS to the database when the saved install
  state or `--db-tls` / `DB_TLS` asks for it.
- The backup drill connects to the database with the install's saved TLS
  setting; with `DB_TLS=true` the install wizard pre-ticks TLS.
- The install wizard refuses cross-origin form submissions, closing CSRF in
  token-free loopback mode.
- The installer's MySQL database name can no longer inject driver options such
  as `allowAllFiles`.
- The installer's SQLite path can no longer escape the app directory through
  percent-escapes or `?`.
- Install wizard pages no longer show saved setup details to visitors without
  the install token.
- Maintenance allow-listed IPs now pass the route's normal gates and reach
  only the screened backend; redirect routes in maintenance never proxy.
- An emptied backend pool no longer falls back to an unscreened primary, and a
  stored resolver can no longer override a screened pool.
- The External-origin DNS exemption now covers only the origin, not the
  route's location or SSO targets.
- The access-portal session cookie is no longer forwarded to application
  backends.
- The External route access bearer is now stripped on location-rule backends.
- Visitor IP bans now match the real client address behind Cloudflare.
- Large cache TTLs no longer crash config generation for the whole node.
- mTLS role callbacks to an https panel now use verified TLS.
- Domain verification no longer applies a proof to a hostname swapped in by a
  concurrent edit.
- Customer DNS/SSL retries and the reconciler no longer re-enable
  operator-disabled routes.
- mTLS and PQ-only routes are activated only together with their TLS
  connection policy.
- A full config push overtaken by another panel replica now rebuilds instead
  of leaving the node on an older config.
- TCP/UDP streams stop when their service is suspended or terminated.
- Admin host creation no longer reuses a service from another node group.
- Unproven aliases no longer reserve hostnames against other tenants.
- Route creation enforces the plan's `max_ports` limit.
- Tunnel-backed routes are served only from nodes that hold the client's own
  tunnel, so traffic can no longer reach another customer's peer after
  failover or on fan-out nodes.
- Routes no longer use a tunnel peer that belongs to another client.
- Rotating a WireGuard key invalidates install links issued before the
  rotation.
- Scheduled key rotation no longer re-activates revoked tunnels.
- A tunnel download racing with revocation can no longer re-activate the
  revoked tunnel.
- Disabling a node's tunnel now removes its customer peers and stops its
  install links from releasing credentials.
- WireGuard control IP and subnet settings are validated, closing a directive
  injection into the root-run sidecar config.
- Proxy and stream backends can no longer target cloud instance-metadata
  addresses `100.100.100.200` and `fd00:ec2::254`.
- Outbound requests (instance sync, SMS gateways, webhooks, SIEM, OAuth)
  refuse https-to-http redirects.
- OIDC requires https for discovery, signing keys and token exchange,
  including every redirect.
- OIDC discovery, signing-key and token responses are capped at 1 MiB after
  decompression.
- Node metrics scraping no longer follows redirects.
- Node metrics parsing no longer keeps per-host label data, which a node could
  use to exhaust panel memory.
- The Terraform provider refuses redirects to another host or to http.
- SMS 2FA enrollment can no longer disable the instance-wide SMS sender.
- Node agent replaces the tunnel firewall table atomically, so a refresh or a
  failed rebuild never leaves customer tunnels unfiltered.
- Node agent skips access-log records larger than its 8 MiB read window
  instead of stalling access-log forwarding.
- Node agent caps WAF event fields and splits batches by encoded size, so long
  URIs can no longer block WAF event forwarding.
- Access-log and WAF attribution only considers served, verified routes, so a
  pending route cannot capture other routes' requests.
- `doctor` (panel and node agent) escapes control characters in its output.
- Host state changes (enable, disable, maintenance, SSL retry, secret
  regeneration) now rebuild every node serving the host, not only its primary.
- Bulk SSL retry no longer re-enables disabled hosts.
- NPM import brings access-list-protected proxy hosts in disabled instead of
  publishing them without protection.
- Self-provisioning no longer reverses a super admin's reassignment or release
  of an admin's own client.
- The internal admin plan can no longer be substituted by a reseller-authored
  plan of the same name.
- Hosts and streams self-provisioned by reseller admins count against the
  reseller's service limit.
- The NPM import report is size-bounded and the import honours its deadline.
- Reject negative route IDs on WAF suppression create and delete, so non-super
  admins can no longer create or delete global suppressions.
- Reject negative route IDs on WAF event purge, so non-super admins can no
  longer erase all WAF history.
- Deduplicate WAF events on the Coraza transaction ID, so bursts of identical
  requests are no longer collapsed and surge alerts count them correctly.
- On SQLite, a route that reuses a deleted route's ID no longer exposes the
  old route's WAF history or inherits its rule suppressions.
- Saving a webhook endpoint with "Enabled" unchecked now actually disables it.
- SQLite backups stay restorable when a stored text value contains a NUL byte.
- Backup schedule intervals that overflow the timer are rejected instead of
  running backups back to back.
- S3 backup destinations no longer inflate gzip-compressed replies without a
  size limit.
- FTP and SFTP backup connections are bound to the operation's deadline, so a
  stalled server cannot block the scheduler.
- The FTP backup control connection is capped at 1 MiB to prevent memory
  exhaustion from oversized replies.
- The panel refuses redirects from node admin APIs, so a node cannot make the
  panel read another admin endpoint's config.
- Plain HTTP now redirects to HTTPS for every route on a hostname that has an
  mTLS route.
- The node-agent admin proxy bounds request-body and idle time.
- The node-agent admin proxy refuses partial writes to the config root and
  admin block.
- Access-portal route resolution requires a proven host match; a malformed
  Host header could previously skip the login.
- Adding or removing an mTLS path rule now redeploys every serving node, so
  the first rule is enforced immediately.
- Tunnel bootstrap rate-limit counters get their expiry atomically, so a
  cancelled request can no longer lock an IP out for good.
- The tunnel status endpoint refuses expired setup tokens.
- Node stats reports count each tunnel peer once, so repeated keys cannot
  inflate traffic totals.
- The tunnel DNS sync helper builds its hosts file in a private directory
  instead of a guessable /tmp path.
- `node-join.sh` refuses join responses that would inject directives into the
  generated WireGuard, compose or Caddy config, and warns on a non-https
  manager URL.
- `node-psk.sh` keeps the new preshared key out of process arguments.
- A committed mesh rekey confirm keeps succeeding after its token expires, so
  a lost response can no longer split the mesh.
- The mesh WireGuard sidecar detects config changes by content as well as
  mtime, so peer removals are not missed.
- Node removals and rekeys keep reaching the mesh interface while mesh mode is
  turned off.
- API keys owned by a support-role user are now read-only.
- The client API can no longer change or delete a staff login linked to a
  staff self-client.
- A route update echoing an enabled backend TLS-verify bypass no longer races
  and undoes a super-admin disabling it.
- Deleting a node clears its Caddy config first when it still serves secondary
  route copies, and refuses if it can't.
- Idempotent API replays now run after scope, owner and source-IP checks.
- Public API docs stay hidden when the visibility setting can't be read.
- API keys whose expiry or rate limit fails to save are discarded instead of
  shown.
- Saving a host as a restricted or reseller admin no longer lifts the
  quarantine on a rejected custom handler chain.
- Service port reservations match backend IPs by address, not spelling.
- Upstream pool and proxy location ports added by restricted or reseller
  admins must fall inside the service's port range.
- Hosts list status totals no longer include other tenants' hosts.
- The new-host DNS check no longer reveals nodes outside the admin's granted
  node groups.
- Migrating a legacy TOTP secret at sign-in no longer overwrites an
  authenticator enrolled at the same time.
- Login email codes are sent to the account's current address, not the one
  cached when the login started.
- Ending impersonation no longer restores an admin session revoked during the
  request.
- Password reset links go to the stored account address, not the typed one.
- Linked SSO identities must match the provider's issuer and subject exactly;
  collation-equal subjects no longer sign in.
- SSO jump logins are refused when the account's role or credentials change
  mid-login.
- The SMS and email code pages no longer accept codes for a disabled factor.
- Panel login checks the password before revealing that an account is disabled
  or SSO-only.
- Cross-origin POSTs to the sign-in and 2FA endpoints are refused, blocking
  login CSRF from sibling subdomains.
- Deleting a service now takes its routes and streams off every node instead
  of leaving them deployed.
- Users of a suspended reseller can no longer manage resources after signing
  in again.
- Backend server and plan listings no longer show other tenants' rows to
  client-scoped admins.
- Clients can no longer set their service backend to another client's tunnel
  address.
- Admin endpoints configured by hostname are now also denied by address as
  stream and HTTP backend targets.
- Concurrent stream saves can no longer reserve overlapping listeners on the
  same port.
- RDP login prefix lists are now length-bounded.
- Password reset links are invalidated when the password is changed by another
  reset or by an admin.
- Self-registration no longer reveals whether an email already has an account.
- Email verification links no longer re-enable an account suspended after
  sign-up.
- Portal logins pending 2FA or OAuth completion are voided by a password reset
  or suspension that happens in between.
- Portal 2FA challenges can no longer be revived past their expiry by a late
  code send.
- Portal return paths reject control characters, fixing an open redirect
  through the OAuth login.
- Portal verification enforces the route the gate protects, so a public route
  on another node can no longer grant access to a protected route on the same
  hostname.
- Suspended resellers can no longer create, edit or delete service plans after
  logging in again.
- The reseller domain limit is enforced on the real route count for every new
  route, whatever the plan type.
- Deleting a reseller keeps its support staff read-only and ends all its
  users' sessions in the same step.
- The AI assistant's scoped audit log only shows actions by the assigned
  clients' own users.
- AI chat messages are saved only to a chat the sender owns, so a reused chat
  ID cannot leak a reply.
- Sending an AI chat message loads only the recent history, not the whole
  conversation.
- AI tool usage is audited even when saving the reply fails.
- Cap the anonymous passkey login body at 64 KiB.
- Bound the HTTP metrics method label to standard methods plus `OTHER`.
- Remove basic-auth users by account id, so stored usernames can't redirect
  admin form submissions.
- HTML-escape alert titles and details in Telegram notifications.
- Neutralize spreadsheet formulas after semicolons and line breaks in CSV
  exports.
- Stop the AI chat Markdown renderer looping forever on empty headings.
- Live host-log streams close within 10s once the viewer's session is revoked
  or they lose access to the route.
- Nodes registered through the API or Terraform with `is_enabled = false` are
  created disabled instead of briefly placeable.
- Redis healthchecks no longer pass the password as a command-line argument.
- `sso-jump-gen` reads the signing secret from stdin instead of requiring it
  on the command line.
- The panel ignores a `CF-Connecting-IP` header that is not a single valid IP
  address.
- Panel client management no longer edits, suspends or deletes admin or
  super_admin logins linked to self-provisioned client records.
- The client scope editor refuses reseller-bound accounts instead of saving a
  restriction that was never applied.
- An admin 2FA reset now also deletes the user's recovery codes.
- SMTP settings can only be changed or tested by a super_admin.
- The saved SMTP password is reused only for the server and account it was
  saved for.
- The services form no longer offers other tenants' backend servers to
  client-scoped or suspended-reseller admins.
- Custom headers, redirect and rewrite targets can no longer copy the
  access-portal cookies or the Cookie/Authorization headers with request
  placeholders. Saving such a value is refused; a route that already stores
  one keeps serving with that placeholder emptied, and the panel logs a
  warning.
- Requests to a route's SSO provider no longer carry the access-portal session
  cookie or an External route's access token.
- Approving a legacy alias or proving an alias by TXT no longer serves a
  hostname another tenant's verified route already serves. An alias removed
  while its proof was being checked stays removed.
- Alert-driven failover no longer moves a route to a sibling that lacks the
  client's SSO or DNS tunnel peer, or whose tunnel is disabled.
- An HA tunnel download no longer includes the leg or preshared key of a node
  whose tunnel is disabled. A failed key rotation keeps the old keys and
  install link.
- Re-enabling a node tunnel while an older agent syncs can no longer hand it
  peers without their preshared keys.
- Stream and backend screening blocks the admin API address on port 80/443
  when `CADDY_ADMIN_URL` has no explicit port.
- The SMTP test send checks and uses the saved password from one settings
  read. Saving with a blank password always checks that the server and account
  are unchanged.
- The backup drill replays dumps without multi-statement execution.
- Portal verification denies when the route a gate protects is deleted or not
  live.
- The existing-account sign-up notice goes to the stored address.
- Panel client edit and delete only act on client logins.

### Fixed

- A route or location rule whose target is refused by screening answers
  503/403 instead of being served by a broader route or the main backend.
- A spread route with an SSO tunnel in an HA group uses the node's own group
  member.
- A pooled self-service route is no longer dropped because its unused service
  backend is foreign.
- Concurrent domain re-checks report "already verified".
  `route.active`/`route.failed` no longer fire for a route disabled
  mid-activation.
- Concurrent route deletes no longer lower node counters twice. Resume can no
  longer revive a service terminated at the same moment. The reseller quota
  uses the client's current reseller.
- Two simultaneous stream edits can no longer keep overlapping listen ports,
  and ordinary stream edits no longer wait on each other.
- Deleting a node that still has streams is refused before its config is
  wiped.
- Decommission and rekey warn when the manager WireGuard config could not be
  rewritten.
- An IPv4-mapped control IP with an IPv6-sized prefix is refused with a clear
  error.
- New SQLite paths containing `%`, `?` or `#` are refused. Existing installs
  keep opening their database file.
- `hpg-rotate-secret` dry run prints counts, and resuming an older version's
  rotation revokes the remaining API keys.
- The bundled `docker-compose.yml` passes `DB_TLS`.
- Linking an SSO identity that differs only by case, accents or trailing
  spaces now fails instead of reporting success.
- AI tool-query audit entries record the impersonating admin.
- Long whitespace runs in AI chat markdown no longer freeze the page.
- The Terraform provider disables a new node on older panels with the flag
  alone.
- The multi-node guide states that alert-driven failover is off unless
  `ENABLE_AUTO_FAILOVER=1`.

### Upgrade notes

- `hpg-rotate-secret --apply` now revokes every API key, as the rotation
  runbook always stated. Run the dry run first to see how many keys are
  affected, then issue replacements in Admin -> API keys.
- Route creation enforces the plan's `max_ports` for new routes. Raise it (0 =
  unlimited) on plans whose services already use more distinct ports.
- Maintenance allow-list IPs now pass the route's normal auth, ACL and geo
  checks like any visitor.
- Location-rule and SSO hostnames on allow-listed External routes are now
  resolved and screened by the panel; a name it cannot resolve, or one that
  points at a blocked address, is refused (a location rule answers 403, an SSO
  provider makes the route answer 503). Use node-side resolution (super
  admin) if needed.
- With Cloudflare trust on, deny lists match the visitor IP instead of the
  edge IP.
- Tunnel-backed routes are served only on nodes that hold the client's tunnel;
  move routes left on other nodes by earlier failovers back, or use HA
  tunnels. A disabled node tunnel drops its peers on the agent's next pull,
  and install links issued before a key rotation stop working.
- If the stored WireGuard control IP or subnet is not a valid IP (or IP with
  prefix), `wg0.conf` is not regenerated until it is fixed in Settings. A
  subnet without a prefix still means /24.
- OIDC identity providers must advertise https URLs for their token and
  signing-key endpoints, not only the issuer. Use Settings -> OIDC -> Test
  discovery to check.
- Proxy and stream backends at exactly `100.100.100.200` or `fd00:ec2::254`
  are rejected. The Terraform provider refuses redirects to another host or to
  http; set `endpoint` to the panel's final URL.
- An admin whose own "admin (self)" client belongs to a different reseller
  than their own must have it reassigned by a super admin on the Resellers
  page before creating hosts. Self-provisioned hosts on new backends count
  against the reseller's service limit, and a reseller-owned plan named
  `_admin-self` must be renamed.
- NPM proxy hosts that used an access list are imported disabled; recreate the
  protection, then enable them.
- FTP and SFTP backups now stop at their time budget (30 minutes per run, 5
  minutes for verification).
- An SSO identity whose stored subject or issuer differs from what the
  provider sends only by letter case, accents or trailing spaces no longer
  signs in. To re-link it, sign in another way (password or passkey), remove
  the old entry under Account -> Linked login providers, then link the
  provider again from that page. Do not just sign in with SSO after removing
  it: an unlinked SSO sign-in matches accounts by email. An account that only
  signs in through SSO needs a password first (Forgot password); while
  SSO-only mode is on, only admins can sign in with a password, so turn it off
  in Settings -> OIDC until those users have re-linked.
- Recovering a host quarantined for its custom handler chain needs a platform
  admin to save it.
- SMTP settings can now be changed or tested only by a super_admin, and
  changing the SMTP host, port, encryption or username requires re-entering
  the password.

## [1.16.1] - 2026-12-13

### Security

- Caddy node image forces `github.com/klauspost/compress` v1.20.4 via xcaddy
  `--replace` (Caddy resolves v1.20.1): CVE-2026-116591 (HIGH, zstd DoS).
- Access portal: the deny and logout redirects are now a host-relative
  `/hpg-portal/login` URL and `back` must be a same-origin path. A
  client-supplied `X-Forwarded-Host` no longer reaches the `Location` header
  (open redirect).
- Theme and language cookies get the `Secure` flag when the request came over
  HTTPS.
- `golang.org/x/net` bumped to v0.65.0 (with `x/crypto` v0.61.0, `x/sys`,
  `x/text`) for the two advisories OSV reported against v0.63.0.
- Dependabot automerge and Caddy pin sync only trust a PR whose head commit
  was pushed by the Dependabot or host-yt-bot account (checked by numeric id).

## [1.16.0] - 2026-12-02

### Added

- Streams: match mode **RDP**. On listen port 80 or 443 an RDP stream shares
  the port with the HTTP/HTTPS sites: RDP connections go to the stream's
  upstream and everything else reaches the sites as before, with no extra port
  mapping. Outbound PROXY protocol, CIDR allow/deny and tunnel upstreams work
  as on other streams. Several RDP streams can share 80/443, told apart by
  the prefix of the login the client sends; prefixes are unique across the
  proxy and the panel suggests a free one on a clash. Ports 80/443 stay
  reserved for every other mode, and a node gets the new listener wrapper only
  while it has an RDP stream on those ports and the layer4 module. See
  docs/DEPLOY.md.

## [1.15.0] - 2026-12-02

### Fixed

- Certificate rechecks of routes that already have a certificate now count
  toward the ACME order limit when the node serves a different certificate
  or none (for example after losing its certificate storage), since that
  recheck can make Caddy order one. A recheck that finds the same
  certificate stays free. Both passes of a sweep now share one limit, run
  one probe at a time and take turns going first, so the 60-orders-per-hour
  bound holds for the whole sweep and neither pass can hold the other back.

### Security

- The panel pushes config to a node only once the node is approved. The
  check sits in the client every push uses: full and per-route pushes,
  resync and cache purge. Clearing a node (decommission) still works on an
  unapproved node, since it only sends an empty config.

### Upgrade notes

- A node with no approval record gets no config, enabled or not. The 1.14.0
  upgrade marked every node that was enabled at the time as approved, so
  this affects a node that was disabled then (for example enabled with the
  old toggle without approval, then disabled again) or enabled later outside
  the panel. Creating or editing a route on such a node now marks the route
  `failed` with "node ... is not approved". Approve the node on the Nodes
  page, then retry the route.


## [1.14.0] - 2026-12-02

Observed certificate status in the route API, a per-host traffic report on
the Statistics page, a paged infrastructure map, node approval hardening,
and a fix for config pushes that could hang a node's Caddy admin API. Read
the upgrade notes: after the upgrade the panel checks every SSL route's
certificate (paced to stay inside ACME rate limits), enabling a node now
requires approval, and the first config push can need one Caddy restart.

### Added

- `/admin/map` pages through clients, 25 per page, and its search runs on
  the server across every client: names, emails, contacts, services,
  backend IPs, hosts, edge nodes and WG peers. Enter searches all pages;
  typing still narrows the page on screen (#153).

- Admin → Statistics has a **Hosts** tab with a per-host traffic report.
  Each host shows requests, response bytes and request bytes for today,
  this month or a custom date range, along with totals for the period. You
  can sort by requests, bandwidth or domain, search by domain, and page
  through results 50 at a time. With several nodes you can also filter to
  one node; a fanned-out host then shows its full traffic under each of its
  nodes, because rollups are not split per node. Day boundaries follow
  `HPG_DISPLAY_TZ`. Every filter is a query parameter, so a view can be
  linked (#169).

- `GET /api/v1/routes/{id}` returns `certificate` (`id`, `status`,
  `expires_at`, `last_error`), the certificate the route's node actually
  serves. Route `status: active` only means the config reached the node;
  `certificate.status: issued` confirms the node serves a certificate that
  covers the domain and is valid now (#168).
  - The panel opens a TLS handshake to the route's primary node with
    SNI = domain. It connects only to approved nodes, through the node
    addresses it stores, never via the public domain.
  - `issued` does not mean publicly trusted. The chain is not checked, so
    staging, internal or custom ACME CAs and self-signed manual
    certificates count too.
  - `id` is the hex SHA-256 fingerprint of the leaf certificate.
    `last_error` is a generic reason such as `handshake timeout`; the
    detail with the node address is shown to admins only.
  - A route without a valid certificate for 30 minutes, or serving an
    expired one, is `failed`. A node that cannot be reached keeps the
    route `pending`. Routes with a manual certificate report that
    certificate.
  - A domain change or node move discards the old result.
  - `/admin/certs` shows the observed certificate status, expiry and error.

### Fixed

- `/admin/map` lagged while scrolling with a few dozen clients and showed
  only the 40 newest (#153):
  - Connection curves are drawn only for lanes near the viewport, and each
    host links to its own service. Before, every service was linked to
    every host of the client, which was both wrong and the bulk of the work.
  - Lanes and inventory rows off screen skip layout and paint, and hovering
    a card restyles only the old and new selection instead of the whole map.
  - A search that fails or times out says so instead of "no client matches".

- A config push no longer hangs a node's Caddy admin API when a WebSocket
  client has stopped reading (#181). Caddy closed the old config's upgraded
  streams synchronously while holding its config lock; a stalled client
  blocked that close, so every later push and `GET /config/` hung, the node
  showed as down and only restarting the Caddy container helped. This is
  upstream caddyserver/caddy#8308, fixed after Caddy 2.11.9. The panel now
  sets `stream_close_delay` (30s) on every `reverse_proxy`, which moves the
  close off the reload path. Side effect: after a push, a WebSocket or other
  upgraded stream opened under the previous config normally stays up for up
  to 30 seconds (external consoles keep their 15 minutes). The fix ships with
  the panel; nodes pick it up on the next config push (see Upgrade notes).

- Dependabot Caddy bumps no longer go red on CI's "caddy image pins disagree"
  gate. `scripts/sync-caddy-pins.sh` (and `make caddy-pins`) now also moves the
  edge image's builder stage to `caddy:<version>-builder@<digest>`, resolving
  the digest with `docker buildx imagetools inspect` (or `CADDY_BUILDER_DIGEST`)
  and failing loudly if it cannot. Dependabot never bumped that line, and xcaddy
  builds whatever Caddy version the builder image carries.

- The `cert_failing` alert never fired on a real ACME failure. It watched
  for routes stuck in `pending_ssl`, which only the bulk action writes, so
  failed issuance left routes `active` with no alert. It now also fires when
  the certificate check marks a route `failed` (#168).

### Security

- Release always re-runs `apk upgrade` in the Caddy, WireGuard and node-agent
  images instead of reusing it from the build cache, so published images carry
  current Alpine security fixes (OpenSSL 3.5.10). Release on `main` had been
  failing its image scan since the Caddy 2.11.9 bump for this reason.

- The Caddy pin sync workflow no longer checks out the Dependabot PR next to a
  write token (OpenSSF Scorecard Dangerous-Workflow). It reads only the pinned
  files from the PR head as data through the REST API, runs main's script on a
  scratch copy, and mints the GitHub App token only for the final step, which
  commits through the Git Data API with the exact CI-tested commit as parent and
  a fast-forward-only ref update.

- Enabling a node now requires approval. The Nodes page toggle refuses to
  enable a node that has not been approved ("approve the node first"), and
  `PATCH /api/v1/nodes/{id}` with `"is_enabled": true` answers `409` for such
  a node. Disabling is always allowed. Fleet-wide config pushes, the push
  outbox, health probes, failover and `doctor` now consider only nodes that
  are both enabled and approved.
- Node join validates addresses. `public_ip` must be an IPv4 or IPv6 address
  that is not unspecified, loopback, link-local or multicast, and
  `public_hostname` must be a DNS hostname. An invalid value gets a `400` with
  the reason and does not use up the join token.
- Resync requires an approved node. A manual resync of a node that has not
  been approved is refused ("approve the node first"), bulk resync skips such
  nodes and reports how many it skipped, and
  `POST /api/v1/nodes/{id}/resync` answers `409`. Resync of an approved but
  disabled node works as before. The Nodes page shows Approve instead of the
  Enable and Resync actions for a pending node.

### Upgrade notes

- The first config push after the upgrade still replaces a config without
  `stream_close_delay`, so it can hit #181 once if a WebSocket client has
  stalled at that moment: the node shows as down and `GET /config/` hangs.
  Restart that node's Caddy container once; from then on pushes carry the
  delay and are not affected.
- Nodes that are enabled but have no approval record (added before node
  approval existed, or enabled with the toggle without being approved) are
  marked approved by the upgrade migration, with their creation time as the
  approval time, so they keep receiving config. As approved nodes they also
  join the WireGuard mesh and can be picked for new routes. Nothing changes
  in who can do what: the roles that could enable a node could already
  approve it.
- A disabled node that was never approved now needs **Approve** on the Nodes
  page; the enable toggle refuses it. There is no API endpoint for approval,
  so an automation that enabled joined nodes with
  `PATCH /api/v1/nodes/{id}` (`"is_enabled": true`) now gets `409` and needs
  an admin to approve the node once.
- Nodes waiting for approval stay disabled.
- After the upgrade the panel starts checking every SSL route, including
  routes nobody has visited yet. Caddy obtains certificates on demand, so
  that first check starts issuance for those routes. No action is needed;
  the checks are paced so they cannot use up the CA's limits:
  - routes that already serve a certificate (the usual case on upgrade) are
    checked without delay, up to 50 per minute, and start no order;
  - at most one check per minute may start an ACME order (a route without a
    valid certificate), i.e. 60 per hour, newest route first. Let's Encrypt
    allows 300 new orders per account per 3 hours (refilling about 100 per
    hour), so this leaves room for real visitors. With many routes that have
    never been visited, the first pass over them takes a while (500 take
    about 8 hours); until checked they read `pending`;
  - a route without a certificate is checked again after 20 minutes, then
    40, 80 and so on, up to every 6 hours.
- Let's Encrypt also limits a registered domain to 50 new certificates per
  7 days across all accounts. Many never-visited subdomains of one domain
  can reach it; the checks issue them at most at the pace above.
- Let's Encrypt allows 5 failed validations per account and hostname per
  hour, and one order can try two challenge types. The panel's checks make
  at most two attempts in a route's first hour and fewer after, so a domain
  whose DNS points elsewhere stays under that limit. Visitors' own
  connections can still start attempts, as before.
- Routes whose domain no longer points at the node turn `failed` after
  30 minutes, and `cert_failing` fires for them. Disable SSL on such routes
  or fix their DNS, or the alert keeps firing.

## [1.13.1] - 2026-11-18

SFTP backups to servers that offer several SSH host keys. No upgrade action
needed beyond pulling the new images.

### Fixed

- SFTP backup destinations failed with "host key mismatch" when the server
  offers several host key types (a Synology NAS offers ECDSA, RSA and
  Ed25519) and the pinned key was not the type the SSH library prefers. The
  handshake now negotiates only the pinned key's type (an RSA key prefers
  rsa-sha2-512/256 and falls back to SHA-1 ssh-rsa only for servers that
  offer nothing else, as before), so the pinned key is the one checked. A
  server that does not offer that type is reported as such, and a key that
  differs is still refused, now with the pinned and presented SHA-256
  fingerprints in the error (#151).

## [1.13.0] - 2026-11-17

Backups to a NAS on the local network, editable backup destinations, and a
go-mail security update. No upgrade action needed beyond pulling the new
images.

### Added

- Backup destinations (SFTP, FTP, S3) can be marked "Destination on a private
  network" to reach a NAS or server on the LAN or VPN (10.x, 172.16-31.x,
  192.168.x, 100.64/10, fd00::/8). Loopback, link-local and cloud metadata
  addresses stay blocked, for the configured host and for FTP PASV
  addresses alike. Without the option private addresses are still refused
  (#148).
- Backup destinations can be edited from `/admin/backups`. Stored passwords
  and keys are never sent back to the browser; leaving a secret field empty
  keeps the stored value (#148).

### Changed

- A backup destination is checked when it is saved (host, blocked address,
  required fields), so a mistake shows up at once instead of at the next
  scheduled run.

### Security

- go-mail 0.8.2 (GHSA-f82v-42xw-72cj, GHSA-w8w6-94hg-2qpm).

## [1.12.0] - 2026-11-16

Terraform catches up with the 1.11 route API, and Dependabot's Caddy bumps
no longer need finishing by hand. No upgrade action needed beyond pulling
the new images.

### Added

- Terraform `hpg_route`: `upstream_scheme` and `upstream_skip_tls_verify`
  ("Ignore invalid SSL on backend"; enabling it needs a `super_admin` key).
- Terraform `hpg_waf_suppression`: a route-scoped WAF rule suppression
  (`rule_id` or `lo-hi` range, optional `reason` and `expires_at`). Import
  as `<route_id>/<suppression_id>`.
- `make caddy-pins` (`scripts/sync-caddy-pins.sh`) moves every stock Caddy
  pin to the edge Dockerfile's version and digest. CI runs it on Dependabot's
  Caddy PRs and pushes the result, so they pass the one-version gate.

### Changed

- Automated PR review runs on demand only, when the `codex-review` label is
  added. The new pull request template asks whether you want it.

## [1.11.1] - 2026-11-15

Security and consistency fixes on top of 1.11.0, plus Caddy 2.11.8 in the
edge image.

### Upgrade notes

- `/api/v1/resellers` and `/api/v1/reseller-plans` now need a `super_admin`
  or `api` key, as `/admin/resellers` always did in the panel. A plain
  `admin` key that managed resellers gets `403 super_admin role required`;
  issue that integration a `super_admin` or `api` key. Nothing else changes.

### Security

- REST API writes apply the panel's validation on every path: host name
  ownership and matcher shape on create, plan gates on host edit, service
  backend, port and placement checks, node and node pool input checks.
  Reseller management needs a `super_admin` or `api` key (see Upgrade notes).
- Node failover preview escapes node names, domains, statuses and reasons
  before rendering them as HTML.

### Fixed

- Access log live tail shows times in `HPG_DISPLAY_TZ`, like the
  server-rendered rows, instead of the browser's local time.
- AI assistant lookups (routes, hosts, audit log) treated `_` and `\` in a
  search term as wildcards, so `my_app` could resolve to `myXapp`. They now
  share the panel's literal-match pattern helper.

### Changed

- Edge image and every stock Caddy pin (lite profile, integration stacks,
  remote node, `node-join.sh`, docs) on Caddy 2.11.8.

## [1.11.0] - 2026-11-15

Route TLS and WAF management over the REST API, plus access-log and SQLite
search fixes. No upgrade action needed beyond pulling the new images.

### Added

- REST API: `upstream_skip_tls_verify` ("Ignore invalid SSL on backend") on
  `POST /api/v1/routes`, `PATCH /api/v1/routes/{id}` and the route read
  endpoints. Enabling it needs a `super_admin` key, like the panel
  checkbox (#132).
- REST API: per-route WAF management - `GET /api/v1/routes/{id}/waf-events`
  (filters and pagination), and `GET`/`POST /api/v1/routes/{id}/waf-suppressions`
  plus `DELETE /api/v1/routes/{id}/waf-suppressions/{sid}` (#132).
- WAF events page: suppressed events get a "Restore rule" action that deletes
  the matching suppression (#132).

### Fixed

- Access log live tail added rows with 6 of the table's 10 cells, so streamed
  entries showed under the wrong columns. The stream now carries protocol,
  bytes and country, and live rows match the table (#133).
- Text search that escapes `%` / `_` used an `ESCAPE` literal valid on only
  one database. On SQLite, filtering WAF events by rule ID, access logs by
  URI or ASN, searching clients, the audit log and API keys, and the AI
  assistant's route/host lookups failed with "ESCAPE expression must be a
  single character"; on MySQL, the AI assistant's audit-log and host
  filters produced malformed SQL. All of them now use one dialect-aware
  helper, and a test rejects new hard-coded literals.
- WAF events covered by a rule-ID range suppression (`942100-942199`) now
  show as suppressed; before, only exact-ID suppressions were recognised.
- The panel's WAF suppress form refuses rule IDs the node cannot apply
  (anything but a number or `lo-hi` range). They used to be saved and listed
  as active while the rule kept firing.

## [1.10.2] - 2026-11-07

Completes the 1.10.0 release. The 1.10.0 and 1.10.1 tags failed the release
vulnerability gate on newly published CVEs, so not all images shipped under
them; use 1.10.2 for all four images. Includes everything listed under 1.10.0.

### Security

- Alpine-based images (edge, node-agent, WireGuard) apply base package updates
  at build time and use a current Alpine 3.24 digest, picking up the zlib fix
  for CVE-2026-85091.
- The edge (Caddy) binary is built with Go 1.27.3 and go-jose 4.1.6
  (CVE-2026-111943, CVE-2026-116587).
- golang.org/x/net 0.62.0 in the panel, edge and Terraform provider
  (CVE-2026-78661).

## [1.10.0] - 2026-11-07

Feature and bug-fix release driven by user reports. Adds REST API control over
upstream scheme, WAF and rate limiting, a per-route access log endpoint and a
configurable display timezone, and fixes host creation and the DNS check for
API-imported services and DDNS nodes. Rebuilt on Go 1.27.3 with patched
dependencies; updating is recommended. No migrations, no manual steps.

### Added

- Route API: `upstream_scheme` on create/patch/get (#118); per-route WAF and
  rate-limit fields (module-gated like the UI) and
  `GET /api/v1/routes/{id}/access-logs` (#117).
- `HPG_DISPLAY_TZ` (IANA zone, default UTC) shows access-log, WAF-event and
  alert timestamps in that zone; storage stays UTC (#116).

### Fixed

- Adding a host for a backend IP shared by several API-imported services picks
  the service whose port range contains the port instead of failing with "port
  not in allowed range" (#120).
- The host DNS check resolves a node's public address when it is a hostname or
  DDNS name instead of always reporting a mismatch (#119).
- Host edit keeps the node name and status in the page header after a
  validation error instead of showing them empty.

### Security

- Images built with Go 1.27.3 (CVE-2026-111943, crypto/x509) and go-jose 4.1.6
  (CVE-2026-116587).

## [1.9.0] - 2026-10-16

Security and reliability release from a full internal code review. **Upgrade
promptly**, especially on shared, reseller or multi-node installs: many fixes
tighten tenant scoping, authentication and node isolation. Several defaults
now fail closed (GeoIP policies, WAF on nodes without Coraza, the plain-HTTP
installer, scoped admins without a resolvable scope). Read the upgrade notes
before updating: migrations 00166-00171 run on start, a new node-agent image
is needed, and a few API and Terraform behaviours change.

### Added

- New clients can be invited by email instead of setting a password (needs SMTP).
- Issued mTLS client certificates have copy buttons and a `.pem` bundle download.
- Stream listen ports can be changed on edit.
- `HPG_DRILL_DSN` points the restore drill at a pre-created empty
  database, for MySQL users that cannot `CREATE DATABASE` (shared hosting).
- `/api/v1/health` reports the real build version.
- Terraform `hpg_reseller.owner_password_wo` (write-only, Terraform 1.11+)
  keeps the reseller owner password out of plan and state;
  `owner_password` is deprecated.
- `POST /api/v1/resellers` accepts the initial `status`, `reseller_plan_id`,
  `overselling_allowed` and `can_create_plans`, applied in the create
  transaction. The Terraform provider sends them on create.
- Terraform `hpg_client.password_wo` (write-only, Terraform 1.11+) keeps the
  client password out of plan and state; `password` is deprecated.
- Webhook POSTs carry `X-HPG-Delivery: <id>`, stable across retries, so
  receivers can drop duplicates.

### Documentation

- Community health files: `CODE_OF_CONDUCT.md`, `SUPPORT.md`, `CODEOWNERS`, release-note
  categories; `SECURITY.md` now names the private advisory channel, supported
  versions and response targets. Issue forms add `needs-triage`.
- `AI_USAGE.md` states how AI coding assistants are used and how their output is
  checked.

### Security

- Tunnel install tokens, webhook signing secrets and issued mTLS keys are shown
  once and never placed in redirect URLs.
- mTLS path rules match the decoded, cleaned request path; the most specific
  rule wins over rule order; unreadable rules block the request.
- Restricted and reseller admins fail closed when their scope can't be
  resolved (lists, exports, world map); only super_admin creates global access
  groups; CSV exports neutralise formula cells.
- Password login carries a CSRF token signed with a key derived from
  `APP_SECRET`.
- The install wizard loads only over TLS or from loopback (SSH port-forward);
  `INSTALL_ALLOW_PLAINTEXT=1` opts out.
- Tunnel and node bootstrap tokens are no longer read from URLs or passed on
  the command line; `/api/wg/*` query strings are redacted from stored access
  logs and WAF events.
- Routes with a country policy deny on a node without GeoIP, and blocking-mode
  WAF routes answer 503 on a node without Coraza, instead of serving
  unfiltered. Only the affected route changes; `waf.fail_open` and the
  per-route geo setting are the explicit opt-outs.
- An undecryptable CAPTCHA secret refuses verification instead of switching
  CAPTCHA off; Telegram errors no longer log the bot token.
- The Terraform provider requires an https endpoint outside loopback, and
  omitted route/plan flags keep the secure server defaults. API route create
  without `ssl`/`force_https` now enables both, as documented.
- The provider release workflow pins actions by SHA with least privilege.
- Backup docs use a read-only `hpg_backup` user with an option file instead
  of the root password on the command line.
- Caddy node image 2.11.4 -> 2.11.7 (builder on Go 1.27.2) with
  `golang.org/x/net` forced to v0.60.0 via xcaddy `--replace` (Caddy resolves
  v0.59.0): CVE-2026-78667, CVE-2026-78669, CVE-2026-97031 (HIGH, DoS). All
  Caddy pins (compose, node-join, docs) moved together.
- API keys with an empty scope list no longer get full access; they now pass
  no scope check, and the admin key form rejects a key with no scope selected
  (#53).
- Customer-issued API keys (`client:read`/`client:write`) can reach the
  customer endpoints of API v1; admin access is not widened (#59).
- A slave panel is read-only on every surface, not only `/admin`; register and
  password reset work on the master only (#52).
- Runtime 2FA enforcement fails closed when the policy can't be read (503 until
  the database answers) and the admin grace window is issued once (#55, #56).
- Public auth POSTs stay rate limited for logged-in sessions, and passkey login
  challenges are throttled (#57, #58).
- Malformed IP allow/trust lists deny instead of allowing everyone; bad entries
  are logged as "invalid CIDR in IP allow/trust list" (#54).
- Auto-failover reserves capacity per route so a single healthy node is not
  overloaded, and plan/reseller domain quotas are checked inside the create
  transaction (#49, #50).

- Revoked mTLS client certificates are refused on the nodes, mTLS roles are
  bound to one certificate (serial + fingerprint), and deleting a CA pushes the
  change to every node that trusted it.
- The forward-auth portal enforces every enrolled second factor (TOTP, SMS,
  email, recovery code). Portal OAuth finishes on the host it started from and
  is bound to the browser.
- SMS/email codes, recovery codes, passkey challenges and TOTP steps are each
  accepted once, also under concurrent requests.
- OIDC issuers must use https (no `localhost` exemption).
- Reseller and restricted admins see only their own clients on the dashboard;
  resellers can place hosts and streams only on node pools their package
  grants; DNS steering is super_admin-only and verified domains only.
- Reseller quotas (clients, services, domains) hold under concurrent creates.
- Node decommission keeps the configured Caddy admin bind and clears the node
  before deleting it ("Force decommission" for an offline node).
- Customer WireGuard peers can only answer connections, not open them to the
  node, its LAN or the internet (needs the new node-agent image).
- L4 streams accept inbound PROXY headers only from listed balancer CIDRs.
- WebSocket requests no longer skip the WAF.
- The backend test pins the address it screened and refuses managed nodes and
  the control plane.
- The restore drill replays only an artifact whose SHA-256 matches its backup
  record and only statements our own dumps emit.
- Secret rotation aborts on any unreadable row, can be resumed after a crash
  at any step, refuses `--apply` without database access and takes the DB
  password from `DB_PASSWORD` or `--db-pass-file`.
- SQLite installs enforce foreign keys; WAL and busy_timeout now apply.
- Auth helper cookies are cleared with HttpOnly/SameSite/Secure; node-token
  mismatches log a hash instead of a token prefix; `hpg-restore` rejects
  non-local archive paths; form integers are bounded to 32 bits; remaining
  Dockerfile base images are pinned by digest; chi and klauspost/compress
  bumped.
- The OpenAPI spec no longer advertises `?node_token=` (it was never accepted).

### Fixed

- Wildcard DNS-01 certificates are actually ordered now: the `*.zone` cert is
  requested as soon as the config loads, and a route can take the alias
  `*.<zone>` to serve every subdomain on that one cert (no per-subdomain
  certificates, no TXT proof for the wildcard alias; platform admins only, on
  a route without a path prefix). Access-log and WAF events for those
  subdomains are attributed to the route. The SSL tab lists which
  DNS-01 requirement is missing, and "Renew certificate now" re-pushes the
  full node config.
- A Cloudflare token in a format the Caddy DNS module rejects (quotes,
  spaces, a `Bearer ` prefix) is refused when saved, and a stored one is
  skipped instead of failing the node's whole config load.
- Host edit shows alias validation errors (invalid or already-used alias)
  instead of re-rendering the submitted value as if it was saved, and opens
  the tab that holds the error.
- The central node-agent now sees the GeoIP database, so country rules filter
  traffic instead of failing closed on the panel node.
- Saving a host after adding a redirect, rewrite or block location works again.
- Editing a stream keeps all its upstreams.
- Creating a webhook without a secret generates one instead of failing.
- The AI assistant's route detail lookup works and includes WAF, rate limit,
  geo and mTLS settings.
- Ops summary counts and chart hours (shown in browser local time).
- Refreshing the page after issuing an mTLS certificate no longer issues another.
- Error toasts stay until dismissed; success shows one notice, not two.
- mTLS CA form picks the client from a list; add-host form uses full width;
  client detail lists every custom field.
- Alert cooldown now applies to rules with changing measurements (stale WG
  peer, error rate, DB pool, WAF surge); they no longer fire every minute.
- Browsers no longer autofill the admin login into webhook, DNS provider,
  backup and other secret fields.
- Dashboard and Stats request counts match and survive node counter resets;
  the 24h chart no longer piles all traffic into the last hour.
- Row action menus stay inside the viewport; the Legacy aliases page renders;
  Settings sections follow the URL hash.
- Placeholders no longer look like saved values; the command palette is
  readable in dark mode; backup destination form shows only the fields for
  the chosen kind and the job list refreshes while a job runs.
- Editing a stream keeps its CIDR lists; creating a stream with extra
  upstreams is all-or-nothing; reissuing a tunnel keeps its key-rotation age;
  a failed PSK clear keeps the rekey token usable.
- Backup schedule saves are atomic; world map totals include traffic beyond
  the first 5000 IPs.
- Access-log ingest is all-or-nothing per batch (503 on a storage error, the
  agent resends), raw rows and rollups are written together, and the agent
  ships ~1 MiB batches. Prometheus samples with timestamps parse correctly;
  live log unsubscribe no longer races publication.
- Webhook deliveries are claimed atomically before sending; WireGuard
  rotation alerts are marked only after they are recorded; alert cooldown
  changes apply without a restart; the Cloudflare settings cache reloads once
  per expiry.
- The client service detail page renders; the status page traffic chart works
  under the CSP; registration states the real 12-character minimum.
- Nodes created through `POST /api/v1/nodes` are approved and receive routes;
  reseller creation from Terraform no longer orphans the tenant on a failed
  read.
- The Portainer external-DB profile publishes the app on loopback so the
  installer is reachable.
- Streams with more than one upstream load on nodes again: the panel now sends
  the load-balancing key caddy-l4 v0.1.1 accepts and no per-upstream weights.
- Terraform resources keep their id when the read right after create fails.
- SQLite installs on Go 1.27 builds: the alert cooldown, the stale restore
  drill alert and the alert page's last-fired time read timestamps correctly
  again (repeat alerts were not suppressed).
- Drain and decommission move a node's active-active/failover replica
  assignments too, without double-counting a destination that already serves
  the route; a drain re-syncs the drained node and rolls back if it can't.
- SSE log and AI chat streams are no longer cut off by the global 30s request
  timeout (#51).
- Auto-failover measures an outage from the last successful probe, so it and
  the `node_offline` alert fire after their grace period.
- Deleted, disabled or un-steered routes no longer leave managed DNS records
  live; DNS steering and alias rechecks cover every route, not the first 500;
  Cloudflare record listing follows pagination.
- Fan-out peers get wildcard DNS-01 credentials, route edits, maintenance and
  basic-auth changes, and fleet/client-wide pushes; replacing an unverified
  route frees capacity on every node.
- HA WireGuard creation is all-or-nothing, and an install token is used up
  only when the config download succeeds.
- A database error while reading stream upstreams or WAF suppressions fails
  the push (the node keeps its last good config) instead of dropping them.
- Tenants can't add a path prefix on route edit when their plan lacks path
  routing; narrowing a service port range is refused while routes use the
  removed ports (API: 409); the OpenAPI spec lists `POST /api/v1/services`
  again.
- Port-range changes and route writes lock the service row, so a concurrent
  route edit can't land outside a narrowed range; an aborted node migration
  re-syncs every destination it touched.
- SSO-created client users get their client record; self-registration is
  all-or-nothing.
- Bulk approve enables nodes; drain/decommission spread routes over peers by
  free capacity and roll back on a failed push; "Send test email" no longer
  saves SMTP settings; multi-key settings saves (OIDC) are atomic.
- Overlapping tcp/udp/both streams on one port are rejected instead of
  silently overwritten; concurrent first-time WireGuard keypair creation can
  no longer store a mismatched pair.
- GDPR erasure is all-or-nothing and also removes phone, OTP enrolment, SSO
  links, passkeys, email verifications, AI chat history and the client's
  display name, notes and custom fields.
- MySQL backups keep binary columns (WebAuthn, TOTP) intact; verification no
  longer poisons later verifications and drills; retention deletes artifacts
  at the destination too; the drill fails on any SQL error or empty core
  tables.
- The install wizard no longer reports completion when the state file can't be
  written; GeoIP refresh reports undecryptable MaxMind credentials as a
  failure; WAF events on external routes with prefix stripping go to the right
  route; the legacy `/api/node/wg/handshakes` endpoint applies JSON reports.

### Upgrade notes

- Portainer/compose installs: add `- geoip_data:/data/geoip:ro` under
  `hpg-node-agent` volumes, or GeoIP rules on the panel node keep denying all
  traffic (fail-closed) or skip filtering (fail-open).
- Migration 00171 adds a short-lived ledger that makes access-log batch
  retries idempotent.
- Stream upstream weights are no longer sent to nodes; saving a stream with a
  weight other than 1 is refused. Remove weights from existing streams on
  their next edit.
- Terraform: move `hpg_reseller.owner_password` to `owner_password_wo`.
- Migrations 00169-00170 run on start: stored `/api/wg/*` access-log queries
  are redacted, and every route's GeoIP policy becomes fail-closed (untick it
  per route to keep serving on nodes without GeoIP).
- Plain-HTTP access to `/install` from a remote address gets 403. Use
  `ssh -L 8080:127.0.0.1:8080`, HTTPS, or `INSTALL_ALLOW_PLAINTEXT=1`.
- Non-browser clients posting `/auth/login` must first GET the page and send
  back `csrf_token` with its cookie.
- Blocking-mode WAF routes on nodes without Coraza answer 503 until the node
  runs the WAF image or `waf.fail_open` is set.
- Old `install.sh?token=` commands prompt for the token; scripts calling
  `/api/wg/*` with `?token=` must send `Authorization: Bearer`. Node scripts'
  `--token` is deprecated in favour of the prompt or `--token-file`.
- API callers relying on omitted `ssl`/`force_https` (routes) or
  `ssl_enabled`/`websocket_enabled` (plans) meaning off must send `false`.
- Terraform: switch `http://` endpoints to https and move
  `hpg_client.password` to `password_wo`.
- Rotate the Telegram bot token if older logs may contain it.
- If every login fails after an `APP_SECRET` change, see
  [TROUBLESHOOTING.md](docs/TROUBLESHOOTING.md#14-every-login-fails-with-captcha-verification-failed).
- The Portainer external-DB profile now binds 127.0.0.1:8080; set `APP_PORT`
  or `APP_BIND_HOST` if that clashes.
- Path rules on mTLS routes: the most specific rule now decides. Review rule
  sets that relied on an older broad rule taking precedence.
- Release the new node-agent image for the smaller access-log batches.
- Migration 00165 gives every existing unscoped API key the explicit scopes it
  effectively had: `client:read,client:write` for customer-owned keys,
  `services,routes,nodes,admin:read,admin:write` for every other owner. Keys
  keep working unchanged; review the migrated keys under Admin > API keys and
  narrow any that should not carry the full set.
- Migrations 00166-00168 run on start: DNS steering record ownership (backfilled
  from existing steering state), a `verification` kind for backup jobs, and a
  per-stream trusted PROXY sender list.
- After upgrading, DNS records the panel created for routes that are deleted,
  disabled, unverified or no longer steered are deleted at the provider on the
  first reconcile pass. Records you created by hand are never touched.
- Streams with inbound PROXY enabled close every connection until their
  balancer CIDRs are entered under "Trusted PROXY senders".
- Release a new node-agent image to every node for the WireGuard peer
  isolation. WebSockets on WAF routes need the v1.8.0 edge image or newer.
- Resellers without a package granting node pools can no longer create hosts
  or streams. Only super_admin can see or change DNS steering.
- An `http://` OIDC issuer stops OIDC login until it is switched to https.
- Until a node receives the new config, mTLS paths with role rules return 403;
  the normal push or drift reconcile clears it.
- Decommission fails if the node can't be cleared; use "Force decommission"
  for an offline node and stop Caddy there by hand. Nodes bulk-approved before
  this release stay disabled until enabled.
- `hpg-rotate-secret --apply` requires the DB flags; `--db-pass` is deprecated.
- SQLite: on first start, rows pointing at deleted parents are purged
  (`sqlite: purged orphan row`) or logged (`orphan row left in place`). Take a
  backup first.
- Restore drills on backups with no recorded SHA-256 fail; take a new backup.
  The first retention run deletes expired artifacts that were left behind.
  Older MySQL backups may hold binary columns in the wrong encoding.
- Portal OAuth sign-ins in progress during the upgrade must be retried.
- Node-token log field `token_prefix` is now `token_fp`.

## [1.8.0] - 2026-10-05

Closes the remaining findings of the September system review and the 1.7.1
audit, and folds in the security fixes merged after 1.7.1 that were never
tagged as 1.7.2. **Upgrade promptly**, especially on shared or multi-tenant
installs: several fixes harden tenant-controlled settings on the node. Also
new: ephemeral external routes over API v1, per-node applied-config state,
a durable push outbox, and a per-node GeoIP gate so one node without the
database no longer rejects its whole config. Read the upgrade notes before
updating; migrations 00159-00164 run on start.

### Added

- **Per-node publish state on the hosts list.** The publish pill used to show
  only the last compile result, so with several nodes it could read
  `published` while a node had refused its `/load`. Each node now records the
  hash and time of its last accepted `/load` and its last push error, and the
  pill reports what the serving nodes actually hold: `published 3/3`,
  `pending 2/3`, `push failed 2/3` (hover for the node and error). Migration
  00163 adds four nullable `caddy_nodes` columns. See
  [ROUTES.md](docs/ROUTES.md#11-route-publish-state).
- **Ephemeral external routes over API v1.** `POST /api/v1/routes` accepts
  `upstream_url` (admin keys, allowlisted https origin, verified TLS, Host/SNI
  set to the origin), `strip_path_prefix` and `ttl_seconds`; expired routes
  stop being emitted at once and are deleted by the leader within ~30 s. The
  external allowlist accepts `*.zone` entries; a wildcard-only match must
  resolve to public addresses and is dialed at the address the panel
  screened (re-checked on every push). `strip_path_prefix` matches only whole
  path segments (`/tok` and `/tok/...`, never `/tokX`). Built for proxying provider web consoles
  (noVNC/KVM) under your own domain. Migration 00161 adds three nullable
  `routes` columns. See [API.md](docs/API.md#external-and-ephemeral-routes).
- **Caddy admin endpoint can run on a unix socket.** A node's admin endpoint
  can be bound to a filesystem socket instead of a TCP port
  (`HPG_CADDY_ADMIN_LISTEN=unix//sockets/caddy-admin.sock|0666`), so it has no
  network address at all. The panel reaches it over a shared volume, a remote
  node through its node-agent, which prefers the socket whenever it is live and
  falls back to `HPG_CADDY_ADMIN_URL` otherwise. Opt-in per node with
  `HPG_CADDY_ADMIN_LISTEN_NODES`; an upgrade that changes nothing else keeps
  the current TCP bind. `server doctor` now prints each node's actual admin
  bind, read back from the node, and `hpg-node-agent doctor` reports which
  transport it is using - check both before removing a published port. Rollout
  order and rollback:
  [MULTI_NODE.md](docs/MULTI_NODE.md#moving-a-node-off-the-tcp-admin-port).
- **A node's Admin API URL is editable** in `/admin/nodes` → node → edit.
  Previously it could only be set when the node was registered, so a node could
  not be repointed at a different admin endpoint without re-adding it.

- **Routes show what the compiler actually did with them.** The hosts list now
  carries a publish state of its own - published, quarantined, rejected, target
  rejected, not emitted - next to the DNS/SSL health pill. A route can be
  "active" and still not be served, and that contradiction is now visible
  instead of only reaching the audit log. Rows that have not been compiled
  since the upgrade read as unchecked, never as published.
- **Portal-protected routes have an explicit public-path list**
  (`portal_public_paths` on the route, editable on the host's portal tab).

### Security

- Third-party images in the `deploy/` compose files (mariadb, redis, busybox,
  caddy, coredns, whoami, integration-test images) are pinned by multi-arch
  digest (`tag@sha256:...`), so a moved tag cannot change what you pull.
- Node registration (admin UI, `POST /api/v1/nodes`, install wizard) refuses a
  single-label API host such as `http://node2:2019`, other than the bundled
  Caddy (`caddy`, `localhost`, the `CADDY_ADMIN_URL` host). Such names were
  treated as bridge-local and skipped the unauthenticated-admin guard.
- Upstream proxy targets are checked to be plain `host:port`
  (`caddyapi.ScreenDialTarget`): Caddy also accepts socket and
  file-descriptor upstream forms, which no address-based screen covers.
- **Route owners could put Caddy placeholders into strings the node expands.**
  Several tenant-editable fields reach parts of the node config that Caddy
  resolves at request time, which reached further than the intended text. Those
  fields now accept only request placeholders; everything else is refused when
  saved, and a route whose stored value is already unsafe is quarantined
  (503) rather than published. Shared nodes should be treated as having had
  their local secrets exposed and rotated.
- **The access portal authorized a hostname, not a route.** One host with
  several routes could be verified against the wrong route's policy. The
  verifier now resolves the exact route the same way the node does, from the
  panel's own gate config rather than anything the browser sends, and refuses
  when the route is ambiguous.
- **Portal protection with nobody granted access served the route publicly.**
  Removing the last grant widened access instead of narrowing it. Protection
  intent alone now denies; the gate is never dropped because the grant set is
  empty. The old implicit public bypass for static-looking paths is gone -
  see the upgrade notes.
- **Disabling a user did not end their portal session.** Portal sessions were a
  separate lifecycle that never saw the account's revocation epoch. They now
  share it and re-check that the account is active on every verification.
- **A read error while compiling could publish a weaker config.** Loading extra
  Basic Auth users and per-path mTLS rules treated a failed read as "no policy".
  Required policy reads now fail the build, so the node keeps its last good
  config instead of receiving one with the protection missing.
- **Forward-auth changed the real request's method to GET.** An authenticated
  POST, PUT or DELETE could reach the backend as a GET. The rewrite now happens
  inside the verifier subrequest, where it belongs.
- **Passwordless passkeys did not require user verification** although the
  session was recorded as MFA.
- **An unauthenticated caller who knew an API key prefix could force expensive
  key-derivation work** before any rate limit applied. The stored HMAC is now
  the verdict, and the legacy compatibility path has its own budget.
- **Suspending a service did not reliably stop serving it, and one entry point
  deleted its routes outright.** Suspend, resume and terminate now have a single
  implementation that every entry point calls - panel, bulk action, REST API and
  the FOSSBilling integration - in one transaction. Route rows are never
  deleted by a suspend, and the compiler independently refuses to emit a route
  whose service is not active.
- **Updating a route through the API skipped the limits enforced when creating
  one.** Update now validates the whole new state against the service's current
  plan and allocation, the same check the create path uses.
- Custom error pages: the background colour was spliced into an inline style
  block unescaped, and the logo link accepted any scheme.
- **A route could make its node resolve a backend name through a resolver the
  route owner controlled.** Panel-side screening was skipped whenever a tunnel,
  a bound peer or a custom DNS resolver was in play, which left the destination
  decided somewhere the panel could not check. The panel now resolves and pins
  those names itself; a tunnel-bound backend dials the peer directly. Choosing
  node-side resolution is still possible, but it is now an explicit super_admin
  decision per route rather than a side effect, and the resolver fields
  themselves require super_admin to set.
- **The SSO provider URL was never checked.** It is a route-owner-supplied
  destination that the node dials, including on an unauthenticated passthrough.
  It now goes through the same destination screening as every other backend, at
  save time and again before publishing.
- **The node admin transport now defaults to authenticated.** A key that cannot
  be decrypted no longer falls back to an unauthenticated connection - the push
  fails instead. Node registration no longer accepts an unauthenticated endpoint
  disguised by a remapped port or a hostname. Existing keyless nodes are
  grandfathered per node and clear themselves once a key works; see the upgrade
  notes.
- **A single bad WAF directive took the whole node down.** One route's rules
  could make the node reject its entire configuration, for every tenant on it.
  A route whose directives the node refuses is now quarantined on its own and
  the rest of the node still publishes. Arbitrary rule directives are now
  restricted to super_admin, are no longer copied by cloning a host, and are
  re-checked whenever a route is re-enabled. `SecRemoteRules` and
  `SecRuleScript` are refused outright.
- The geo-block redirect URL was validated as a URL but not against the
  placeholder policy, so a customer could hold back all of their own routes
  without seeing an error.
- **Critical: tenant-controlled page text could read data from the node.**
  Block, maintenance and error page text and redirect targets set by clients
  and scoped admins were not covered by the screening added in 1.6.0. They are
  now checked on save and neutralised again when the configuration is built.
  Mechanism details are withheld until operators have had time to upgrade;
  multi-tenant deployments should treat this as a priority upgrade.
- **High: a second login factor the user never enrolled was accepted.** 2FA now
  completes only with a method enabled on that account.
- **High: social-login auto-provisioning defaulted to a role that can read
  every tenant.** Accounts created by Google/GitHub/OIDC sign-in now default to
  `client`, and social-login provider settings require super_admin.
- The login rate limit could be skipped by the client; it is now exempted only
  for a live 2FA ticket on the 2FA endpoints.
- SSO copy-header names must be valid header names.
- The Gemini API key is sent in a header instead of the URL, so it no longer
  appears in logged transport errors.

### Fixed

- **A panel crash between saving a change and pushing it no longer leaves a
  node stale for up to 5 minutes.** Pending pushes are now recorded durably
  (one row per node, written with the change itself where the write is
  transactional) and the leader retries them every 30s with backoff until the
  node accepts its config; the hosts list shows the retry count. Migration
  00164 adds the `node_push_pending` table. See
  [ARCHITECTURE.md](docs/ARCHITECTURE.md#async-jobs).
- **A remote node without the GeoIP database no longer rejects its whole
  config.** The geo matcher was gated on the panel's own copy of the mmdb, so a
  node missing the `/data/geoip` mount still got it and Caddy refused the
  entire `/load`. The node-agent now reports whether the file is present and
  the panel skips geo rules for that node only (fail-open on geo, never a
  bricked node), with a warning on the host's Geo tab and the node's page.
  Nodes without a reporting agent keep the old panel-side check. Migration
  00162 adds a nullable `caddy_nodes.geoip_db_present`; update the node-agent
  to get the per-node gate.
- A host with a fixed or random outbound IP emitted `transport.local_addr`,
  which Caddy does not know, so the node rejected the whole config load. It is
  now `local_address`.
- AI assistant: the default Anthropic model was `claude-3-5-haiku-latest`,
  which Anthropic retired on 2026-02-19, so chat failed on every install that
  had not picked a model. The default is now `claude-haiku-4-5`. The Gemini
  default moves from the retired `gemini-1.5-flash` to `gemini-2.5-flash`.
- The config compiler could block until its context deadline on SQLite, because
  it wrote audit rows while still holding the only pooled connection.
- Drift detection compared a different, smaller artifact than the one being
  published, so TLS and L4 changes on a node went unnoticed while per-node
  differences could trigger pointless full pushes. Push and reconcile now
  compare one canonical manifest of every managed section.
- A full push issued one UPDATE per route and ignored the results; it is now
  batched and checked.
- Secret rotation could leave the state file and the database under different
  keys. Rotation is now staged behind a preflight and a recovery journal.
- Database dumps read table after table with no shared snapshot, so a backup
  could contain a state that never existed. The dump now runs from one
  consistent snapshot.
- Backups reported success even when a required component was unreadable or the
  archive failed to close cleanly, and the "streaming" backup first buffered the
  whole dump in RAM. The dump now streams through a temp file, and the manifest
  records which components are required, present or skipped.
- An interrupted schema migration could leave an upgrade unable to continue.
  The reseller migrations now detect a partial apply and verify the shape of
  what they find, failing loudly on a mismatch rather than papering over it.
- Deleting a reseller left dangling references on SQLite, where the transform
  had silently dropped the foreign keys that MySQL relied on.
- A no-op PATCH could answer 404 for a route that exists.
- API list endpoints swallowed read errors, so a failed query looked like a
  short but successful list.
- An idempotency reservation could stay pending after its operation had already
  succeeded, blocking retries until the key expired.
- The command palette had two implementations fighting over the same DOM.
- The panel's own Content-Security-Policy blocked the inline confirmations and
  warnings the templates relied on, so those never ran. One of them, the ACME
  custom CA toggle, had no nonce at all.
- Form labels were not associated with their controls, the light theme's
  primary button did not meet WCAG AA contrast (3.74:1, now 5.47:1), and the
  document language was hard-coded regardless of the rendered language.
- A validation error on the host form no longer discards everything typed into
  it; the form comes back with the submitted values and the field marked.
- The Caddy healthcheck could pass on a leftover socket with nothing listening.
- Release images are pinned by digest and every published digest is scanned,
  rather than scanning a separate image built only for CI.
- CI provisions a real database, so the fail-closed tests run instead of
  skipping, and the Terraform provider module is covered.
- `server doctor` reported a node as reachable that the control plane would
  refuse to talk to, because it probed with a weaker client than the push path.
- `server doctor` gained a read-only inventory of stored routes that would not
  pass today's policies (backend destinations, placeholders, WAF directives),
  naming the route id and owner. It reports honestly when a check could not be
  performed rather than implying a clean result.
- `hpg-node-agent doctor` now checks that the GeoIP database is actually
  mounted on the node. A missing file previously made the node reject its whole
  configuration with no local signal.
- The Caddy healthcheck was fixed in the default and Portainer profiles, and
  added to the remote-node profile, which had none.

### Upgrade notes

Read these before upgrading a multi-tenant install.

- **Portal routes with no grants now deny.** Any route left protected with an
  empty grant list was publicly reachable and will start returning 503. Grant
  access, or turn protection off, whichever you meant.
- **The implicit public bypass for static-looking paths is gone.** Requests that
  used to skip the portal because the path looked like an asset now hit the
  verifier. Fill `portal_public_paths` on each protected route before upgrading
  a single-page app, or expect a hard refresh to stampede the verifier.
- **All portal sessions are logged out once.** Existing sessions carry no epoch.
- **Routes of suspended services stop serving.** This is the fix, but if you
  have been relying on a suspend that never actually suspended, check those
  services first. Routes that the FOSSBilling path already deleted cannot be
  recovered by resuming - restore from a backup.
- **Routes already outside their plan or port allocation will refuse to save**
  until the configuration or the plan is corrected.
- **Passkeys that cannot do user verification stop working for passwordless
  login.** Inventory them with
  `SELECT user_id, name FROM webauthn_credentials WHERE user_verified = 0`, and
  make sure those users have a password or TOTP route back in before upgrading.
  Affected users must re-register the passkey.
- **If APP_SECRET was ever rotated by hand rather than with
  `hpg-rotate-secret`,** API keys now fail instead of quietly recovering. Run
  the rotation tool, or clear the stored HMAC so the keys re-derive.
- **Idempotency keys left pending are marked unresolved,** not deleted. A retry
  gets 409 with the operation id; reconcile against the audit log before
  clearing one.
- **API lists**: a failed read is now 500 rather than a short 200. Opt-in
  keyset pagination (`?limit=`, `?cursor=`) was added to `/api/v1/services` and
  `/api/v1/routes` only; on those two an unpaginated result above 5000 rows is
  refused with 413 instead of being truncated. Every other list endpoint keeps
  its shape and got the error handling alone.
- **Reconcile now reverts manual edits** inside the config sections the panel
  manages. Certificates, logging and the admin listener stay unmanaged.
- **Backups that were silently partial now fail.** A backup reporting an
  unreadable component was producing an incomplete archive before.
- A backup's `manifest.json` reports `components` instead of `contents`.
- An interrupted `hpg-rotate-secret` leaves a `.rotate-journal` next to the
  state file. Re-run the same command to resume; a journal for a different
  secret pair blocks a new rotation until it is resolved.
- **Node admin transport.** Existing nodes with no admin-proxy key are
  grandfathered automatically, per node, and keep working; each such push logs
  it. The allowance clears itself on the first push where the node's key
  decrypts. Nodes added after this upgrade start fail-closed, so a remote node
  needs its agent admin proxy up before it can receive configuration. The
  allowance is now visible and editable on the node edit form.
  `HPG_ALLOW_UNAUTHENTICATED_NODE_ADMIN=1` no longer authorizes a push - it only
  re-opens registration of a legacy URL. Use `HPG_ADMIN_PROXY_PORTS` if your
  agent proxy does not listen on 2021.
- **Resolver fields are super_admin-only.** A scoped admin saving a host that
  carries a custom DNS resolver will be refused until the field is cleared or a
  super_admin makes the change. Ordinary tunnel routes are unaffected: the panel
  still binds the peer itself.
- **A backend name that the panel cannot resolve now holds its route back**
  instead of being passed to the node to resolve. If a name only resolves inside
  a tunnel, either bind the tunnel peer or have a super_admin tick node-side
  resolution for that route.
- **While an SSO provider name does not resolve from the panel, saving that host
  is refused** - including edits to unrelated fields on it.
- **`SecRemoteRules` and `SecRuleScript` stop working.** Any route using them
  needs its rules rewritten before the upgrade.
- Run `server doctor` after upgrading: it now inventories stored rows that
  predate these policies. Nothing was migrated or rewritten, so an install can
  be holding values that today's checks would refuse.
- Social-login providers already saved with default role `support` keep it.
  If auto-provisioning is on for a public provider (Google, GitHub), review
  that choice in Settings - anyone with an account there gets that role.
- Pages or redirects containing Caddy placeholders outside `{http.request.*}`
  can no longer be saved. Existing ones are neutralised at build: a redirect
  answers 503, and custom maintenance HTML naming `{env.*}`, `{file.*}` or
  `{system.*}` falls back to the branded page.

## [1.7.1] - 2026-09-21

### Security

- **The per-route "backend is resolved on the node" switch was available to
  scope-restricted accounts.** That switch waives panel-side resolution, and
  with it the screen that checks where a backend actually points - so an
  account limited to its own routes could turn its own screening off. It now
  requires super_admin, the same bar as skipping upstream TLS verification.
  Existing routes are unaffected: tunnel-bound routes were marked
  automatically and keep working, and nothing already saved is re-evaluated.

## [1.7.0] - 2026-09-21

Follow-up to the 1.6.0 remediation: an independent review of that work found
three paths it left open, and this closes them, plus the architectural issue
underneath the whole class - the node's administrative endpoint being
reachable from the component that serves untrusted traffic. Mechanism details
are withheld until operators have had time to upgrade.

### Security

- **Backend addresses are now fixed when the configuration is built.**
  Previously a backend hostname was checked when the route was saved and
  resolved again later by the node, so the address that was approved and the
  address actually used could differ. The panel now emits the address it
  screened and keeps presenting the original hostname for TLS verification.
- **Every existing SSO route moves to strict mode.** 1.6.0 made strict the
  default for new routes only; routes created before it kept a mode that did
  not cover write requests. Permissive remains selectable per route as a
  deliberate, audited choice.
- **A backend name the panel cannot resolve is no longer accepted silently.**
  It has to be either resolvable or explicitly marked as resolved by the node,
  per route. Existing tunnel-bound routes are marked automatically so nothing
  goes down on upgrade.
- **Upstreams that name no address are refused.** Only ordinary host:port
  targets are emitted.

### Added

- **The node administrative endpoint can run on a unix socket** instead of a
  TCP port, opt-in per node with `HPG_CADDY_ADMIN_LISTEN_NODES`. It stops
  being reachable from anything that shares a network with the node, and from
  most of what could otherwise address it. Both `server doctor` and the node
  agent report which transport is actually in use, so the old path is only
  removed once the new one is proven. Rollout and rollback order are in
  `docs/MULTI_NODE.md`.
- A node's Admin API URL is now editable after registration - it used to be
  write-once, which left no way to move an existing node.
- `server doctor` lists every SSO route still in permissive mode, so the
  routes this release changes can be seen before upgrading.

### Upgrade notes - read before deploying

1. **Run `server doctor` with the new binary before starting it.** It lists
   every SSO route the migration will change. Applications behind those routes
   that relied on unauthenticated write requests will start receiving 401.
2. **DNS round-robin across a single backend name no longer spreads traffic** -
   one address is chosen and used. Configure several upstreams instead.
   A changed backend address is picked up on the next push: immediately on a
   route change, otherwise within the five-minute drift sweep.
3. Saving a route whose backend name the panel cannot resolve now fails until
   either DNS is fixed or the per-route "resolved by the node" switch is set.
4. The unix socket mode is opt-in. A deployment that upgrades and changes
   nothing behaves exactly as before.

## [1.6.0] - 2026-09-21

Remediation release from an external security review of the whole system.
Fourteen findings closed: one critical, three high, three medium, six low and
one architectural note. Details of the critical and high findings are withheld
until operators have had time to upgrade; if you run a multi-tenant
deployment, treat this as a priority upgrade.

### Security

- **Critical: a tenant could cross into the control plane.** Reseller and
  scope-restricted accounts could influence where a node sends proxied
  traffic in a way that reached infrastructure they should never touch.
  Impact on an affected node is disclosure or replacement of its
  configuration. All tenant-supplied proxy targets are now screened
  fail-closed, at save time and again when the node configuration is built.
  Customer private ranges (RFC1918, CGNAT) remain valid origins.

- **High: remote nodes exposed an administrative interface on the mesh.** The
  authenticated agent admin proxy is now required for remote nodes and the
  port is bound to loopback. Registering a node without authentication is
  refused. See the upgrade notes - this one needs a rolling migration.

- **High: external SSO did not cover every request.** Protection depended in
  part on a value the client itself supplies, and did not apply uniformly
  across request methods. Strict mode is now the default for new routes and
  every existing SSO route is moved to it by the upgrade. Permissive
  (document-only) mode remains available as a per-route opt-out, is labelled
  with what it does and does not cover, is never re-entered by a save that
  does not ask for it, and is written to the audit log when chosen.

- **High: tenant-supplied values could be expanded by the proxy** before being
  sent to an origin the tenant controls. All such values are now screened on
  save and again at build.

- **High: a backend hostname could be moved after it was approved.** Backends
  were screened when the route was saved but handed to the node as names, so
  the address actually dialed was whatever DNS answered later. The node now
  dials the address the panel screened, with the origin hostname kept for SNI
  and certificate verification on https backends. Applies to the primary
  backend, additional upstreams and path-rule upstreams. Backends resolved on
  the node, external allowlisted origins and routes using a node-side DNS
  resolver keep their names and keep being screened against the deny set on
  every push.

- **Medium: a backend name the panel could not resolve was accepted anyway.**
  The node was then left to resolve an address nothing had checked. Such a
  name is now refused unless the route carries an explicit, per-route
  operator acceptance that only the node can resolve it.

- **Medium: a client could influence the source address** the panel recorded
  and rate-limited on. The panel route now stamps the address the proxy
  actually saw; the middleware prefers the verified forwarded chain and trusts
  other headers only where an operator opts in with
  `APP_TRUST_REALIP_HEADERS`.

- **Medium: one tenant's web-application-firewall rule could block
  configuration changes for every other tenant on the same node.** Scoped
  admins are now limited to removing rules by numeric id; unparseable entries
  are dropped when the configuration is built.

- **Low: the portal logout could be triggered cross-site.** Logout is now a
  POST with a token bound to the portal session.

- Secret files are created `0600`. `install_state.json` kept whatever mode it
  had when restored or synced, commonly `0644`.

### Added

- `server doctor` lists every SSO route that gates page loads only, so the
  routes the 1.6.0 upgrade switches to strict can be reviewed before it runs.
- `server healthcheck` subcommand, and Compose healthchecks for the app and
  Caddy - the runtime image is distroless, so there is no shell for a `curl`
  probe. Start periods are sized for a long migration or certificate issuance.
- `server doctor` reports per-node admin API authentication, secret file modes
  and the process umask, and names every missing or empty required environment
  variable with a generated value to use.
- `make pin-version V=x.y.z` rewrites every image pin, and CI fails if the
  deploy profiles or the README disagree on the version.

### Fixed

- **The remote-node bootstrap could not start.** It bound the admin endpoint
  to an address that does not exist inside a bridge container, so the Caddy
  configuration failed to load and the node never came up.
- **The lite and Portainer profiles still deployed 1.3.2.** A fresh install
  from either got code six months old, with none of the 1.4 or 1.5 fixes.
- The remote GeoIP profile could not work: the agent wrote the database into
  its own container and remote Caddy ran a stock image with no geolocation
  module. Agent and Caddy now share a read-only volume and the profile uses
  the custom edge image.
- `make run` claimed to load `.env` and did not; the config never parsed the
  file either.

### Documentation

- README and `internal/domain/routes/placement.go` claimed Redis-backed shared
  certificate storage. The module was never built into the image and the
  Caddyfile line was commented out, so each node has always issued its own
  certificates. The claim is removed and per-node issuance documented,
  including what to budget for ACME rate limits on failover. Building the
  shared store was considered and rejected: it would put private keys in Redis
  and make every node depend on it.
- `docs/SECURITY.md` said rotating `APP_SECRET` needs no downtime, while
  `cmd/rotate-secret` requires the panel stopped and invalidates every HMAC API
  key. Replaced with a runbook that includes re-issuing the keys.
- `docs/ARCHITECTURE.md` now states the real recovery window for deferred work
  after a crash (up to about five minutes) instead of implying durability.

### Upgrade notes - read before deploying

1. A route whose backend points at a managed node's own address, the panel, or
   the control mesh is now refused when the node configuration is pushed, with
   a `route.blocked_target` audit entry. Most plausible on single-box installs.
   The audit row is the diagnostic; the UI does not surface it.
2. Every proxy backend name - primary backend, additional upstreams and
   path-rule upstreams - must resolve from the panel when the route is saved.
   A panel lookup that fails no longer counts as approval. A name only the
   node can resolve (container name, tunnel peer) needs the new per-route
   **Backend is resolved on the node** switch on the Target tab; tunnel-bound
   routes have it set for you by the upgrade, so nothing live goes down.
3. Editing a route whose header, rewrite or redirect contains a proxy
   placeholder expression blocks the save until the value is removed. At build
   such values are dropped, so the route keeps serving without that header.
4. Scoped admins can no longer save free-form firewall rules; stored values
   keep working until edited.
5. Closing the node admin interface is a four-step rolling migration: enable
   the tunnel and copy the proxy key, start the agent with it, repoint the
   node URL to the proxy port and confirm with `server doctor`, and only then
   move the Caddy mapping to loopback. Nothing breaks if you do nothing;
   `HPG_ALLOW_UNAUTHENTICATED_NODE_ADMIN=1` keeps registration open during the
   migration.
6. Operators running large `active_active` groups should check their ACME
   rate-limit headroom against nodes x hosts - certificates have always been
   issued per node, the documentation just said otherwise.
7. Every SSO-protected route is switched to strict mode. An application that
   relied on unauthenticated POST/PUT/PATCH/DELETE or XHR passing through the
   gateway will start seeing 401. Run `server doctor` against the existing
   database before upgrading: it lists every route the backfill will change.
   Permissive mode can be turned back on per route on the SSO tab afterwards.
8. Backend hostnames are resolved by the panel and pushed to nodes as
   addresses. A backend with several A records is pinned to one of them, so
   DNS round-robin across backends no longer spreads traffic - use several
   upstreams on the route instead. A backend whose address changes is picked
   up on the next push - immediately on any route change, otherwise within
   the five-minute drift sweep. If the name stops resolving, the address the
   panel last screened keeps being served rather than the route going down -
   that record is held in memory, so a name that is still unresolvable after
   a panel restart leaves its route out of the pushed configuration until it
   resolves again. Routes whose backend only the node can resolve are
   unaffected - see note 2.

## [1.5.1] - 2026-09-21

Three mTLS defects, all older than 1.5.0, found while bringing the
documentation in line with 1.5.0. Mechanism details are withheld until
operators have had time to upgrade. If you use client-certificate
authentication, upgrade before anything else.

### Security

- **Client-certificate "fail open" did not verify a presented certificate.**
  The setting was meant to let a client with no certificate through while
  still validating one that is presented; it validated nothing. Because the
  certificate subject is passed onward, an affected route could treat a
  client as an identity it had not proven. Fail-open now requires a presented
  certificate to chain to the configured CA. The setting is super_admin
  break-glass and off by default.

- **A client could supply the header that carries the certificate subject.**
  It is now removed from every inbound request before anything else runs.

### Fixed

- **Path-based mTLS role checks denied every request, including legitimate
  ones.** The stored subject and the value the proxy sends were compared in
  two different formats, so the lookup never matched and every rule-covered
  path returned 403. Both forms now match, so subjects already stored keep
  working. The existing test passed only because its fixture used a value the
  issuing path cannot produce.

## [1.5.0] - 2026-09-21

Post-quantum readiness (PQ-01). The threat is harvest-now-decrypt-later:
traffic recorded today and decrypted once a quantum computer exists. TLS
already negotiated hybrid ML-KEM by default on every hop; WireGuard did not,
because the protocol has no hybrid mode. Both WireGuard planes now mix a
preshared key into every handshake, a host can be pinned to post-quantum-only
TLS, and regressions are caught in CI and at release. Full detail, verification
commands and rollout order in [`docs/POST_QUANTUM.md`](docs/POST_QUANTUM.md).

### Security

- **An mTLS-enforced host was still reachable in the clear on port 80.**
  Client-certificate enforcement lives in the TLS connection policy, so it
  applies only once a request arrives over TLS; the plaintext listener served
  the same host with no check at all. `force_https` was a separate stored flag
  that nothing set when enforcement was turned on. The route builder now
  derives it from `require_client_cert`, which also covers every row already in
  the database, and `strict_sni_host` is pinned explicitly so a request cannot
  reach the host under a different SNI. Migration `00145` backfills
  `force_https = 1` on existing enforced routes.

- **A host could require client certificates while serving without TLS.** The
  client-authentication policy is part of the route's TLS connection policy,
  so with SSL off nothing is emitted: the host answered every request with a
  permanent 503 under the default fail-closed mode, or served everyone with no
  client-cert check at all under fail-open - while the panel listed it as
  locked. All three ways into that state are now refused: creating a host
  (checked after the plan gate settles SSL, so a plan without SSL cannot force
  it), saving the host edit page (checked after the external-upstream branch,
  the last thing that can turn SSL back on), and `PATCH /api/v1/routes/{id}`
  clearing `ssl_enabled` on an enforced route. The add form and the edit page
  now state the dependency, and a host already in this state is shown as
  "mTLS saved - SSL off, not enforced" instead of "mTLS enforced".

- **"Require a client certificate" was silently discarded when adding a host.**
  The create handler validated `require_client_cert` and the chosen CA, then
  never wrote either column, and the add-host form had no such inputs - so the
  check guarded a value that was thrown away. An operator who expected a new
  host to demand client certificates got one that accepted anyone, with no
  error and no warning. The add form now offers mTLS whenever an active CA
  exists, the flag and its trust anchor are persisted in the same INSERT as the
  route (so the host is enforced on its very first config push, never briefly
  open), and a create that asks for enforcement without a usable CA is refused
  instead of quietly downgraded. Existing hosts are unaffected.

- **Enabling mTLS on one host broke the TLS handshake for every other host on
  the same node.** Caddy only supplies a default connection policy when the
  policy list is `nil`; with any per-SNI policy present, an unmatched
  ClientHello gets `no server TLS configuration available` and the handshake
  dies. One mTLS route therefore took down plain HTTPS for every other site on
  that node - and TLS-ALPN-01 renewals with it, so certificates quietly stopped
  renewing. The emitted policy list now always ends with a catch-all `{}`.
  Verified against a real Caddy 2.11.4 both before and after. No configuration
  change is needed; the fix lands on the next config push.
- **Rotating `APP_SECRET` orphaned two node secrets.** `cmd/rotate-secret` was
  missing `caddy_nodes.tunnel_privkey_e2` and `caddy_nodes.admin_proxy_key_enc`
  from its column list, so a rotation left the tunnel server key and the
  agent's admin-proxy key sealed under the old key - bricking WireGuard tunnels
  and authenticated config push on the next restart (security review CRYPTO-01,
  round two). Both are now rotated, along with the new preshared-key columns,
  and a column whose migration has not run yet is skipped with a log line
  instead of failing the run, so a newer image can rotate an older database.

### Added

- **wstunnel bumped 10.5.5 -> 11.0.0 on both pins.** The WSS tunnel binary is
  pinned twice - in the node-agent image and in the customer install script -
  and a bump that lands on one side only leaves half the tunnel behind, so a
  CI gate now fails when the two version or sha256 pins disagree. Upstream
  calls v11 non-breaking; verified locally with a real WireGuard handshake and
  traffic over WSS through Caddy, in all four client/server version
  combinations, plus `--restrict-to` still rejecting a non-WireGuard
  destination.

- **Preshared keys on the panel-node WireGuard mesh.** The mesh carries Caddy
  config pushes, manual-certificate private keys included, so a recorded
  handshake is worth storing until X25519 falls. A node joining now gets a
  32-byte `PresharedKey` automatically, gated on the join script declaring
  support - a node bootstrapped from an older cached `node-join.sh` joins
  without one and keeps working. For nodes that joined earlier, the node detail
  page stages a key and prints a one-time command
  (`curl -fsSL https://<panel>/install/node-psk.sh | sudo bash -s -- ...`); the
  current key stays live until the node fetches, applies and confirms the new
  one, so the two sides are never more than one handshake apart. Confirm is
  idempotent for the token's 30-minute lifetime, so a lost response is retried
  rather than rolled back into a split mesh, and the staged key is cleared only
  once the panel has written its own WireGuard config - a repeat confirm can
  therefore never report success for a promotion that is still able to roll
  back. `wg0.conf` is replica-local and each replica feeds its own WireGuard
  sidecar, so every replica re-renders it from the database every 60 s, inside
  WireGuard's 120 s rekey window; that is what makes a rekey confirmed against
  one replica of a multi-replica panel safe. **Clear PSK** is the emergency exit
  and needs a matching edit on the node - and if the panel's own config cannot
  be rewritten, the clear is rolled back and reported as a failure instead of
  printing that node-side command, which on its own would take the mesh down.
  Note the timing: WireGuard holds an established session until the next
  handshake, so a mismatch takes up to ~120 s to appear, stops config pushes to
  that node, and does not interrupt traffic the node is already serving.
- **Preshared keys on customer tunnels.** Per-peer keys on `wg-tun0`, gated on
  both sides: a peer only gets one when every node in its group reports
  support, and `node-agent` declares its support on the peer pull itself, so
  the panel knows what it is talking to before it decides what to hand over. An
  agent that declares nothing while the node still has PSK-bearing peers is
  refused with `409`: it would apply the peer set without the keys and drop
  every one of those tunnels on the next `wg syncconf`, whereas the config it
  is already running keeps them up. A node with no PSK-bearing peers is served
  as before, so a downgraded fleet is not bricked. The capability is also
  re-asserted on every stats report and an absent field means "not supported",
  so rolling an agent back clears the flag; the `1 -> 0` edge writes a
  `node.psk_capability_lost` audit entry with the number of affected peers,
  whose configs then have to be re-downloaded. Key rotation degrades instead of
  failing: if a group node lags, the rotation proceeds without a PSK, clears
  `psk_enc` so the node's pull and the rendered config still agree, and audits
  `wg_peer.psk_dropped`. Existing peers stay classical until their next
  rotation or config re-download.
- **Post-quantum-only TLS per host.** Opt-in on the host's SSL & Protocols tab;
  pins that hostname to `curves=[x25519mlkem768]` and TLS 1.3, so a client
  without hybrid ML-KEM fails the handshake instead of quietly negotiating
  classical X25519. Connection policies are merged **per SNI**, not per route,
  and the strictest wins - a TLS policy is matched before the request path is
  known, so enabling this (or mTLS) on one path enforces it for every route on
  that hostname, and two routes on one hostname with different mTLS CAs keep
  the first by route id and log the conflict. The policy is emitted only when
  SSL is on for the host and the node declares Caddy 2.10 or newer
  (`caddy_nodes.caddy_version`, operator-entered, not probed): an older Caddy
  rejects the entire `/load` on the unknown curve name. That gate is per node,
  so the host page checks every node serving the host - the anchor plus the
  `route_node_assignments` fan-out - and names the one holding it back instead
  of judging by the anchor alone. Saving a host pushes to that same set, and
  saving a node's capabilities (the Caddy version included) pushes that node:
  connection policies are rebuilt per node, so anything less left fan-out peers
  on the previous policy while the panel called PQ-only - or mTLS - enforced,
  and route-level drift detection cannot see a node-level difference. When
  either gate blocks the policy, the host page says so and the push logs it.
  Breaks old clients on purpose - Chrome < 131, Firefox < 132, Safari/iOS < 26,
  curl without OpenSSL 3.5+. TLS-ALPN-01 is disabled for such a host rather
  than left to fail silently at renewal time, so its certificate must be
  issuable over HTTP-01 (port 80 reachable) or DNS-01.
- **Post-quantum readiness card in Settings.** Read-only checklist of where
  hybrid protection is actually in effect: panel runtime, per-node Caddy
  versions, mesh PSK coverage, customer-tunnel PSK coverage, PQ-only hosts, and
  what is still classical upstream. PQ-only hosts are counted as distinct
  SSL-enabled domains: several path routes can share one hostname, and a route
  with SSL off gets no TLS connection policy at all, so neither inflates the
  number. The node list gained a `PSK` / `PSK pending` pill.
- **CI guards and a release handshake smoke test.** The build fails on a
  `GODEBUG` that disables ML-KEM, on `CurvePreferences` in non-test Go code, or
  on `caddy:2.11.x` pins that disagree across the deploy files, the docs or the
  README. At release, the freshly built edge image is started and probed by
  digest: a stock Go client must negotiate X25519MLKEM768 and a classical
  X25519-only client must still connect. The gate runs before `edge`, `latest`
  and the semver tags are created, so an image that fails it is unpullable
  rather than merely unsigned.

### Fixed

- **The WireGuard mesh was dead on every fresh install.** The `wg` named volume
  is populated from the image at first start, but Docker skips that copy - and
  the ownership that comes with it - when the image's directory is empty, so
  the volume stayed root-owned and the non-root panel process could not write
  `wg0.conf`. Nothing recovered on its own; the node never came up. The image
  now ships a placeholder in `/app/wg` and `/app/data` so the copy actually
  happens. Found by an end-to-end run against real kernel WireGuard, which no
  unit test could have caught.

- **Every `wg syncconf` on a node re-randomised its WireGuard source port and
  blackholed panel -> node traffic for up to 25 s.** `node-join.sh` wrote no
  `ListenPort` into the node's `[Interface]`, so the kernel picked a random
  source port - and a new one on every `syncconf`. The panel's peer blocks
  carry no `Endpoint` (it learns each node's from the incoming handshake), so
  after every syncconf it kept sending to the dead port until the node's next
  `PersistentKeepalive` re-taught it. An e2e run against real kernel WireGuard
  measured one node walking 54347 -> 51615 -> 38703 -> 46495 across three
  syncconfs, with the panel unable to reach it in between; node -> panel
  recovered on its own, which is why this went unnoticed. `node-join.sh` now
  pins `ListenPort = 51820` (override with `--wg-listen-port`), and
  `node-psk.sh` adds the line to a config that lacks it, so an
  already-joined node heals on its first rekey. Predates preshared keys - it
  affected any syncconf on a node - but the PSK rekey is the first flow that
  runs one routinely. The panel's own sidecar was never affected: it has
  always rendered `ListenPort`.

- **Removing a mesh preshared key never took effect - both ends kept using it
  and the mesh split at the next restart.** `wg syncconf` cannot remove a
  `PresharedKey`: a peer block without the line means "leave the current key
  alone", not "clear it". Every path that removes a key relied on it, so all
  three were silent no-ops. **Clear PSK** rewrote the panel's `wg0.conf` and
  reported success while the key stayed live on the interface; the node-side
  command it printed (and the one in the docs) did nothing either; and a
  rejected confirm during a *first-time* Enable PSK told the operator "the old
  key is back in place" while the node kept the staged key, dropped off the
  mesh ~180 s later and left nothing on either side to explain it. The sidecar
  now clears the key of any peer the rendered config no longer gives one,
  `node-psk.sh` clears the staged key when it rolls back to a config that has
  none (falling back to an interface restart, and failing loudly with the exact
  recovery command rather than claiming a rollback it could not perform), the
  node-agent does the same for customer peers whose key the panel dropped, and
  the panel's flash message and the docs now print
  `wg set wg0 peer <panel-public-key> preshared-key /dev/null`. Found by a new
  end-to-end harness (`make e2e-psk`) that drives real kernel WireGuard and now
  asserts the live interface, not the config file.
- **Upgrading a node-agent could clear the preshared key of every customer
  tunnel on that node.** The peer pull negotiates preshared-key support on the
  request header, but only ever wrote the stored capability *downwards*: a node
  rolled back and then upgraded again pulled with `X-HPG-Agent-PSK: 1` while
  `caddy_nodes.agent_psk` was still 0, so it was served a keyless peer set and
  read that as "the panel dropped every key". The pull now records the
  capability the request declares before it looks the peers up, and refuses
  with `500` if that write fails; and removal is no longer inferred from an
  omitted field at all - the answer carries `psk_managed` when the panel is
  really stating the whole key set, and the agent clears nothing without it.
- **A preshared-key removal the sidecar could not apply was reported as
  success and then never retried.** The removal loop lost a failing `wg show`
  through a process substitution (whose exit status never reaches the caller)
  and turned a failing `wg set` into a log line, so the reload always looked
  complete and the watch loop advanced its mtime marker. An unchanged render
  keeps that mtime forever, so the retry never came: the manager could keep
  serving a key the panel considered cleared until someone restarted the
  sidecar - and if the operator cleared it on the node side meanwhile, the
  control-plane mesh split. Both failures now abort the reload, the marker
  only moves once syncconf and every removal succeeded (so the next 10 s tick
  retries), and a key that is still live is logged as such by peer public key
  on every tick. `make e2e-psk` injects both faults against real WireGuard.
- **The WireGuard sidecar was told to `wg syncconf` on every unrelated admin
  action.** The rendered `wg0.conf` carried a generated-at timestamp in its
  header, so every render produced a different file and the sidecar, which
  reloads on a change to it, reloaded the mesh interface each time. A render now
  compares the part of the file that actually configures the interface and skips
  the write when it is unchanged. Affects every multi-node install, post-quantum
  or not.
- **`docs/INSTALL.md` still pinned `caddy:2.11.3`** for the lite stack while
  the rest of the repository moved to 2.11.4.

Migrations `00142` (mesh PSK columns), `00143` (`customer_wg_peer.psk_enc`,
`caddy_nodes.agent_psk`) and `00144` (`routes.tls_pq_only`). All additive and
defaulting to the previous behaviour.


## [1.4.9] - 2026-09-20

Two bugs behind one report (#14): the edge image could not stream a response
through the WAF, and suppressing a rule in the panel never reached the nodes.
Plus a CVE bump in the app image.

### Fixed

- **SSE and other streaming responses stalled behind the WAF** ([#14](https://github.com/host-yt/caddy-proxy-manager/issues/14)). The edge image now builds with coraza-caddy 2.6.1. Its 2.5.0 interceptor propagated `Flush()` with a bare `http.Flusher` type assertion, which fails on the recorder Caddy wraps around the response writer whenever access logging is on - and the panel enables access logs on every node. Every flush was dropped, so an EventSource behind a WAF-enabled host never received its headers, in detection-only mode as much as in blocking mode. Upstream fix: corazawaf/coraza-caddy#344. Reproduced and verified with the same pins as the edge image and a Beszel hub. Requires the v1.4.9 edge image on every node; no config change.
- **WAF suppressions now reach the nodes** ([#14](https://github.com/host-yt/caddy-proxy-manager/issues/14)). Suppressing a rule only hid its events; in blocking mode the node kept returning 403. Active suppressions (global and per-route) are now emitted as `SecRuleRemoveById` after the CRS include on every WAF-enabled route, and saving or deleting one re-pushes all nodes. Rule IDs are validated (`NNN` or `NNN-MMM`) before they reach SecLang. The report itself was a CRS `942100` false positive on PocketBase/Beszel realtime subscription topics (`systems/*`), not an SSE transport problem; documented in `docs/WAF.md`.
- **Spurious 503 on idempotent requests under load.** The reservation INSERT that backs `Idempotency-Key` had a 300 ms deadline; a busy database or a runner mid-fsync missed it, and the fail-closed branch then rejected a request that would have succeeded. The deadline is now 2 s (still bounded) and the swallowed error is logged, so the next occurrence is diagnosable instead of a bare 503.

### Security

- **golang.org/x/crypto 0.55.0** in the app image, fixing CVE-2026-56854 (`x/crypto/ssh` source-address restrictions not enforced), flagged CRITICAL by the release Trivy gate. The rest of the `x/` set moves with it.
- **google.golang.org/grpc 1.83.2** in the Terraform provider (GHSA-2v4p-qf9q-27wj, xDS server DoS); indirect via terraform-plugin-go.

## [1.4.8] - 2026-08-29

Stabilization pass over the findings from an external review: the tenant
boundaries on the node-facing endpoints, the two write races in the control
plane, and the release process that could publish an untested image.

### Added

- **Remaining stock Caddy load-balancing policies** ([#13](https://github.com/host-yt/caddy-proxy-manager/issues/13)). The host LB selector was missing five policies stock Caddy already supports: `first` (send everything to the first healthy upstream, i.e. active/passive failover), `random`, `random_choose` (power-of-two-choices, sample size fixed at 2), `client_ip_hash`, and `query` (hash a query parameter). `query` reuses the existing header-name input - the field is relabelled when the policy is selected. No new Caddy modules are required, so no availability gate.

### Security

- **A node token could poison another node's - or another tenant's - access
  logs.** `/internal/access-log` authenticated the per-node agent token and
  then resolved the route globally by domain (`SELECT id FROM routes WHERE
  domain = ? LIMIT 1`). A stolen or compromised node token could therefore
  write request history onto routes served by other nodes and other customers,
  and a domain with several path-routed routes had its lines attributed to
  whichever row `LIMIT 1` happened to return. Authentication now yields the
  node id, and every batch is attributed through an index of the routes that
  node actually serves - anchor placement plus `route_node_assignments` fan-out
  peers, primary domain plus proven aliases, longest matching `path_prefix`
  first. A line for a host the node does not serve is dropped.
- **mTLS path RBAC trusted the caller's header behind an IP allow-list.**
  `/internal/mtls-rbac/{route_id}` took the client-certificate subject from
  `X-Mtls-Subject` and gated the caller with an allow-list spanning the whole
  WireGuard mesh plus every configured trusted proxy, so any host that reached
  that network layer could query the RBAC oracle for arbitrary routes and
  subjects. The panel now writes `HMAC-SHA256(HKDF(APP_SECRET, "mtls-rbac"),
  node||route)` into exactly one node's Caddy config; the check verifies it in
  constant time and re-reads placement from the database, so a token minted for
  another route - or for a node the route has since moved off - is refused.
  `MTLS_RBAC_ALLOW_UNSIGNED=1` keeps token-less checks working during the
  upgrade window (the boot push stamps the token in immediately) and warns on
  every request it lets through.
- **Purpose-scoped encryption was separated in name only.** `Scoped(purpose)`
  derived a per-purpose sub-key, but `Decrypt` took the purpose from inside the
  ciphertext envelope, so a value sealed for one domain decrypted cleanly for a
  consumer of another. A scoped manager now requires the envelope's purpose to
  match its own; legacy pre-v2 ciphertext stays readable, and route secrets -
  sealed scoped but read unscoped - now decrypt through their own scope.
- **A node name could inject WireGuard directives.** `caddy_nodes.name` is
  rendered into `wg0.conf` as `# Node #<id> (<name>)`; a name containing CR/LF
  ended the comment and could append arbitrary directives, including a `[Peer]`
  block with `AllowedIPs 0.0.0.0/0`. Names are validated on every write path
  (admin form, v1 API, install wizard, join-token name hint) and sanitized
  again where they are rendered, so a row written before this cannot inject
  either. A join token whose stored hint fails validation falls back to the
  derived `node-<wg-ip>` name.
- **Argon2 parameters were taken from the stored hash unchecked.** A corrupt
  row or an imported hash could ask one login attempt to allocate gigabytes,
  and `t=0`/`p=0` panics inside `argon2.IDKey`. Parameters, salt length and
  hash length are now range-checked, and a malformed hash is reported as such
  rather than as a password mismatch.
- **`SESSION_COOKIE_SECURE_STRICT`** (new) keeps `Secure` on for an HTTPS-only
  deployment. `Secure` is still dropped for requests that do not look like
  HTTPS - that is what keeps first-run access over `http://<ip>` working - but
  a TLS proxy that forgets `X-Forwarded-Proto` was silently disabling it for
  every request. The downgrade now logs once per process.
- **The NPM import upload was unbounded.** `ParseMultipartForm`'s argument caps
  only what is held in memory; the rest spills to a temp file. The request body
  is capped before parsing and the spill file is removed with the request.

### Fixed

- **An older config snapshot could overwrite a newer one.** A full push built
  the node's config *before* taking the per-node lock, so two writers could
  interleave as: A builds generation 10, B mutates and pushes generation 11, A
  finally gets the lock and `/load`s its generation-10 snapshot - silently
  reverting B. The build now happens under the lock, and each node carries a
  config generation: a change that lands while a push is in flight triggers an
  immediate rebuild instead of leaving the node on the snapshot just applied.
  (The counters are per process; serializing pushes across several `app`
  replicas still needs the generation in the database.)
- **A node could be pushed past `max_routes`.** Placement read
  `current_routes < max_routes` and incremented the counter later, so
  concurrent creates handed out the same last free slot. The increment is now a
  conditional `UPDATE` inside the insert transaction; single-mode placement
  re-places onto another node with room, a fan-out peer that filled up is
  skipped rather than oversubscribed, and callers get a retryable error. A test
  runs 40 concurrent creates against a node capped at 10 and asserts exactly 10
  land - it counted 13 before the fix.
- **About one API key in eight was dead on arrival.** `VerifyAPIKey` split the
  token on `_` to separate the 8-character prefix from the secret, but the
  prefix is base64url and can contain `_`. Those keys were rejected from the
  moment they were issued, with the same error as a forged token. Parsing is
  now positional, matching what the rate-limit middleware already did.
- **WAF events from active-active peers lost their route.** The WAF route index
  selected only routes anchored on the ingesting node, so a peer serving the
  route through `route_node_assignments` produced events with a NULL
  `route_id`, dropping them out of the per-route view, scoped-admin visibility
  and per-route pruning. Verified aliases had the same gap.
- **Idempotency reservations failed open.** Any INSERT error was read as "the
  key already exists", and a failed follow-up lookup then ran the handler
  unprotected - executing the very mutation the caller asked to be deduped, and
  again on each retry. Only a unique-key violation now means an existing entry;
  anything else answers 503 without running the handler, and an expired
  colliding row is reclaimed with a conditional update so exactly one racing
  request owns the key.
- **Rate-limit counters could stick forever.** `INCR` and `EXPIRE` were two
  commands; a counter incremented while the `EXPIRE` was lost kept its value
  and rate limited that IP or API key permanently. Both limiters now use one
  atomic script that sets the TTL on first use.

### Added

- **A node's Caddy admin API can now be authenticated.** Caddy's admin API has
  no authentication of its own, so publishing it on the node's WireGuard
  address made "can route to `<wg-ip>:2019`" equivalent to root on that node -
  every tenant on it. The node-agent can now front it: the panel presents a
  per-node key (issued by Enable tunnel / Rotate, stored encrypted in
  `caddy_nodes.admin_proxy_key_enc`, migration `00141`, shown once with the
  other agent credentials), the agent compares it in constant time and enforces
  a method+path allow-list covering exactly what the control plane does - so
  even a leaked key cannot `POST /stop`, `/adapt`, or rewrite the node's own
  admin config. The agent refuses to start on a wildcard bind or a key under 32
  characters rather than serving something that only looks protected.
  Opt-in per node (`HPG_ADMIN_PROXY_LISTEN` + `HPG_ADMIN_PROXY_KEY`); a node
  that has not been migrated is reached directly, exactly as before. Migration
  steps in `docs/MULTI_NODE.md`; `server doctor` probes with the key so a
  migrated node does not read as unreachable.
- **NPM import: dry run and a real report.** Preview runs every check (SSRF
  screening of forward hosts, duplicate domains, node availability) and writes
  nothing, so an import can be inspected first. Redirection hosts now import as
  redirect routes. The response is a per-entry report - imported / skipped /
  manual, each with a reason - and streams, access lists, non-ACME
  certificates, 404 hosts, location rules, `advanced_config`, NPM caching,
  block-common-exploits, HSTS and `preserve_path` are reported as manual with
  the nearest panel equivalent instead of being dropped silently.

### Changed

- `routes/service.go` (~3.4k lines) is split by concern into `service.go`,
  `lifecycle.go`, `build.go`, `streams.go`, `push.go`, `health.go` and
  `util.go` - same package, pure code motion, every declaration body identical.

### CI / release

- Release now gates every image build on the CI workflow, so nothing publishes
  from a ref that failed vet, race tests, the migrations-layout check or the
  image scan. `latest` tracks release tags only; a push to `main` publishes
  `edge`. Each per-arch build attaches an SBOM and max-mode provenance, and the
  merged manifest is signed keylessly with cosign. CI builds the app image and
  fails on fixable HIGH/CRITICAL findings. Still open: pinning actions to
  commit SHAs, and branch protection on `main` (a repository setting).
- New tests for the paths a release should not ship without: the N-1 -> N
  migration applied to live data, a backup restored into an empty installation
  (quotes, NULLs, binary values, indexes), edge failover moving routes off a
  down node and pushing the peer, the tunneled route that must not move, a node
  that came back without its config being re-pushed (and the sweep then
  converging), a create refused cleanly when no node is available, a rejected
  /load not counting as applied, and 25 concurrent creates all reaching the
  config the node is given.

### Documentation

- `docs/SECURITY.md`: node-ingest attribution and the RBAC check token; the
  stale "API keys are not authorization-epoch checked" limitation is gone (it
  was fixed in 1.4.6).
- `docs/DEPLOY.md`: what each image tag means, and the `cosign verify` command.
- `docs/ROUTES.md`: what the NPM import carries over and what it cannot.
- `docs/ARCHITECTURE.md` described `internal/queue` as a Redis-backed asynq job
  queue; the package held one `doc.go` and asynq is not a dependency. The stub
  is gone and the section describes what actually runs deferred work.
  `internal/ai`, an unreferenced second provider stack duplicating
  `internal/aichat`, is deleted.
- README gains a maturity table (stable / beta / experimental per area,
  including the single-writer caveat on the config push) and no longer states a
  migration count that had drifted.
## [1.4.7] - 2026-08-07

Three bugs reported against 1.4.6, all in the Caddy configuration the panel generates.

### Fixed

- **Custom WAF directives were silently ignored** ([#9](https://github.com/host-yt/caddy-proxy-manager/issues/9)). Per-host seclang was emitted *before* `Include @owasp_crs/*.conf`, so a `SecRuleRemoveById 920420` ran at a point where rule 920420 had not been parsed yet. Coraza had nothing to remove and dropped the directive without an error, so the field looked like it did nothing while the rule kept firing. Custom directives now land after the CRS include and before `SecRuleEngine`. The help text under the field described the broken order as intended behavior and has been corrected.
- **The WAF broke WebSocket connections** ([#10](https://github.com/host-yt/caddy-proxy-manager/issues/10)). Coraza wraps the response writer to inspect responses, and that wrapper does not survive a connection being hijacked for a protocol upgrade: a WebSocket completed its 101 handshake and dropped seconds later, taking monitoring agents offline. The `waf` handler was emitted first in the route chain with no matcher, so every request passed through it. On routes with WebSocket support enabled it now sits behind a matcher that skips genuine handshakes only - `GET` carrying both `Connection: Upgrade` and `Sec-WebSocket-Key`, all three required, since matching the `Connection` header alone would let any client skip inspection by setting it. Routes with WebSocket support turned off keep full inspection with no bypass. Traffic inside an established WebSocket is not inspected; Coraza does not parse WS frames, so the upstream owns message validation. Documented in `docs/WAF.md`.
- **"Trust CF-Connecting-IP" never reached the proxy nodes** ([#8](https://github.com/host-yt/caddy-proxy-manager/issues/8)). The toggle wired up the panel's own middleware and nothing else, so the generated node config set no `trusted_proxies` and Caddy had no reason to treat the header as authoritative - both `client_ip` and `remote_ip` stayed as the Cloudflare edge address, in access logs and upstream alike. Operators were working around it with per-host `X-Real-IP` header rewrites, which apply unconditionally and so trust the header even from clients that bypass Cloudflare. With the toggle on, the node config now emits `trusted_proxies` (static, Cloudflare's published edge ranges) and `client_ip_headers: ["CF-Connecting-IP"]`, and saving the settings form re-pushes every node. The edge range list moved to `internal/cloudflare` so the panel and the nodes share one source. Those per-host workarounds can be removed after upgrading.
- **Rate limiting keyed on the peer address.** Behind any trusted proxy that put every visitor in one bucket. Per-route rate-limit keys and the forward-auth `X-Real-IP` header now use the resolved client IP, which is the peer address when no trusted proxy is configured.

### Documentation

- New `docs/CLOUDFLARE.md`: which Cloudflare credential the integration accepts (a **user** API token - account-owned tokens and the legacy Global API Key are rejected by the verification endpoint regardless of permissions, the cause of the "invalid API token" reports in #8), what scopes are needed now and later, what the IP-trust toggle changes, and why the header cannot be spoofed from outside Cloudflare's ranges.
- `docs/DNS_PROVIDERS.md` distinguishes the per-zone DNS-01 credential from the account-level integration token.

## [1.4.6] - 2026-07-31

Closes two gaps found while writing the documentation for 1.4.4/1.4.5.

### Security

- **API keys bypassed the authorization epoch and the account-active check.** 1.4.4 made session revocation immediate, but `VerifyAPIKey` only checked the key's own `revoked_at`/`expires_at` and read nothing but `role` from the owner - so deactivating a user, demoting an admin, or suspending a reseller left every API key that user owned fully functional, indefinitely. Keys now carry the owner's authorization epoch (`api_keys.auth_epoch`, migration `00139`), stamped at issue time inside the INSERT and compared on every request; the lookup joins `users`, so a deleted owner, `is_active = 0`, or any epoch bump denies. A DB error denies rather than passing. Existing keys inherit their owner's current epoch on migration, so nothing breaks at upgrade time - but from then on the first privilege change to an owner invalidates that owner's keys and new ones must be issued.

### Fixed

- **Quarantined L4 streams had no way back and no visible reason.** 1.4.5 parks a stream whose destination hits the infrastructure deny set, but nothing ever cleared `quarantined_at` and no handler read `quarantine_reason`, so the panel showed a `quarantined` status with no explanation and the only recovery was recreating the stream or editing the database. The reason is now shown in the stream list and on the edit page; the edit page exposes the destination (per-stream `backend_ip_override`, migration `00140`, and `upstream_port`) and clears the quarantine in the same transaction as the edit - but only when the destination passes the same screen, so an unsafe edit is rejected and the row stays parked. A new **Re-check destination** action (`POST /admin/streams/{id}/recheck`, audit `admin.stream.recheck`) re-runs the real screen for a stream whose target became safe on its own, and refreshes the reason when it did not.

## [1.4.5] - 2026-07-31

Follow-up security release to 1.4.4. Closes review round 14, including one critical control-plane path that 1.4.4 left open on the resync path.

### Security

- **Legacy stream targets bypassed the new screen on every push**: the create/update handlers screened stream destinations, but the config builder loaded every active stream and its stored upstreams straight from the DB, so a row written before the upgrade - or one whose destination only later became a managed node address - was re-emitted verbatim by boot push, manual resync and drift recovery, forwarding raw traffic to Caddy's unauthenticated admin API. Every stream destination (primary and each upstream) is now re-screened at emission time in the new `internal/streamguard` package, a deny set that cannot be loaded fails the whole push closed, and unsafe rows are quarantined (`stream_routes.quarantined_at` / `quarantine_reason`, migration `00137`) with an audit entry instead of being silently dropped.
- **Stream hostname validation and pinning used different DNS answers**: upstream screening resolved the host once to validate it and a second time to pick the address it stored, so an attacker-controlled DNS server could answer with a public address first and a metadata/loopback address second - and the second one was persisted and dialed. Resolution now happens exactly once, every returned address is checked against both the generic SSRF policy and the infrastructure deny set, and the pinned literal comes from that validated answer.
- **Migration `00136` turned every historical alias claim into ownership proof**: it backfilled `routes.aliases_verified` straight from `routes.aliases`, with no TXT check and no trusted provenance. Before `00136` a scoped or reseller admin could persist an alias on their own route without proving they controlled that hostname, so after upgrading to 1.4.4 a pre-positioned victim hostname became authoritative - it entered the Caddy host matcher and the on-demand-TLS ask allow-list, and would route traffic and receive a certificate as soon as its DNS reached the shared node. Migration `00138` parks every backfilled claim in the new `route_alias_legacy_claims` table and resets those aliases to unverified. MySQL and SQLite are both affected and both repaired.
- **Bulk "retry SSL" reactivated an unverified primary hostname**: a tenant-scoped edit correctly resets `domain_verified` and drops the route to `pending_dns`, but bulk `retry_ssl` moved any SSL-enabled route to `pending_ssl` - a serving status - without checking ownership. A scoped admin could repoint an owned route at an unowned hostname and bulk-retry it straight back into the host matcher, serving that hostname over HTTP once the victim's DNS reached the node. Bulk retry now requires `domain_verified=1`, and the node config builder additionally refuses to emit any route whose domain is unverified, whatever status it carries.

### Upgrade notes - read before deploying

- **Breaking: aliases added before 1.4.4 stop serving on upgrade.** Migration `00138` removes the `00136` backfill, so every alias that never carried a DNS-TXT proof is dropped from the Caddy host matcher and stops being certificate-eligible. Primary domains are unaffected. Expect customer reports about additional domains going dark immediately after the upgrade.
- **Recovery is mostly automatic.** The panel re-checks pending aliases every ~10 minutes: as soon as the owner publishes a TXT record at `_hpg-verify.<alias>` containing the route's verify token, the alias is proven again and the node is re-pushed. Owners who already have the record in place recover on the first sweep with no action at all. The host edit form now shows each alias as `proven` or `pending`, with the token to publish.
- **Operator lever: Security -> Legacy aliases.** A `super_admin` gets a new page at `/admin/legacy-aliases` listing exactly which routes lost proof, which of their aliases are not serving, and the owning client and node - with a CSV export of the same report. Approving a claim vouches for it and restores service for the aliases the route still lists (never for aliases added after the migration); dismissing it leaves recovery to the TXT record. If you know your alias inventory is clean, "Approve all" restores the previous behaviour in one click. Reseller and restricted admins cannot reach this page.

## [1.4.4] - 2026-07-31

Security release. It closes a scan of 24 findings plus everything thirteen rounds of adversarial review turned up on top of the fixes themselves.

### Security

- **Alias-only edits bypassed domain verification**: `HostsUpdate` diffed only the primary domain and path, so an owner could add an unregistered victim hostname as an alias while the route kept its verified state - the alias landed in Caddy's host matcher and the on-demand-TLS ask endpoint treated it as verified through the parent route. Any added alias now counts as a matcher change, aliases carry their own DNS-TXT proof in the new `routes.aliases_verified` column (migration `00136`), only proven aliases are emitted or become cert-eligible, and the collision checks are re-run inside the update transaction.
- **Unchanged custom-handler chains were passed through unvalidated**: a chain stored before the allow-list existed stayed executable across edits, restarts and bulk resyncs, and `HostsClone` replicated it. The stored value is now validated on write *and* at emission time (`caddyapi.SanitizeCustomHandlers`), a non-conforming chain is quarantined instead of carried forward, and clone no longer copies `custom_config`, aliases or ownership proof.
- **`templates` and header values could read node secrets**: Caddy 2.11.1's template FuncMap ships `env`, `readFile`, `httpInclude` and `placeholder` with no sandbox, and header values expand `{env.*}` / `{file.*}` placeholders - all around a response body the tenant's own upstream controls. `templates` is removed from the allow-list and env/file/system placeholders are rejected recursively from every string in a custom chain.
- **L4 streams could target a node's own admin API**: the upstream screen deliberately allows RFC1918/WireGuard destinations (tenants proxy to private backends), but the remote-node deployment publishes Caddy's unauthenticated admin API on the node's WireGuard address - so a stream pointed at `10.66.0.X:2019` reached `POST /load` and reconfigured that node across tenants. Stream targets are now screened against an independent, fail-closed deny set built from the DB: every managed node address (`public_ip`, `wg_ip`, `api_url` host, `public_hostname`), the WireGuard control-plane IP and its whole subnet, each node's customer-tunnel gateway address, and port 2019 anywhere. Ordinary private-network backends and customer tunnel peers are unaffected.
- **Hostname stream upstreams could be rebound after validation**: resolution happened only at validation time while Caddy re-resolved at dial time. Hostname upstreams are now resolved during validation, screened against every returned address, and stored as the literal address that was checked.

### Upgrade notes - read before deploying

- **This upgrade is a non-rolling cutover.** Drain and stop every old `app` replica, purge `hpg:sess:*` in Redis, then start the new replicas and wait for `/readyz` to return 200 before admitting traffic. A pre-upgrade binary ignores the new `Restricted`/`Epoch` session fields and will treat a confined admin's session as an unrestricted platform admin; that binary cannot be patched from here. Full procedure in `docs/DEPLOY.md`.
- **Later upgrades roll normally.** From this release on, replicas heartbeat their session generation into Redis and fence on it in one direction only: the newest generation present serves, older replicas stop serving and drain, and a replica that cannot publish its own heartbeat refuses traffic. A replica advertises its generation only while it can actually serve: DB/Redis/install checks pass *and* it bound its HTTP listener, answered its own `/healthz` over loopback and held the listener for 5s. So a broken new replica - a port conflict, a bad `APP_BIND`, a listener that dies - cannot make the whole fleet unready; it exits or stays unready while the old replicas keep serving. An older replica that sees a newer generation returns `503` immediately - including on already-open keep-alive connections - and begins a graceful shutdown, so expect old containers to exit on their own during the rollout. Nothing extra to do for a rolling deploy. Rolling *back* to an older generation still needs every newer replica stopped first (~20s for its fleet key to expire) - the older binary is the lenient one and will not serve alongside a newer one.
- **Everyone is logged out.** The session and pending-2FA namespaces are versioned (`hpg:sess2:`, `hpg:2fa2:`).
- **Shared caching is now opt-in per route.** Existing routes keep serving, but nothing is stored in a shared/CDN cache until you tick "content is public" on the route. This is deliberate: the old default advertised authenticated and audience-restricted responses as publicly cacheable.
- **Migrations 00132-00136** run on startup. `00134` and `00135` repair privilege rows left inconsistent by older code paths; neither has a down migration, because re-widening those accounts would reintroduce the escalation. `00136` adds per-alias verification and backfills existing aliases as proven, so live sites do not drop.
- **Custom-handler JSON is now allow-listed.** Any stored chain outside the allow-list is quarantined - it stops being emitted to nodes on the next resync. `reverse_proxy`, `templates` and `rate_limit` are the notable exclusions; the panel's native features replace them. Check any route using the Custom JSON tab before upgrading.

### Security

- **A limited admin could reach Caddy's admin API through their own route**: custom-handler JSON was accepted after checking only that each object had a `handler` key, so a `reverse_proxy` pointed at `127.0.0.1:2019` turned a public route into a path to the node's unauthenticated control plane - full takeover of that node and every tenant on it. Custom handlers are now restricted to a strict allow-list (`headers`, `encode`, `rewrite`, `vars`, `request_body`) with per-handler property checks, nested handler chains are rejected at any depth, and editing the chain at all requires a full platform admin. The Custom JSON tab is hidden for limited admins. Note: `rate_limit` is no longer accepted in custom JSON (its zones contain `match` blocks) - the panel's native rate limiting replaces it.
- **Editing a host inherited its DNS verification**: `HostsUpdate` accepted any replacement domain and left `domain_verified` set, so an admin owning one verified route could re-point it at another tenant's hostname - with a more specific path it intercepted their traffic without ever proving ownership. Domain edits are now validated, checked for cross-tenant collision, and atomically reset verification, token, status and issuance in the same transaction as the edit.
- **Bulk "move node" accepted any node id**: the destination was written without checking that the node exists, is approved and enabled, or belongs to the route's placement group, letting a limited admin drop their route onto another tenant's or a platform node. The move now resolves and authorizes the destination inside one transaction.
- **Stream edits skipped the internal-address screen**: `StreamsCreate` screened every upstream, `StreamsUpdate` did not, so an edit could add `127.0.0.1:2019`, a link-local or a cloud-metadata address and expose it through the public L4 listener. Both paths now share one screening helper.
- **The route-overlap predicate did not match Caddy's semantics**: it recognised only a leading `*.` and ignored IDNA, so `bar.*.example.com` overlapped `bar.foo.example.com` in Caddy but not in the shadow check - the same gate-bypass in a different spelling. Host comparison now canonicalizes like Caddy (IDNA + lowercase) and intersects per label in any position, including wildcard-versus-wildcard and the empty catch-all matcher; unmodellable matcher forms are rejected on write and treated as overlapping if already stored.
- **Client-scoped admins could provision global infrastructure**: a restricted admin passed the broad `/admin/hosts*`, `/admin/streams*` and `/admin/clients*` allow-list and reached the self-provisioning creates, which left `ownerScope=0` / `reseller_id NULL` - global routes (landing DNS-verified), listeners on any approved node, and platform-direct accounts outside their scope. `selfProvisionScope` now classifies the caller from the DB rather than the session flag, and `HostsCreate` derives its owner scope from it, so no limited principal can take the trusted path.
- **Plan authorization failed open**: `planAccessible` converted a denial into an approval, so a restricted admin could attach any guessed foreign plan; `ClientChangePlan` never checked plan ownership at all. One mandatory fail-closed helper (`authorizePlanForClient`) now guards `ServicesCreate`, `ServicesUpdate` and `ClientChangePlan`, with a capacity check on plan changes.
- **Promoting a restricted admin produced an unrecoverable account**: `is_restricted`, `reseller_id` and scope rows survived promotion to `super_admin`, so the account relogged in confined and the scope editor refused to repair it. Promotion now clears confinement in the same transaction as the epoch bump; a `super_admin` is additionally treated as never confined.
- **A permissive wildcard route shadowed newly added protected routes**: the incremental push probe compared host strings for exact equality, so adding a gated `app.example.com` route while `*.example.com` already existed simply appended it. Caddy matches terminal routes top-down, so the wildcard kept serving unauthenticated requests and the new SSO/basic-auth/portal/mTLS gate never ran. Full-config ordering and the incremental probe now share one overlap predicate and cannot drift apart again.
- **Authorization was cached**: a revoked, demoted or deleted admin kept working until a cache entry expired. Sessions now carry an authorization epoch read authoritatively from the DB on every request, and every privilege change bumps it inside the transaction that made the change. (Correction: as shipped in 1.4.4 this covered cookie sessions only - API keys still bypassed it. Fixed in 1.4.6.)
- **Shared caches could store authenticated responses**: routes behind SSO, basic auth, portal or mTLS, and routes restricted by IP or geo, are emitted `private, no-store`. `Set-Cookie` is stripped only from responses actually emitted as publicly cacheable.
- **Rate limits were bypassed by cache hits**: a cache hit short-circuits the handler chain, so a `rate_limit` emitted after the cache handler never saw repeat requests. It is emitted first now.
- **Backup verification could OOM the panel**: `Verify()` buffered the whole artifact (up to 2 GiB) plus a second in-memory plaintext buffer, so a compromised or malfunctioning destination could kill the control plane with an oversized object. Downloads stream into a bounded temp file while hashing, capped at the recorded artifact size, and decryption streams to disk instead of a `bytes.Buffer`.
- **FTPS backup destinations**: PASV/EPSV addresses advertised by the server are validated against the same rules as the control connection, so a hostile server cannot steer the data channel at loopback or link-local. The custom dialer applies TLS itself, since the library skips its own wrapping once a dial hook is set.
- **Mixed-version fleets**: each replica heartbeats its session-schema generation in Redis and `/readyz` fails while a *newer* generation is live, or while this replica's own heartbeat is missing/stale (`internal/auth/generation.go`, wired into `internal/obs.Health`). The ordering is deliberate: a symmetric check would deadlock a rolling upgrade, while yielding to the newer generation keeps the fleet available and always leaves the stricter binary in charge. This protects upgrades *after* this one. A replica also binds its listener before it starts the beacon and only advertises after answering its own `/healthz` over loopback and holding the listener for 5s (`internal/obs/serving.go`), so a new process that cannot bind never latches the fence on a healthy fleet. The legacy-minting watch no longer reports "all clear" when Redis fails or a record fails to decode - it says it could not tell.
- **Tenant-limited API keys** can no longer reach global provisioning endpoints.
- Reseller suspension, deletion and admin assignment are atomic: a failed enumeration or a mid-list failure can no longer report success while leaving part of a reseller's admins holding valid sessions.

### Fixed

- Statistics day buckets are decoded per driver instead of assuming MySQL's `time.Time`, so daily charts are correct on SQLite.

## [1.4.3] - 2026-07-31

### Added

- **`hpg-restore` ships in the app image** (`/app/hpg-restore`): standalone operator tool that decrypts + unpacks a `.tgz.age` backup artifact (custom `HPGBK2` chunked AES-256-GCM stream) into `dump.sql`, `install_state.json` and `wg/`. It never touches the live DB or filesystem - replay stays a manual step (#6).

### Fixed

- **Manual-restore instructions in the UI were wrong (#6)**: the backups page showed an `openssl enc -d -aes-256-cbc` command that can never decrypt the actual artifact format. The panel now documents the real `hpg-restore` procedure.
- **Restore drill failed with `Error 1049: Unknown database` (#6)**: the drill connection put the not-yet-created `hpg_drill_*` schema in its DSN before `CREATE DATABASE`. Schema create/drop now run on a bootstrap connection with no default schema.
- **ghcr images were private/unlinked (#7)**: all four images now carry the `org.opencontainers.image.source` OCI label and the packages are public - anonymous `docker pull` works again.

## [1.4.2] - 2026-07-29

### Added

- **Container-name backends over a WireGuard tunnel**: a host's backend can now be a container/compose name (e.g. `app`, `tunnora-controlplane`) instead of an IP. The panel binds the tunnel peer as the route's DNS resolver and Caddy resolves the name through the tunnel (dynamic upstreams). The tunnel installer now ships a container-DNS helper (dnsmasq bound to the peer's WireGuard IP, container names + compose aliases refreshed every 15s). The backend **port must be published on the peer host** (`ports:` in compose) - names resolve to the peer itself. Re-run the tunnel install script on an existing peer to add the helper; `install.sh ... -s -- remove` cleans it up.
- **"Backend via" tunnel picker on the add-host form**: a route can be bound to a WG tunnel at creation time instead of creating it first and editing it afterwards. Leave the backend host empty to dial the peer IP. The selected tunnel must belong to the same client and exist on the placed node.

### Fixed

- **Hostname backends were silently discarded when a tunnel was selected**: saving a host with `Backend via = WG tunnel` and a non-IP backend cleared the field and fell back to the peer IP, so typing a container name appeared to "revert" on every save. The name is now kept and resolved through the tunnel.
- **Fan-out routes used the primary node's peer as DNS resolver**: in `active_active`/`failover` groups the secondary nodes received the primary's peer IP as their resolver - a peer that has no interface on those nodes - so container-name routes 502'd on failover. The resolver peer is now selected per node from the same peer group as the backend tunnel.

## [1.4.1] - 2026-07-27

### Fixed

- **Customer tunnel fails with `Error: ipv4: Address already assigned` (#5)**: HA tunnel nodes sharing a tunnel subnet could allocate the *same* customer IP (allocation is scoped per node), so the rendered `.conf` repeated it on the `Address` line and `wg-quick` refused to start. Duplicate IPs are now deduplicated (and fully-identical `[Peer]` blocks collapsed); an HA group also can't be created with the same node listed twice. Re-download the tunnel `.conf` from the panel to repair an affected install.
- **Stray `\r` corrupting generated configs (#4)**: a carriage return smuggled inside a panel setting (e.g. a WireGuard endpoint pasted on Windows) flowed into `wg0.conf`, `docker-compose.yml` and the node `Caddyfile`, causing errors like `Invalid handshake initiation`. `node-join.sh` now strips CR from the manager response, and `wireguard.*` settings are whitespace-trimmed at load (repairs legacy rows too). Thanks @offzen for the report and the PR that pinpointed it.

## [1.4.0] - 2026-07-15

### Added

- **SQLite database engine**: the panel now runs its full MySQL-dialect query set on SQLite, so a homelab/single-node install needs no MariaDB - pick `db_driver=sqlite3` in the install wizard. Migrations, the missing SQL functions (`NOW`, `DATE_FORMAT`, `GREATEST`, `SHA2`, …), engine-native backup dump and restore-drill are all covered. MySQL/MariaDB stays the default for multi-writer/scale deployments; SQLite runs single-writer (`MaxOpenConns(1)`).
- **Serve operator-imported TLS certs on the edge**: a manual certificate linked to a route is now pushed to that route's node(s) and served for its domain over TLS with no ACME (`apps.tls.certificates.load_pem`). Previously manual certs were only stored/monitored. A pooled cert matches its SNI before on-demand issuance, so private-CA / internal domains just work; unlinked certs stay import-only.
- **Group-first add-host form**: `/admin/hosts/new` leads with the node group / mode, gates on the DNS-ownership check, and lands on the edit page - a clearer path than the old flat form.
- **Health-driven DNS steering** and **RTT tracking from health probes**: nodes record round-trip latency and DNS can steer away from unhealthy nodes.
- **Inbound PROXY protocol for HTTP**: read the real client IP from an upstream L4 balancer/tunnel (per-node, allow-listed).
- **Doctor preflight checks** for the panel and node-agent.

### Fixed

- **Multi-node cluster drops routes on non-anchor nodes (#3)**: a route on a node group compiled `routes: 1` only for the node matching `caddy_node_id`; every other node in the group got `routes: 0` and answered `NOP`. The config builder now emits the route for every node serving it (direct assignment or `route_node_assignments` fan-out), so all peers in an `active_active`/`failover` group get the identical payload.
- **Enabling WAF could brick a node**: Coraza's audit log opens `/var/log/caddy/waf-audit.log` at config-load; a missing dir made Caddy reject the whole `/load` (400) and freeze the node. The edge image now bakes the directory.
- **Enabling GeoIP could brick a node**: the panel emitted a maxmind matcher even when the country DB was absent, so Caddy rejected the whole node config. Geo is now gated on the DB being present.
- **Blank Manual Certificates page**: `/admin/manual-certs` rendered only chrome (no import form or table) because the page was missing from the admin layout's content dispatch. Added, plus a test that fails if any admin page is left undispatched.
- **Already-expired auth tokens on non-UTC servers**: password-reset / node-join / registration tokens computed expiry in Go-UTC but checked it against DB-local `NOW()`, so a fresh token could be born expired on a non-UTC server. Expiry is now computed DB-side.
- **Module capability flags not passed to the app**: the compose forwarded only `LAYER4`/`CACHE`; WAF/GeoIP/rate-limit/weighted-LB flags an operator set in `.env` are now honored.
- **Compose network race**: `geoip-init` is pinned to the internal network so its implicit default network can't collide with the pinned `172.18.0.0/16` subnet.

## [1.3.4] - 2026-07-12

### Fixed

- **First-run On-Demand TLS 403 (#1)**: on a clean install the panel's own domain lived only in `caddy_nodes`, so `/internal/ask` denied Caddy's cert request and the panel could never provision its own certificate. The panel's `APP_URL` host is now always approved for issuance.
- **First-run login loop over HTTP IP (#1)**: the session/auth cookie `Secure` flag was static from config, so accessing the panel via `http://<IP>:8080` before TLS was set up made browsers silently drop the cookie (endless redirect to login). `Secure` is now derived per-request - kept on real HTTPS (direct TLS or `X-Forwarded-Proto: https`), dropped on plain HTTP. Never upgrades a request that config marked insecure.
- **WireGuard node-to-master 0 bit/s stall (#2)**: Docker forces the kernel `FORWARD` policy to `DROP`, so node-to-master traffic that DNATs into a published container port was silently dropped (infinite TCP retransmits). The master `wg0.conf` now installs `FORWARD` accept rules for `wg0` on interface up and removes them on down; harmless on non-Docker hosts.

## [1.3.3] - 2026-07-04

Recorded after the fact; this release was tagged without a CHANGELOG section.

### Security

- Second-pass audit findings F-07..F-19 and hardening batch S-01..S-06:
  supply-chain and break-glass gates, per-key quota, portal CSRF, error leaks,
  secret handling, SQLite path handling.
- Route-edit takeover, tenant scoping, and rate-limiter / `X-Forwarded-Host`
  hardening.

### Added

- Complete OpenAPI specification with a dynamic server URL and role-scoped
  visibility.
- Reseller Terraform resources (F6b) and their documentation.

### Removed

- The `sqlc` code generation step, which was unused and broke the release
  build.

## [1.3.2] - 2026-07-03

### Fixed

- **Admin resellers page 500**: `/admin/resellers` returned HTTP 500 for super-admins because a page-local `Features` field shadowed the shared nav-gating one. Renamed to `PkgFeatures`.
- **Blank client route pages**: `/app/routes/{id}/edit` and `/app/routes/{id}/logs` rendered empty for clients - the layout content dispatch had no branch for those pages (handlers and templates already existed). Both now render.
- **WAF ingest throughput**: a full 500-event batch could not finish within the 30s budget (it did ~2000 sequential DB round trips) and looped 503s in production. Route resolution now runs as one indexed query per batch and inserts commit in one transaction per batch.

### Added

- **Backend-server registry**: manage named backend servers (name + IP + external reference) under `/admin/servers`, reseller-scoped, and pick one from a dropdown in the service form instead of retyping raw IPs.
- **Plan-driven port range**: selecting a plan auto-fills a service's end port from the plan's port count; only the start port is entered.
- **First-free-port pre-fill**: the client new-route form pre-fills the first unused port from the client's pool.

### Changed

- **Port-collision guards**: reject a service port range that overlaps another service on the same backend IP, and a route port already used within its service.
- **Client portal**: removed the duplicate sidebar dark/light toggle (top-bar one stays); `Cmd/Ctrl+K` command palette now works in the client portal.

## [1.3.1] - 2026-07-02

### Fixed

- **DNS domain-ownership proof**: the panel now reads the `_hpg-verify` TXT record straight from the domain's authoritative nameservers instead of the container's default resolver. Fixes verification failing when the record is published and visible to external tools but the container's Docker DNS returns a stale/split-horizon answer, without weakening the proof (it stays anchored to the zone's delegation). The A/CNAME serving check uses public resolvers for the same reason.
- **WAF event ingest loop**: a backlog could get stuck re-shipping forever. Per-route pruning moved off the per-event hot path (once per route per batch), the ingest handler no longer aborts on client disconnect mid-batch, unattributed (route-less) events are now globally capped, and an incomplete batch returns a retryable error so no events are silently dropped. A concurrency cap sheds load under retry storms.
- **Node control-plane rate limiting**: authenticated node endpoints (`/api/node/*`, `/internal/*`) are exempt from the unauthenticated-POST limit, so a busy node's WAF/access-log batches can no longer 429 themselves into a stall.

### Removed

- **Client support/contact form**: removed the in-app contact page and its mail path.

## [1.3.0] - 2026-07-02

### Reseller multi-tenancy

- **Resellers**: a reseller owns a set of clients (and optionally its own plans + branding) and is managed by a reseller-admin who sees ONLY that reseller's clients - never platform-global infra or other resellers.
- **Explicit admin tiers**: super_admin > unrestricted platform admin > reseller-admin (`users.reseller_id`) / client-scoped admin (`users.is_restricted` + `admin_client_scope`). Restriction is now an explicit opt-in flag, no longer inferred from assignment-row count.
- **Reseller-scoped plans**: plans may be global (available to every tenant) or owned by one reseller; reseller-admins create and manage only their own.
- **Self-service provisioning**: reseller-admins provision their own clients, hosts, services, routes, tunnels and L4 streams, all bound to the reseller's ownership.
- **Per-reseller branding**: client portal + public status page overlay the owning reseller's brand name, logo, colours and support email.
- **Suspend/resume**: suspending a reseller fails closed - reseller-admin scope resolves to nothing (never falls through to platform-wide access), and their sessions are revoked immediately.
- **Super-admin management UI** for reseller CRUD, client assignment and reseller-admin provisioning.

### API & Terraform

- **Multi-tenant API v1 key scope**: a reseller-admin API key is transparently scoped to its own clients/plans and cannot touch global infrastructure (nodes, node pools, global plans, client provisioning are platform-admin only).
- **Terraform provider** (`terraform-provider-hpg`, in-repo nested module): resources `hpg_node_pool`, `hpg_node`, `hpg_plan`, `hpg_client`, `hpg_service`, `hpg_route` - a thin client over API v1 with import support and async-SSL awareness. Ships GoReleaser + release workflow for turnkey Terraform Registry publishing.

### Deployment

- **Lite stack**: `deploy/docker-compose.lite.yml` runs stock Caddy with every edge module disabled (`*_AVAILABLE=0`), for installs that do not need WAF/GeoIP/L4/cache/rate-limit. Full-vs-lite guidance added to the install docs.

### Security

- Closed multiple reseller-boundary and IDOR gaps found by adversarial review: scope-checked single-service, client status-slug and bulk admin handlers; restricted plan mutation to unrestricted platform admins; scoped L4 streams to the owning client.
- Fixed a scope-escalation footgun by making admin restriction explicit (`users.is_restricted`) instead of inferring it from `admin_client_scope` row count.
- Terraform `hpg_service` delete now calls the registered `DELETE /services/{id}` (previously an unregistered `POST /delete` whose 404 was swallowed as success, leaving services live while dropping them from state).
- Scoped `ClientDelete` so a reseller-admin can destroy its own client via the API/Terraform.
- Earlier hardening batch: rotate all `_enc` columns per purpose, force remote-backup encryption, configurable Caddy Admin API bind, AI-chat retention + rate-limit + error redaction, Docker hardening.

## [1.0.0] - 2026-06-28

### Authentication & Access Control

- **Argon2id** password hashing (3 iterations, 64 MiB, 2 threads, ~150 ms verification).
- **2FA**: TOTP (30-second window, QR enrollment, recovery codes), Email OTP, SMS OTP, WebAuthn/passkeys (discoverable login, sign-count tracking, backup eligibility).
- **RequireAdmin2FA** enforcement middleware with 60-day first-login grace period.
- **OIDC sign-in** (Authentik, Microsoft, generic): PKCE S256, nonce verification, auto-provisioning, configurable scopes, SSRF-guarded discovery.
- **OAuth2 social login**: GitHub and Google as forward-auth portal providers.
- **Multi-provider CAPTCHA**: Cloudflare Turnstile, hCaptcha, reCAPTCHA v3 - live site-key reload from DB every 30 seconds.
- **API keys**: `hpg_PREFIX_SECRET` format, HMAC-SHA256 fast-path verification, per-key RPM cap, last-used IP and timestamp tracking, revocation and expiry.
- **Brute-force lockout**: 10 failed logins per 15 minutes, Redis-backed, per-IP.
- **Password reset**: email + 30-minute single-use token (FOR UPDATE locking on redeem).
- **Auditable impersonation**: super-admin sees client portal; every action attributed to admin + impersonated user in audit log; banner on all pages.
- **Scoped admin access**: `admin_client_scope` assignments for non-super-admin staff; scope enforced on tunnels, host logs, exports, and all write surfaces.
- **Session security**: per-session CSRF token, Redis-backed sessions, configurable TTL, destroy-all on password reset.

### Proxy Configuration

- **HTTP routes** with full per-route control: upstream scheme (http/https), SNI pinning, skip-TLS-verify, custom Host header, response compression (gzip + zstd).
- **Load balancing**: `round_robin`, `least_conn`, `ip_hash`, `weighted_round_robin`, `uri_hash`, `header`, `cookie` (with HMAC secret).
- **Active health checks**: URI, interval, timeout, expected status, fail threshold.
- **Passive health checks**: consecutive failures, fail duration.
- **Per-route timeouts**: dial, read, write, idle configurable.
- **Multi-upstream support**: dial list per route with independent health state.
- **HTTP cache** per route (Souin/caddy-cache-handler module): TTL, Vary header, GET/HEAD only, skips auth routes.
- **Rate limiting** per route (caddy-ratelimit module): zone, key (`{http.request.remote.host}` default), window, max events.
- **WAF (Coraza/corazawaf)**: OWASP CRS, detection-only or blocking mode, custom SecLang directives, per-route toggle, rule suppression, event acknowledgement. Requires non-stock Caddy build.
- **GeoIP country/continent blocking** (caddy-maxmind-geolocation module): allow/deny mode, ISO 3166-1 country codes, continent codes (AF/AN/AS/EU/NA/OC/SA), configurable response code, fail-closed option, CIDR bypass list, CIDR always-block list. Weekly MaxMind DB download. Requires non-stock Caddy build.
- **mTLS** (stock Caddy tls_connection_policies): per-tenant CA generation, client cert issue/revoke, require_and_verify or request mode, path-based RBAC via panel internal forward-auth endpoint.
- **L4 TCP/UDP streams** (caddy-l4 module): SNI routing, configurable log retention. Requires non-stock Caddy build.
- **SSO forward-auth**: any Authentik/Authelia-compatible provider, per-route, strict zero-trust mode, copy-headers, trusted-proxies.
- **Built-in forward-auth portal**: panel-hosted login gate with OAuth2 social login, TLS, custom dial.
- **HTTP basic auth**: single-user or multi-user (JSON array, bcrypt hashes).
- **IP access lists**: CIDR allow/deny, block-all mode, maintenance allow-list.
- **Maintenance mode**: 503 static response, custom message, IP allow-list bypass.
- **Location rules**: path-specific proxy, redirect, rewrite, or block within a single host.
- **Custom JSON handlers**: admin-supplied Caddy handler array injected into route config.
- **On-demand TLS** with `/internal/ask` allowlist gate and DB lookup.
- **DNS-01 wildcard ACME** (caddy-dns module): per-provider credentials, per-zone policies.
- **Manual TLS certificate import** with expiry monitoring and alerts.
- **Configurable ACME CA**: Let's Encrypt, ZeroSSL, or custom URL.
- **IPv6 dual-stack**: verified dual-stack listen config and upstream dial.
- **DNS resolver controls**: per-route resolver IP, WireGuard-routed resolver, address family preference.

### WireGuard

- **L3 mesh**: automatic peer add/remove via `wg syncconf` (~10 s apply time).
- **One-command node auto-join**: admin generates a one-time token (30-minute TTL); remote VPS runs `curl | sudo bash` to install WireGuard, Docker, Caddy, and register itself.
- **WireGuard-over-WSS** (wstunnel): firewall-traversal for nodes behind CGNAT; node-agent supervises wstunnel process and publishes availability.
- **Key rotation scheduler**: bounded per-tick execution, consistent timestamp handling.
- **nftables enforcement**: node-agent verifies ip_forward, firewall backend, MTU; blocks cross-peer traffic.
- **Per-tunnel bandwidth stats**: ingress/egress bytes tracked and surfaced in admin UI.

### Multi-tenancy & Client Portal

- **Client tenants** with plan-based quotas: `max_domains`, port ranges, RPM caps per tier.
- **Two plan types**: `restricted` (admin pins backend IP + port range) and `npm` (full client self-service).
- **Customer portal** (`/app`): service listing, domain route CRUD, DNS pre-check, SSL retry, 2FA self-enrollment, API key management.
- **Client self-registration**: opt-in toggle in settings; configurable default role.
- **Client tags**: operator-defined labels for tenant filtering and segmentation.
- **Custom fields**: operator-defined metadata fields for clients and hosts (JSON-backed per-entity storage).
- **Host groups**: named groups with filter and badge in admin host list.

### AI Assistant

- **Multi-provider streaming**: Anthropic, OpenAI, Gemini, OpenRouter via direct HTTP (`net/http`), encrypted API keys in DB.
- **Scoped read-only tool-calling**: admin tools (fleet-wide), client tools (own services only, cross-tenant isolation enforced via `client_id IN` filter).
- **Available tools**: traffic stats, top hosts, top countries, route logs, route detail, client detail, node detail, plan violations, active alerts, list clients/routes/nodes/plans/services.
- **Floating bubble**: type-to-start UX, in-panel conversation list, auto-title at 5 turns.
- **Markdown rendering**: mdlite.js with table support, code blocks, inline formatting.
- **Per-user rate limiting** and anti-hallucination system prompt hardening.

### Monitoring & Analytics

- **Prometheus poller**: scrapes Caddy `/metrics` every 60 seconds; stores `node_traffic_samples` deltas; 14-day retention; ~20 k rows/node at 60 s interval.
- **Hourly log rollups**: aggregate bytes sent/received, request count, country breakdown; survives raw-log prune; 14-day retention.
- **Admin stats page** (`/admin/stats`): KPI cards, doughnut (route status), 24 h request line chart, audit-event bar chart, per-node traffic table, top clients, recent routes. Chart.js 4.4.
- **World traffic map**: country-level heatmap of visitor traffic; visible to both admin and client roles (client sees own routes only).
- **Alert rules**: high-error-rate detection (5xx ratio), custom threshold alerts, manual certificate expiry alerts.
- **Access log analytics**: bytes sent/received, protocol, country, ASN per request; analytics charts on host logs page.
- **Node egress IPs**: display and per-tunnel bandwidth in node detail view.

### REST API

- **`/api/v1`** endpoints: services (CRUD + port assignment), routes (create/delete/verify-DNS/retry-SSL), nodes (list/register/resync), health.
- **Idempotency keys**: per-request deduplication, 24-hour TTL.
- **Per-key rate limiting**: RPM cap enforced at middleware, 429 on exceed.
- **FOSSBilling provisioning integration**: external billing system can provision services via API.
- **NPM importer**: migrate hosts from Nginx Proxy Manager config format.

### UI & Design System

- **Dark-ops console** (P0-P6 redesign): teal accent token system, gold secondary accent, semantic color layer, Tailwind bridge.
- **Command palette** (`Cmd+K`): fuzzy search across admin and client nav items, keyboard-first navigation.
- **Right-sheet drawer**: slides in from right for modals, inline edits, route details.
- **Collapsible navigation groups** with greeting header and CTA button.
- **Dark / light mode**: localStorage preference + `prefers-color-scheme` fallback.
- **Inter font** with consistent type scale across install, auth, admin, and app layouts.
- **40+ admin templates**: dashboard, hosts, clients, plans, services, nodes, streams, tunnels, certs, WAF events, audit, stats, alerts, access groups, users, mTLS, backups, DNS providers, webhooks, branding, world map, AI chat, host logs, and more.
- **13 client portal templates**: dashboard, services, routes, route logs, tunnels, API keys, account, 2FA, world map, contact.
- **htmx** for HTMX partial updates on host-delete and DNS-check flows.
- **Row-action kebab menu** unified across all list tables.

### Audit & Security

- **Audit log**: every write operation logged with actor ID, IP, impersonator ID, and timestamp; filterable admin page.
- **CSRF middleware**: per-session token, constant-time compare, applied to all authenticated non-GET routes.
- **CSP**: per-request nonce, `default-src 'self'`, script-src nonce-only + captcha vendor exceptions.
- **HSTS**: 63 million seconds with `includeSubDomains`.
- **IDOR protections**: scope-checked before every read or write on tunnels, bandwidth data, host logs, log export, live streams.
- **Stored-XSS fix** in custom-field definition list; atomic host metadata persistence.
- **Static file directory listing** disabled (`noDirListing` wrapper).
- **API key plaintext** never returned via redirect; inline on create response only.
- **Atomic audit clear** and WAF global purge restricted to `super_admin` role.

### Infrastructure & Deployment

- **Docker Compose stack**: `app` + `mariadb` (MariaDB 11) + `redis` (Redis 7) + `caddy` (xcaddy with cache-handler, L4) + `geoip-init` (volume prep) + `hpg-node-agent` (log forwarder, WG sync) + `wireguard` sidecar (profile: `mesh`).
- **4 installation profiles**: `homelab` (single owner), `smallteam` (shared ops), `advanced` (DevOps/fleet), `provider` (hosting provider with multi-tenant).
- **Dual database backends**: MariaDB/MySQL (default, recommended for production and multi-node) and SQLite (`DB_DRIVER=sqlite3`, embedded pure-Go driver, no separate service, intended for homelab/single-node). Backend is chosen during the install wizard or via `DB_DRIVER` env var.
- **goose migrations**: 117 migrations, out-of-order apply via Provider API with `WithAllowOutofOrder(true)`, MySQL GET_LOCK serialization for concurrent boots; runtime SQL transformer rewrites MySQL DDL to SQLite-compatible syntax.
- **Pure static Go binary**: distroless `nonroot` runtime, ~21 MB image, ~28 MB idle RAM.
- **Node agent** (Go): WireGuard peer sync, nftables verification, wstunnel supervision, access log forwarding, WAF audit log forwarding, GeoIP DB distribution, health reporting.
- **Backup targets**: S3 (MinIO-compatible), SFTP, FTP; restore drill CLI endpoint.
- **Instance sync**: master/slave HPG config replication for multi-panel deployments.

### Fixed

- Tunnel hard-delete revokes WireGuard peer before removing DB row so node agents observe removal intent.
- Host log CSV/JSON export enforces per-session rate limit and scope checks.
- AI provider responses decoded with bounded reader (prevents unbounded memory consumption on large completions).
- Six admin/app form templates missing `csrf_token` hidden inputs (clients, plans, services, users, route-new, routes-list) - CSRF middleware now accepts them.
- API key plaintext no longer leaks through URL query string.
- `/static/` directory listing disabled.
- Stored-XSS in custom-field definition list with atomic host metadata persistence.
- mTLS RBAC scope checks, cert subject ambiguity, body buffering, portal OAuth cross-host state.
- Instance sync context race, slave resync notification, and geo SQL argument mismatch.
- WAF event pipeline: wire coraza-caddy audit directives and agent env correctly (events log was always empty before fix).
- Settings `#banner` and `#instances` tabs showed empty pane due to DOM mid-parse IIFE timing; fixed with `DOMContentLoaded` deferral and lazy pane query.
- Captcha provider-switch login lockout: prevented by preserving provider on partial config.
- Custom `onmouseover`/`onmouseout` inline handlers replaced with delegated `data-action` listeners (CSP violation).
- Node capability probe: removed fake `/modules` probe; gate WAF/GeoIP/rate-limit via env-flag fallback.
- Prefill node edit form with effective capabilities so save cannot accidentally disable env-backed modules.
- WAF `action` value corrected from `'block'`/`'detect'` to `'blocked'`/`'detected'` in SQL queries.
- `DATE_FORMAT` used for timestamp columns in AI tool queries (`parseTime=true` breaks `*string` scan).
- Access log `request.host` field parsing (every ingested line was dropped without this fix).
- Caddy access log file stayed empty: removed invalid `logger_names` wildcard.
- GeoIP self-provisioning volume permissions; surface refresh errors in settings UI.
- Forward-DROP alarm suppressed when Docker iptables covers the rule.
- Live-tail SSE killed by absolute `WriteTimeout`: use `ResponseController` for flush.
- mTLS CSP blocks inline `onclick` handlers: use delegated `data-action`.
- OAuth account state: fail-closed on undecryptable secret; clamp mTLS leaf to CA NotAfter.
- Saved filter load: escape LIKE wildcards, wire filter restore on page load.
- `saved_filters` FK type mismatch crashing boot.
- AI chat FK name collision crashing boot (`ai_chat` tables).
- OIDC `users.oidc_subject`/`oidc_issuer` legacy columns dropped cleanly (migration 94).
- `plans.websocket_enabled` column name inconsistency in ownership and violation queries.
- `clients.plan_id` join corrected to go via `services.plan_id`.
- Fix cross-attribute `{{if}}` context mismatch in admin dashboard template.
- IP access list syntax parsing.

### Security

- IDOR protections added for admin tunnel actions, bandwidth data, host log pages, host log JSON, host log export, and live log streams.
- Admin scope wiring initialized at server startup (not deferred to first request).
- SSRF-guarded HTTP client enforced on OIDC discovery, JWKS fetch, and token endpoint calls (rejects RFC 1918, loopback, link-local).
- `RequireRole` middleware applied consistently before any DB write in all admin handlers.
- `scopeCheckRoute` called before every write in multi-tenant handler chains.
- Encrypted field pattern (`_enc`, AES-256-GCM via `APP_SECRET`) applied to OIDC client secret, SMTP password, Cloudflare token, captcha secret, GeoIP license key, mTLS private keys, AI provider keys.
- Pentest findings addressed: see `docs/PENTEST_REPORT.md`.
- Internal security review: see `docs/SECURITY_REVIEW_2.md`.

---

## [0.1.0] - 2026-06-24

Initial working MVP. Go 1.26, chi router, MariaDB, Redis, Caddy 2.8, WireGuard mesh, multi-tenant client portal, plans/quotas, TOTP 2FA, OIDC, API keys, REST API v1 (partial), audit log, install wizard.
