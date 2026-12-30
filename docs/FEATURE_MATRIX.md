# Feature Matrix

Comparison of HPG with common alternatives.

| Feature | HPG | Caddy Proxy Manager | CaddyUI | Notes |
|---------|-----|--------------------|---------|----|
| Admin panel | yes | yes | yes | All three have a web UI |
| Multi-tenant clients | yes | no | no | HPG: client role with quota-isolated services |
| Reseller / white-label tier | yes | no | no | Reseller-owned clients+plans, per-reseller branding, suspend = fail-closed, scoped API keys |
| Terraform / IaC provider | yes | no | no | hpg_node_pool, hpg_node, hpg_plan, hpg_client, hpg_service, hpg_route |
| Plans / quotas | yes | no | no | Max domains, ports, RPM per plan |
| WireGuard VPN | yes | no | no | Customer tunnels + manager mesh + WG-over-WSS |
| L4 TCP/UDP streams | yes | no | no | Requires caddy-l4 module |
| WAF | yes | no | no | Requires WAF Caddy module; per-route toggle |
| GeoIP analytics | yes | no | no | Country-level; world map view |
| AI assistant | yes | no | no | Role-scoped tools, per-client access enabled by default, optional daily limit per user |
| Analytics dashboard | yes | partial | no | HPG: Prometheus-backed charts + KPI cards |
| mTLS per route | yes | no | no | Stock Caddy `tls_connection_policies`, no extra module; optional per-path RBAC roles |
| Post-quantum key exchange | yes | no | no | Hybrid X25519MLKEM768 by default; WireGuard preshared keys on mesh + customer tunnels; optional PQ-only per host |
| Manual TLS certs (served) | yes | no | no | Import cert+key, link to a route, served on the edge with no ACME |
| HTTP cache per route | yes | no | no | Souin module; per-route toggle. Shared caching is opt-in ("content is public"); auth-gated and audience-restricted routes stay `private, no-store` |
| Per-alias domain ownership proof | yes | no | no | Each alias needs its own `_hpg-verify.<alias>` TXT record; unproven aliases are not served and not certificate-eligible |
| Raw Caddy JSON per route | partial | no | no | Allow-listed handlers only (`headers`, `encode`, `rewrite`, `vars`, `request_body`), platform-admin only; a failing chain is quarantined behind a 503 |
| Audit log | yes | no | no | All write ops logged with actor + IP |
| REST API | yes | no | no | Bearer key auth; per-key RPM cap |
| SSO forward-auth | yes | no | no | Per-route; any forward-auth provider |
| Basic auth per route | yes | yes | yes | |
| TOTP 2FA | yes | no | no | TOTP + email OTP + SMS OTP + passkey |
| WebAuthn / passkey | yes | no | no | |
| OIDC login | yes | no | no | |
| Multi-node fleet | yes | no | no | Placement heuristics, node groups, drain |
| DNS-01 wildcard ACME | yes | yes | no | HPG: via caddy-dns providers; route alias `*.<zone>` serves all subdomains on one wildcard cert |
| On-demand TLS | yes | yes | no | HPG: `/internal/ask` gate with DB check |
| Backup / restore | yes | no | no | S3/SFTP/FTP; restore drill CLI |
| Install wizard | yes | yes | no | |
| SQLite or MariaDB/MySQL | yes | partial | partial | HPG: SQLite for single-node (no DB container), MariaDB/MySQL for multi-writer/scale |
| Docker Compose deploy | yes | yes | partial | HPG: single compose for full stack |
| Self-hostable | yes | yes | yes | All three are self-hosted |
| Open source | yes | yes | yes | |
