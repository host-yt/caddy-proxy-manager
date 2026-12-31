# syntax=docker/dockerfile:1.7
# =========================================================================
# Caddy node image. Custom build via xcaddy embeds the Souin cache module
# so the panel's per-route `cache_enabled` flag turns into a real origin
# cache (stock caddy:2.11.9 only ships Cache-Control header emission). Same
# image is used by both the central panel node and remote join nodes.
#
# Pinned versions: bump on Caddy minor releases (sync `FROM caddy:X.Y`
# below) and audit the cache-handler tag against its CHANGELOG before
# moving past v2.x.x.
# Also pinned by digest so CI's scan and the shipped image are the same
# bytes; Dependabot (.github/dependabot.yml) rolls the digest forward.
# =========================================================================
FROM caddy:2.11.9-builder@sha256:409a9e515de42fb07fda78ac23b0c37f75d6a039858c399cad3de5c1c97eeeeb AS builder
# Souin cache-handler (per-route real cache) + caddy-l4 (TCP/UDP stream
# proxy used by the Streams admin page) + caddy-ratelimit (per-route
# rate_limit handler, gated by RATE_LIMIT_AVAILABLE) + coraza WAF (per-route
# OWASP CRS, gated by WAF_MODULE_AVAILABLE) + maxmind-geolocation (per-route
# country allow/deny matcher, gated by GEOIP_AVAILABLE; needs the mmdb at
# /data/geoip auto-distributed by the panel). cache-handler uses v0.x.x - no
# v2.x exists. caddy-storage-redis is the opt-in shared certificate storage
# (per-node checkbox + Settings -> ACME / TLS).
# Every module is pinned (@tag or @commit) for reproducible builds. The three
# caddy-dns modules with no release (digitalocean/vultr/dnsimple) pin a commit.
# DNS-01 wildcard providers. This caddy-dns/<module> list is kept in sync by
# hand with the Go provider registry (internal/caddyapi/dnsproviders.go): a
# selected provider whose module is NOT built makes Caddy reject the whole
# /load, so the two MUST match exactly (DNSProviderModules()).
# Use --replace to build Caddy with the x/net fixes for CVE-2026-97044 and
# CVE-2026-97047 until its dependency graph selects v0.64.0 or later.
# Same for go-jose (CVE-2026-116587, Caddy resolves v4.1.5) and
# klauspost/compress (CVE-2026-116591, Caddy resolves v1.20.1).
# Replace the builder's Go installation with the same patched toolchain used by
# the panel. Remove the old tree first so only files from this toolchain remain.
RUN rm -rf /usr/local/go
COPY --from=golang:1.27.5-alpine3.24@sha256:73ccbb50bd7aee45389a12248d61e76f144a841429551fd6208201b535b09868 /usr/local/go /usr/local/go
RUN xcaddy build \
      --replace golang.org/x/net=golang.org/x/net@v0.64.0 \
      --replace github.com/go-jose/go-jose/v4=github.com/go-jose/go-jose/v4@v4.1.6 \
      --replace github.com/klauspost/compress=github.com/klauspost/compress@v1.20.4 \
      --with github.com/caddyserver/cache-handler@v0.16.0 \
      --with github.com/mholt/caddy-l4@v0.1.1 \
      --with github.com/mholt/caddy-ratelimit@v0.1.0 \
      --with github.com/corazawaf/coraza-caddy/v2@v2.6.2 \
      --with github.com/porech/caddy-maxmind-geolocation@v1.0.3 \
      --with github.com/pberkel/caddy-storage-redis@v1.9.0 \
      --with github.com/caddy-dns/cloudflare@v0.2.4 \
      --with github.com/caddy-dns/route53@v1.6.2 \
      --with github.com/caddy-dns/googleclouddns@v1.1.0 \
      --with github.com/caddy-dns/azure@v0.6.0 \
      --with github.com/caddy-dns/digitalocean@04bde2867106aa1b44c2f9da41a285fa02e629c5 \
      --with github.com/caddy-dns/hetzner@v2.0.1 \
      --with github.com/caddy-dns/linode@v0.8.0 \
      --with github.com/caddy-dns/vultr@55bf3e9768beb9c465cc795fba6ee774573a5d22 \
      --with github.com/caddy-dns/ovh@v1.1.0 \
      --with github.com/caddy-dns/gandi@v1.1.0 \
      --with github.com/caddy-dns/namecheap@v1.0.0 \
      --with github.com/caddy-dns/godaddy@v1.2.0 \
      --with github.com/caddy-dns/dnsimple@0433343c56102ab9415e95486fb3dbba4a2e7d55 \
      --with github.com/caddy-dns/porkbun@v0.3.1 \
      --with github.com/caddy-dns/desec@v1.1.0 \
      --with github.com/caddy-dns/alidns@v1.0.29 \
      --with github.com/caddy-dns/netcup@v1.0.0 \
      --with github.com/caddy-dns/powerdns@v1.0.2

FROM caddy:2.11.9@sha256:ba5419d52b77fc3e52d78418342ed27f009d9d36dbae790d12a5dfbbde1b4ab7
# Release passes a fresh APK_REFRESH (run id) so this layer is never served
# from the build cache: a cached `apk upgrade` would ship packages from the
# first build after the base digest changed and miss later Alpine fixes.
ARG APK_REFRESH=
# Pull patched base packages; the pinned upstream digest lags security fixes.
RUN apk upgrade --no-cache
COPY --from=builder /usr/bin/caddy /usr/bin/caddy

# Bake the Caddyfile into the image so deploys (Portainer, plain compose,
# k8s) don't need to bind-mount it from the host. Operators that want to
# override per-deployment can still mount /etc/caddy/Caddyfile; without
# a mount, this baked copy is used.
COPY Caddyfile /etc/caddy/Caddyfile

# Coraza's SecAuditLog writes /var/log/caddy/waf-audit.log when a route enables
# the WAF. coraza-caddy opens that file at config-load: if the dir is missing
# Caddy rejects the WHOLE /load (400), freezing the node on its old config -
# same failure class as a missing geo mmdb. Compose normally mounts caddy_logs
# here, but bake the dir into the image so enabling WAF can never brick a node
# that runs without the mount.
RUN mkdir -p /var/log/caddy

EXPOSE 80 443 443/udp 2019
