# Test "node" host for the mesh-PSK e2e harness.
#
# Stands in for a bare Debian box that an operator runs node-join.sh on:
# real bash, curl, jq, wireguard-tools and a real kernel wg0. The only
# stand-in is `docker` (see docker-shim) - node-join.sh's last step starts
# Caddy in a container, which would mean docker-in-docker for no extra
# coverage of the WireGuard paths this harness exists to test.
FROM caddy:2.11.9@sha256:4851e54a46b206517c574821bb5cc67f170d2156041e9fbc4c9193b45e84a75b AS caddybin

FROM debian:bookworm-slim@sha256:e67eeead736ff7bbe258ef088bff683635c561b1fcfefad0806c1df4ab49ce0e
RUN apt-get update -qq && apt-get install -y -qq --no-install-recommends \
      wireguard-tools iproute2 iptables curl jq ca-certificates procps \
      openresolv iputils-ping \
  && rm -rf /var/lib/apt/lists/*
COPY --from=caddybin /usr/bin/caddy /usr/bin/caddy
COPY docker-shim /usr/local/bin/docker
RUN chmod +x /usr/local/bin/docker
# nosemgrep: dockerfile.security.missing-user.missing-user -- integration test container
CMD ["sleep", "infinity"]
