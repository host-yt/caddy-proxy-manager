#!/usr/bin/env bash
# Runs TestSharedPortLive (internal/caddyapi/stream_shared_live_test.go)
# against a real Caddy node image: HTTPS/HTTP sites and RDP on the same
# :80/:443 listeners.
#
#   deploy/integration/rdp_shared_port.sh [image]
#
# The image defaults to the node image of the last release tag before HEAD.
# Not the compose pin, and not a tag on HEAD itself: a release PR and the tag
# run both name a version whose image does not exist yet. Host ports are
# random, so it is safe on a shared runner.
set -euo pipefail

cd "$(dirname "$0")/../.."
tag=$(git describe --tags --abbrev=0 --match 'v[0-9]*' HEAD^)
image="${1:-ghcr.io/host-yt/caddy-proxy-manager-edge:${tag#v}}"
echo "node image: $image"

tmp=$(mktemp -d)
cid=""
cleanup() {
  if [ -n "$cid" ]; then
    [ "${KEEP_LOGS:-0}" = 1 ] && docker logs "$cid" 2>&1 | tail -50
    docker rm -f "$cid" >/dev/null 2>&1 || true
  fi
  rm -rf "$tmp"
}
trap cleanup EXIT

echo '{"admin":{"listen":"0.0.0.0:2019"}}' >"$tmp/init.json"
cid=$(docker create \
  -p 127.0.0.1::80 -p 127.0.0.1::443 -p 127.0.0.1::2019 \
  --add-host host.docker.internal:host-gateway \
  --entrypoint caddy "$image" run --config /etc/caddy/init.json)
docker cp "$tmp/init.json" "$cid:/etc/caddy/init.json"
docker start "$cid" >/dev/null

modules=$(docker exec "$cid" caddy list-modules)
for m in caddy.listeners.layer4 layer4.matchers.rdp layer4.matchers.vars_regexp; do
  grep -qx "$m" <<<"$modules" || { echo "image lacks $m"; exit 1; }
done

port() { docker port "$cid" "$1/tcp" | head -1; }
export HPG_TEST_SHARED_ADMIN="http://$(port 2019)"
export HPG_TEST_SHARED_HTTP="$(port 80)"
export HPG_TEST_SHARED_HTTPS="$(port 443)"
export HPG_TEST_SHARED_UPSTREAM=host.docker.internal

for _ in $(seq 1 30); do
  curl -fsS -m 2 "$HPG_TEST_SHARED_ADMIN/config/" >/dev/null 2>&1 && break
  sleep 1
done

KEEP_LOGS=1
go test -tags integration -count=1 -v -run 'TestSharedPortLive|TestX224Fixture' ./internal/caddyapi/
KEEP_LOGS=0
