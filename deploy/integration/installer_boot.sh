#!/usr/bin/env bash
# Runs the real customer tunnel installer on hosts without systemd, "reboots"
# them and checks that the tunnel comes back. Needs Docker and the wireguard module.
set -euo pipefail
cd "$(dirname "$0")/../.."

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
DUMP_INSTALLER="$work/install.sh" go test ./internal/httpserver/handlers -run TestRenderInstallScriptBashSyntax -count=1

# Stands in for the panel: the installer's only curl call fetches the config.
cat >"$work/curl" <<'STUB'
#!/bin/sh
while [ $# -gt 0 ]; do [ "$1" = -o ] && out=$2; shift; done
printf '[Interface]\nPrivateKey = %s\nAddress = 100.96.0.5/32\n\n[Peer]\nPublicKey = %s\nEndpoint = 192.0.2.1:51820\nAllowedIPs = 100.96.0.1/32\nPersistentKeepalive = 25\n' \
  "$(wg genkey)" "$(wg genkey | wg pubkey)" >"$out"
printf 200
STUB

cat >"$work/check.sh" <<'CHECK'
set -eu
install -m 755 /work/curl /usr/local/bin/curl
# No peer answers, so the health check must fail; boot start is set up before it.
if bash /work/install.sh; then echo "FAIL: installer passed without a peer"; exit 1; fi
wg show hostyt >/dev/null
wg-quick down hostyt
"$@"
wg show hostyt >/dev/null || { echo "FAIL: tunnel did not come back after boot"; exit 1; }
bash /work/install.sh remove
if wg show hostyt >/dev/null 2>&1 || [ -e /etc/wireguard/hostyt.conf ] || [ -e /usr/local/sbin/hostyt-boot ]; then
  echo "FAIL: remove left the tunnel behind"; exit 1
fi
CHECK

run() { docker run --rm --cap-add NET_ADMIN -v "$work:/work:ro" "$@"; }

echo "== Alpine (OpenRC)"
run alpine:3.24 sh -c '
  apk add --no-cache -q bash openrc wireguard-tools
  mkdir -p /run/openrc && touch /run/openrc/softlevel
  sh /work/check.sh openrc default'

echo "== Debian without systemd (rc.local)"
run debian:13-slim sh -c '
  apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq wireguard-tools iproute2 >/dev/null
  sh /work/check.sh /etc/rc.local'

echo "installer boot check passed"
