#!/usr/bin/env bash
# Hostyt Proxy Gateway - remote Caddy node bootstrap.
#
#   curl -fsSL https://panel.example.com/install/node.sh | sudo bash -s -- \
#     --manager https://panel.example.com
#
# The join token is prompted for on the terminal (or read from
# --token-file PATH), never passed on the command line: argv is readable
# by every local user under /proc.
#
# Optional:
#     --token-file      /root/hpg-join-token
#     --public-hostname fra.proxy.example.com
#     --public-ip       203.0.113.10
#     --install-dir     /opt/hostyt-node
#     --wg-listen-port  51820   (only if something already owns that UDP port)
#
# Requires: bash, curl, jq, sudo (root), apt-get (or compatible distro).

set -euo pipefail

INSTALL_DIR="/opt/hostyt-node"
MANAGER=""
TOKEN=""
TOKEN_FILE=""
PUBLIC_HOSTNAME=""
PUBLIC_IP=""
# Mesh wg0 must have a FIXED source port: without ListenPort the kernel picks a
# fresh random one on every `wg syncconf`, the panel's learned peer endpoint
# goes stale, and panel->node packets are blackholed until the node's next
# PersistentKeepalive (<=25 s). 51820 is the mesh port on both ends; the
# customer tunnel is a different interface on 51821, wstunnel uses 51822/51823.
WG_LISTEN_PORT="51820"

while [[ $# -gt 0 ]]; do
  case "$1" in
    --manager)         MANAGER="$2"; shift 2 ;;
    --token)           TOKEN="$2"; shift 2
                       echo "[!] --token is deprecated: it is visible in the process list; use --token-file or the prompt" >&2 ;;
    --token-file)      TOKEN_FILE="$2"; shift 2 ;;
    --public-hostname) PUBLIC_HOSTNAME="$2"; shift 2 ;;
    --public-ip)       PUBLIC_IP="$2"; shift 2 ;;
    --install-dir)     INSTALL_DIR="$2"; shift 2 ;;
    --wg-listen-port)  WG_LISTEN_PORT="$2"; shift 2 ;;
    -h|--help)
      sed -n '2,20p' "$0"
      exit 0 ;;
    *) echo "unknown arg: $1" >&2; exit 2 ;;
  esac
done

if [[ -n "$TOKEN_FILE" ]]; then
  TOKEN=$(tr -d '[:space:]' < "$TOKEN_FILE") || { echo "cannot read --token-file $TOKEN_FILE" >&2; exit 2; }
elif [[ -z "$TOKEN" ]] && { exec 3</dev/tty; } 2>/dev/null; then
  # stdin is this script (curl | bash), so prompt on the terminal itself.
  read -rsp "Join token: " TOKEN <&3 || true
  echo >&2
  exec 3<&-
fi
[[ -z "$MANAGER" || -z "$TOKEN" ]] && {
  echo "missing --manager or join token" >&2
  echo "usage: $0 --manager https://panel [--token-file FILE]   (prompts for the token otherwise)" >&2
  exit 2
}
[[ "$WG_LISTEN_PORT" =~ ^[0-9]{1,5}$ ]] && [[ "$WG_LISTEN_PORT" -ge 1 ]] && [[ "$WG_LISTEN_PORT" -le 65535 ]] || {
  echo "invalid --wg-listen-port: $WG_LISTEN_PORT" >&2
  exit 2
}
[[ "$(id -u)" -ne 0 ]] && {
  echo "must run as root (re-run with sudo)" >&2
  exit 1
}

log()  { printf '\033[1;32m==>\033[0m %s\n' "$*"; }
warn() { printf '\033[1;33m[!]\033[0m %s\n' "$*"; }
die()  { printf '\033[1;31mERR\033[0m %s\n' "$*" >&2; exit 1; }

# Plain HTTP stays possible for a panel served that way, but the join token,
# this node's WireGuard key and its whole config then cross the network
# readable and replaceable.
[[ "$MANAGER" == https://* ]] || warn "--manager is not https:// - the join token and node keys travel unencrypted"

# 1. Dependencies --------------------------------------------------------
log "Checking prerequisites"
need_apt=0
command -v wg          >/dev/null 2>&1 || need_apt=1
command -v docker      >/dev/null 2>&1 || need_apt=1
command -v jq          >/dev/null 2>&1 || need_apt=1
command -v curl        >/dev/null 2>&1 || need_apt=1
command -v wg-quick    >/dev/null 2>&1 || need_apt=1

if [[ "$need_apt" -eq 1 ]]; then
  if command -v apt-get >/dev/null 2>&1; then
    log "Installing wireguard, docker, curl, jq via apt-get"
    export DEBIAN_FRONTEND=noninteractive
    apt-get update -qq
    # docker.io from the distro repo instead of piping a remote installer to root (supply-chain).
    apt-get install -y -qq wireguard wireguard-tools curl jq ca-certificates docker.io
    if ! command -v docker >/dev/null 2>&1; then
      die "docker install failed. Install Docker from your distro repo and re-run."
    fi
  else
    die "auto-install only supports apt-based distros. Install wg, docker, jq manually then re-run."
  fi
fi

conf=/etc/wireguard/wg0.conf
if [[ -e "$conf" || -L "$conf" ]] || wg show wg0 >/dev/null 2>&1; then
  die "wg0 already exists - resolve the existing WireGuard installation before joining"
fi

# The distro docker.io package does not ship the compose plugin this script
# needs. Everything that can fail is checked here, before the one-shot token is
# spent and wg0 exists - after that a re-run is refused.
if ! docker compose version >/dev/null 2>&1; then
  if command -v apt-get >/dev/null 2>&1; then
    log "Installing the docker compose plugin via apt-get"
    export DEBIAN_FRONTEND=noninteractive
    [[ "$need_apt" -eq 1 ]] || apt-get update -qq
    for pkg in docker-compose-v2 docker-compose-plugin docker-compose; do
      # Older distros call the incompatible v1 tool "docker-compose".
      cand=$(apt-cache policy "$pkg" 2>/dev/null | awk '$1 == "Candidate:" {print $2; exit}' || true)
      cand=${cand#*:}
      [[ "$cand" =~ ^([2-9]|[1-9][0-9]+)\. ]] || continue
      apt-get install -y -qq "$pkg" || true
      if docker compose version >/dev/null 2>&1; then break; fi
    done
  fi
  docker compose version >/dev/null 2>&1 \
    || die "docker compose v2 is missing and this distro does not package it. Install it (https://docs.docker.com/compose/install/linux/) and re-run - the join token was not used."
fi
docker info >/dev/null 2>&1 \
  || die "the docker daemon is not running. Start it (systemctl start docker) and re-run - the join token was not used."
if command -v ss >/dev/null 2>&1 && [[ -n "$(ss -Hltn '( sport = :80 or sport = :443 )')" ]]; then
  die "port 80 or 443 is already in use on this host (ss -ltnp). Free it and re-run - the join token was not used."
fi

# 2. Request bootstrap payload from the manager --------------------------
log "Asking $MANAGER to register this node"
# Token via the environment, not --arg: /proc/<pid>/environ is owner-only, argv is not.
payload=$(HPG_JOIN_TOKEN="$TOKEN" jq -n \
  --arg h "$PUBLIC_HOSTNAME" --arg i "$PUBLIC_IP" \
  '{token:env.HPG_JOIN_TOKEN, public_hostname:$h, public_ip:$i, supports_psk:true}')
# No -f: the error body says why a join was refused. The status code rides on
# the last line (--fail-with-body needs curl 7.76+).
resp=$(curl -sS --max-time 30 -w '\n%{http_code}' \
  -H 'Content-Type: application/json' \
  -X POST "$MANAGER/api/v1/nodes/join" \
  --data-binary @- <<<"$payload") || die "could not reach the manager at $MANAGER"
http_code=${resp##*$'\n'}
resp=${resp%$'\n'*}
if [[ "$http_code" != 200 ]]; then
  reason=$(jq -r '.error // empty' <<<"$resp" 2>/dev/null || true)
  die "manager rejected the join request (HTTP $http_code): ${reason:-check token + URL}"
fi
# Strip CR defensively: a \r smuggled inside any JSON value (e.g. an endpoint
# pasted into the panel on Windows) corrupts wg0.conf, docker-compose.yml and
# the Caddyfile below ("Invalid handshake initiation" and friends).
resp=${resp//$'\r'/}

node_id=$(echo "$resp" | jq -r '.node_id')
node_name=$(echo "$resp" | jq -r '.node_name')
fingerprint=$(jq -r '.fingerprint // ""' <<<"$resp")
wg_addr=$(echo "$resp" | jq -r '.wireguard.interface_address')
wg_priv=$(echo "$resp" | jq -r '.wireguard.private_key')
peer_pub=$(echo "$resp" | jq -r '.wireguard.peer.public_key')
peer_ep=$(echo "$resp" | jq -r '.wireguard.peer.endpoint')
peer_allowed=$(echo "$resp" | jq -r '.wireguard.peer.allowed_ips')
peer_keepalive=$(echo "$resp" | jq -r '.wireguard.peer.persistent_keepalive')
# Mesh preshared key (post-quantum hardening). Absent on an older panel, in
# which case the peer block stays exactly as it was.
peer_psk=$(echo "$resp" | jq -r '.wireguard.peer.preshared_key // ""')
admin_listen=$(echo "$resp" | jq -r '.caddy.admin_listen')
ask_url=$(echo "$resp" | jq -r '.caddy.ask_endpoint_url')
acme_email=$(echo "$resp" | jq -r '.caddy.acme_email')
manager_note=$(echo "$resp" | jq -r '.manager_note // ""')
# These values are written into wg0.conf, docker-compose.yml and the
# Caddyfile, all applied as root. A newline, quote, brace or '$' in one of
# them would add directives (a wg-quick PostUp hook, a privileged service), so
# refuse anything that could change the structure of those files.
bad_chars='[[:cntrl:]"`$\{}]'
for v in "$node_id" "$node_name" "$wg_addr" "$wg_priv" "$peer_pub" "$peer_ep" "$peer_allowed" \
         "$peer_keepalive" "$admin_listen" "$ask_url" "$acme_email"; do
  if [[ "$v" =~ $bad_chars ]]; then
    die "manager returned a value that would alter the generated config - refusing to join"
  fi
done

log "Registered as ${node_name} (id=${node_id}) on WG ${wg_addr}"

# 3. Write WireGuard config ----------------------------------------------
log "Writing $conf"
mkdir -p /etc/wireguard
chmod 700 /etc/wireguard
umask 077
tmp=$(mktemp "${conf}.new.XXXXXX")
trap 'rm -f "$tmp"' EXIT
cat > "$tmp" <<EOF
[Interface]
Address    = ${wg_addr}
ListenPort = ${WG_LISTEN_PORT}
PrivateKey = ${wg_priv}
# This node listens for its own keepalive only; no inbound clients on WG.

[Peer]
PublicKey  = ${peer_pub}
Endpoint   = ${peer_ep}
AllowedIPs = ${peer_allowed}
PersistentKeepalive = ${peer_keepalive}
EOF
# One malformed line makes `wg syncconf` reject the whole config. Joining
# without the key is not an option either: the panel already stored it and
# would render it on its own side, so the mesh would never handshake.
if [[ -n "$peer_psk" ]]; then
  [[ "$peer_psk" =~ ^[A-Za-z0-9+/]{43}=$ ]] \
    || die "manager returned a malformed preshared key - refusing to join with a half-applied key"
  echo "PresharedKey = ${peer_psk}" >> "$tmp"
fi
# A concurrent install must never replace a config published during the join.
ln -T "$tmp" "$conf" || die "could not install $conf without overwriting an existing file"
rm -f "$tmp"
trap - EXIT

log "Bringing up WireGuard"
systemctl enable --now wg-quick@wg0 || {
  warn "systemctl failed - trying wg-quick directly"
  wg-quick up wg0
}

# Approval must identify the key actually loaded on this host.
installed_pub=$(wg show wg0 public-key) || die "could not read the installed wg0 public key"
[[ "$installed_pub" =~ ^[A-Za-z0-9+/]{43}=$ ]] || die "invalid installed wg0 public key"
installed_fingerprint=${installed_pub:0:16}
if [[ -n "$fingerprint" && "$fingerprint" != "$installed_fingerprint" ]]; then
  die "installed wg0 fingerprint differs from the manager response - do not approve this node"
fi

# 4. Write Caddy compose + Caddyfile -------------------------------------
mkdir -p "$INSTALL_DIR"/{admin,caddy-logs,geoip,agent-state}

# Caddy publishes a port on the WG address. If docker starts before wg0 at
# boot that bind fails and the container, with 80/443, stays down.
if [[ -d /etc/systemd/system ]]; then
  log "Ordering docker after wg0 at boot"
  mkdir -p /etc/systemd/system/docker.service.d
  (umask 022; cat > /etc/systemd/system/docker.service.d/hpg-wg0.conf <<EOF
[Unit]
Wants=wg-quick@wg0.service
After=wg-quick@wg0.service
EOF
  )
  systemctl daemon-reload || warn "systemctl daemon-reload failed - run it before the next reboot"
fi

# Caddy reaches the host-side wstunnel server through its own bridge gateway,
# so that address must be known. Same subnet as deploy/remote-node/.
subnets=$(docker network ls -q | xargs -r docker network inspect -f '{{range .IPAM.Config}}{{.Subnet}} {{end}}' 2>/dev/null || true)
extra_hosts=""
networks=""
if grep -qE '(^|[[:space:]])172\.18\.' <<<"$subnets"; then
  warn "172.18.0.0/16 is used by another docker network - WSS tunnel transport will not work on this node"
else
  extra_hosts='    extra_hosts:
      - "host.docker.internal:172.18.0.1"'
  networks='networks:
  default:
    ipam:
      config:
        - subnet: 172.18.0.0/16
          gateway: 172.18.0.1'
fi

log "Writing $INSTALL_DIR/docker-compose.yml"
cat > "$INSTALL_DIR/docker-compose.yml" <<EOF
services:
  caddy:
    # The edge build: the stock image has no WAF, cache, stream, rate-limit or
    # GeoIP modules, so routes using them do not work there.
    image: \${IMAGE_CADDY:-ghcr.io/host-yt/caddy-proxy-manager-edge:1.19.2}
    restart: unless-stopped
    logging:
      driver: json-file
      options:
        max-size: "10m"
        max-file: "5"
    healthcheck:
      test: ["CMD-SHELL", "curl -fsS --max-time 5 -o /dev/null http://127.0.0.1:2019/config/ || curl -fsS --max-time 5 -o /dev/null --unix-socket ${INSTALL_DIR}/admin/caddy-admin.sock http://localhost/config/"]
      interval: 30s
      timeout: 10s
      retries: 3
      start_period: 60s
    ports:
      # SEC-002: Caddy's admin API authenticates nothing, so whoever can route
      # to this address owns the node. Published on the WG address for the
      # legacy direct path; see the migration steps this script prints.
      - "${admin_listen}:2019"
      - "80:80"
      - "80:80/udp"
      - "443:443"
      - "443:443/udp"
${extra_hosts}
    volumes:
      - ./Caddyfile.bootstrap:/etc/caddy/Caddyfile:ro
      - caddy_data:/data
      - caddy_config:/config
      # Shared with the node-agent: it forwards the logs and syncs the GeoIP DB.
      - ${INSTALL_DIR}/caddy-logs:/var/log/caddy
      - ${INSTALL_DIR}/geoip:/data/geoip:ro
      # Shared with the node-agent: where Caddy puts its admin socket once
      # HPG_CADDY_ADMIN_LISTEN below is switched to the socket form.
      - ${INSTALL_DIR}/admin:${INSTALL_DIR}/admin
    environment:
      ASK_ENDPOINT_URL: "${ask_url}"
      ACME_EMAIL:       "${acme_email}"
      # Bootstrap bind. Socket form (no TCP port at all):
      #   unix/${INSTALL_DIR}/admin/caddy-admin.sock|0660
      HPG_CADDY_ADMIN_LISTEN: "0.0.0.0:2019"
volumes:
  caddy_data:
  caddy_config:
${networks}
EOF

log "Writing $INSTALL_DIR/Caddyfile.bootstrap"
# admin binds 0.0.0.0 in the CONTAINER's namespace - the WG address lives on
# the host and cannot be bound from inside a bridge container. Reachability is
# decided by the port mapping above, not by this line.
cat > "$INSTALL_DIR/Caddyfile.bootstrap" <<EOF
{
	admin {\$HPG_CADDY_ADMIN_LISTEN:0.0.0.0:2019}
${acme_email:+	email ${acme_email}}
	on_demand_tls {
		ask ${ask_url}
	}
}

:80 {
	respond "Hostyt Proxy node ${node_name} - awaiting routes from control plane" 503
}
EOF

# 5. Start Caddy ---------------------------------------------------------
log "Starting Caddy container"
docker compose -f "$INSTALL_DIR/docker-compose.yml" up -d \
  || die "Caddy did not start. The node is registered and wg0 is up, so do not join again: fix the error above and run: docker compose -f $INSTALL_DIR/docker-compose.yml up -d"

# 6. Final instructions --------------------------------------------------
echo
log "Node bootstrap complete."
echo
echo "  Node ID:       ${node_id}"
echo "  Node name:     ${node_name}"
echo "  WG address:    ${wg_addr}"
echo "  Caddy Admin:   http://${admin_listen}/  (internal, WG-only)"
echo
if [[ -n "$manager_note" ]]; then
  warn "Manager-side step required:"
  echo "  $manager_note"
  echo
  warn "Until you complete that step the manager will not be able to reach this node's Admin API."
fi
echo
echo "  WG public-key fingerprint: ${installed_fingerprint}"
log "Open the admin UI and approve the node only if the fingerprint matches."
echo
warn "This node's Caddy Admin API is unauthenticated and reachable from the whole"
warn "control-plane mesh. Close it (docs/MULTI_NODE.md section 12):"
echo "  1. panel → node → Enable tunnel, copy HPG_ADMIN_PROXY_KEY"
echo "  2. run hpg-node-agent here with HPG_ADMIN_PROXY_LISTEN=${wg_addr%%/*}:2021"
echo "  3. change the mapping above to \"127.0.0.1:2019:2019\" and recreate Caddy"
echo "  4. save node API URL http://${wg_addr%%/*}:2021 in the panel to schedule a push"
echo "  5. optional, strongest: move the admin endpoint onto a socket so it has"
echo "     no TCP port at all - docs/MULTI_NODE.md#moving-a-node-off-the-tcp-admin-port"
