#!/usr/bin/env bash
# Hostyt Proxy Gateway - remote Caddy node bootstrap.
#
#   curl -q -fsSL --proto '=https' --proto-redir '=https' https://panel.example.com/install/node.sh | sudo bash -s -- \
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

[[ "$MANAGER" =~ ^https://[^/?#[:space:]]+(/[^?#[:space:]]*)?$ ]] || {
  echo "use --manager with an HTTPS URL and a certificate trusted by this node" >&2
  exit 2
}
MANAGER=${MANAGER%/}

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

# 2. Request bootstrap payload from the manager --------------------------
log "Asking $MANAGER to register this node"
# Token via the environment, not --arg: /proc/<pid>/environ is owner-only, argv is not.
payload=$(HPG_JOIN_TOKEN="$TOKEN" jq -n \
  --arg h "$PUBLIC_HOSTNAME" --arg i "$PUBLIC_IP" \
  '{token:env.HPG_JOIN_TOKEN, public_hostname:$h, public_ip:$i, supports_psk:true}')
# No -f: the error body says why a join was refused. The status code rides on
# the last line (--fail-with-body needs curl 7.76+).
resp=$(curl -q -sS --globoff --proto '=https' --max-time 30 -w '\n%{http_code}' \
  -H 'Content-Type: application/json' \
  --data-binary @- -- "$MANAGER/api/v1/nodes/join" <<<"$payload") \
  || die "could not register over verified HTTPS at $MANAGER"
http_code=${resp##*$'\n'}
resp=${resp%$'\n'*}
if [[ "$http_code" != 200 ]]; then
  reason=$(jq -r '.error // empty' <<<"$resp" 2>/dev/null || true)
  die "manager rejected the join request (HTTP $http_code): ${reason:-check token + URL}"
fi
# Validate decoded strings before Bash can discard NULs or trailing newlines.
# The join service allocates IPv4 /24 addresses and sends one IPv4 /32 peer.
# Caddy values must fit in a single token and cannot contain placeholders.
resp=$(jq -ces '
  def matches($re): type == "string" and test("\\A(?:" + $re + ")\\z");
  def ipv4: "(?:(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])\\.){3}(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])";
  def wgkey: matches("[A-Za-z0-9+/]{43}=");
  def caddy_token: type == "string" and (test("[\\p{C}\\p{Z}\\s\"\\\\{}`]") | not);
  def require($field; $ok): if $ok then . else error("invalid " + $field) end;
  if length == 1 and (.[0] | type == "object") then .[0] else error("expected one join response") end
  | require("node_id"; .node_id | type == "number" and . > 0 and floor == .)
  | require("node_name"; .node_name | matches("[A-Za-z0-9][A-Za-z0-9._-]{0,62}"))
  | require("wireguard.interface_address"; .wireguard.interface_address | matches(ipv4 + "/24"))
  | require("wireguard.private_key"; .wireguard.private_key | wgkey)
  | require("wireguard.peer.public_key"; .wireguard.peer.public_key | wgkey)
  | require("wireguard.peer.endpoint"; .wireguard.peer.endpoint |
      matches("(?:[A-Za-z0-9_.-]+|\\[[A-Fa-f0-9:.]+(?:%[A-Za-z0-9_.-]+)?\\]):[0-9]{1,5}")
      and (split(":")[-1] | tonumber | . >= 1 and . <= 65535))
  | require("wireguard.peer.allowed_ips"; .wireguard.peer.allowed_ips | matches(ipv4 + "/32"))
  | require("wireguard.peer.persistent_keepalive"; .wireguard.peer.persistent_keepalive |
      type == "number" and . >= 0 and . <= 65535 and floor == .)
  | require("wireguard.peer.preshared_key"; .wireguard.peer.preshared_key | . == null or . == "" or wgkey)
  | require("caddy.admin_listen"; .caddy.admin_listen == (.wireguard.interface_address | split("/")[0] + ":2019"))
  | require("caddy.ask_endpoint_url"; .caddy.ask_endpoint_url | caddy_token and matches("https?://[^/?#]+.*"))
  | require("caddy.acme_email"; .caddy.acme_email | caddy_token and (. == "" or matches("[^@]+@[^@]+")))
' <<<"$resp") || die "manager returned invalid bootstrap configuration"

node_id=$(jq -r '.node_id' <<<"$resp")
node_name=$(jq -r '.node_name' <<<"$resp")
wg_addr=$(jq -r '.wireguard.interface_address' <<<"$resp")
wg_priv=$(jq -r '.wireguard.private_key' <<<"$resp")
peer_pub=$(jq -r '.wireguard.peer.public_key' <<<"$resp")
peer_ep=$(jq -r '.wireguard.peer.endpoint' <<<"$resp")
peer_allowed=$(jq -r '.wireguard.peer.allowed_ips' <<<"$resp")
peer_keepalive=$(jq -r '.wireguard.peer.persistent_keepalive | floor' <<<"$resp")
# Mesh preshared key (post-quantum hardening). Absent on an older panel, in
# which case the peer block stays exactly as it was.
peer_psk=$(jq -r '.wireguard.peer.preshared_key // ""' <<<"$resp")
admin_listen=$(jq -r '.caddy.admin_listen' <<<"$resp")
ask_url=$(jq -r '.caddy.ask_endpoint_url' <<<"$resp")
acme_email=$(jq -r '.caddy.acme_email' <<<"$resp")
manager_note=$(jq -r '.manager_note // ""' <<<"$resp")

# JSON-encode each dynamic Compose scalar (valid in YAML), escaping Compose
# interpolation separately so dollar signs in the values remain literal.
compose_scalar() { jq -Rnr --arg value "$1" '$value | gsub("\\$"; "$$") | @json'; }
compose_admin_port=$(compose_scalar "${admin_listen}:2019")
compose_admin_volume=$(compose_scalar "${INSTALL_DIR}/admin:${INSTALL_DIR}/admin")
compose_ask_url=$(compose_scalar "$ask_url")
compose_acme_email=$(compose_scalar "$acme_email")
caddy_email=""
if [[ -n "$acme_email" ]]; then
  caddy_email="email \"$acme_email\""
fi

log "Registered as ${node_name} (id=${node_id}) on WG ${wg_addr}"

# 3. Write WireGuard config ----------------------------------------------
log "Writing /etc/wireguard/wg0.conf"
mkdir -p /etc/wireguard
chmod 700 /etc/wireguard
umask 077
cat > /etc/wireguard/wg0.conf <<EOF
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
if [[ -n "$peer_psk" ]]; then
  echo "PresharedKey = ${peer_psk}" >> /etc/wireguard/wg0.conf
fi
chmod 600 /etc/wireguard/wg0.conf

log "Bringing up WireGuard"
systemctl enable --now wg-quick@wg0 || {
  warn "systemctl failed - trying wg-quick directly"
  wg-quick up wg0
}

# 4. Write Caddy compose + Caddyfile -------------------------------------
mkdir -p "$INSTALL_DIR/admin"

log "Writing $INSTALL_DIR/docker-compose.yml"
cat > "$INSTALL_DIR/docker-compose.yml" <<EOF
services:
  caddy:
    image: caddy:2.11.9
    restart: unless-stopped
    ports:
      # SEC-002: Caddy's admin API authenticates nothing, so whoever can route
      # to this address owns the node. Published on the WG address for the
      # legacy direct path; see the migration steps this script prints.
      - ${compose_admin_port}
      - "80:80"
      - "443:443"
      - "443:443/udp"
    volumes:
      - ./Caddyfile.bootstrap:/etc/caddy/Caddyfile:ro
      - caddy_data:/data
      - caddy_config:/config
      # Shared with the node-agent: where Caddy puts its admin socket once
      # HPG_CADDY_ADMIN_LISTEN below is switched to the socket form.
      - ${compose_admin_volume}
    environment:
      ASK_ENDPOINT_URL: ${compose_ask_url}
      ACME_EMAIL:       ${compose_acme_email}
      # Bootstrap bind. Socket form (no TCP port at all):
      #   unix/${INSTALL_DIR}/admin/caddy-admin.sock|0660
      HPG_CADDY_ADMIN_LISTEN: "0.0.0.0:2019"
volumes:
  caddy_data:
  caddy_config:
EOF

log "Writing $INSTALL_DIR/Caddyfile.bootstrap"
# admin binds 0.0.0.0 in the CONTAINER's namespace - the WG address lives on
# the host and cannot be bound from inside a bridge container. Reachability is
# decided by the port mapping above, not by this line.
cat > "$INSTALL_DIR/Caddyfile.bootstrap" <<EOF
{
	admin {\$HPG_CADDY_ADMIN_LISTEN:0.0.0.0:2019}
	${caddy_email}
	on_demand_tls {
		ask "${ask_url}"
	}
}

:80 {
	respond "Hostyt Proxy node ${node_name} - awaiting routes from control plane" 503
}
EOF

# 5. Start Caddy ---------------------------------------------------------
log "Starting Caddy container"
docker compose -f "$INSTALL_DIR/docker-compose.yml" up -d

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
log "Open the admin UI → Caddy nodes → click 'resync' once handshake is up."
echo
warn "This node's Caddy Admin API is unauthenticated and reachable from the whole"
warn "control-plane mesh. Close it (docs/MULTI_NODE.md section 12):"
echo "  1. panel → node → Enable tunnel, copy HPG_ADMIN_PROXY_KEY"
echo "  2. run hpg-node-agent here with HPG_ADMIN_PROXY_LISTEN=${wg_addr%%/*}:2021"
echo "  3. panel → node → API URL = http://${wg_addr%%/*}:2021"
echo "  4. change the mapping above to \"127.0.0.1:2019:2019\" and restart Caddy"
echo "  5. optional, strongest: move the admin endpoint onto a socket so it has"
echo "     no TCP port at all - docs/MULTI_NODE.md#moving-a-node-off-the-tcp-admin-port"
