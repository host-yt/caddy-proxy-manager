#!/usr/bin/env bash
# Hostyt Proxy Gateway - WG sidecar.
#   - Brings wg0 up from /config/wg0.conf on first run.
#   - Watches the file (mtime + content) and applies peer changes via `wg syncconf`
#     when the app re-renders the config (e.g. after a new node joins).
#
# Requires NET_ADMIN + (on most kernels) host network namespace.

set -euo pipefail

CONF=/config/wg0.conf
IFACE=wg0

log() { printf '[wg-sidecar] %s\n' "$*"; }
die() { printf '[wg-sidecar] ERR %s\n' "$*" >&2; exit 1; }

# Older wireguard-tools' `wg syncconf` cannot REMOVE a preshared key: a peer
# block without a PresharedKey line means "leave the current key alone", not
# "clear it". The shipped image (Alpine 3.24, wireguard-tools 1.0.20260223)
# clears it itself, so this is a fallback for older tools: after every sync,
# clear the key of any peer the config no longer gives one - without it an
# admin "Clear PSK" would only rewrite the file and the key would stay live
# until the next restart, when the two ends silently split.
clear_removed_psks() {
  local stripped="$1" live rc=0 want pub psk
  want=$(awk '
    function emit() { if (pub != "" && has) print pub; pub = ""; has = 0 }
    /^[[:space:]]*\[/                        { emit() }
    /^[[:space:]]*PublicKey[[:space:]]*=/    { v = $0; sub(/^[^=]*=[[:space:]]*/, "", v); gsub(/[[:space:]]+$/, "", v); pub = v }
    /^[[:space:]]*PresharedKey[[:space:]]*=/ { has = 1 }
    END { emit() }
  ' "$stripped")
  # Via a file, not `< <(wg show ...)`: a process substitution hides the
  # producer's exit status, so a failing `wg show` used to read as "no peer
  # needs clearing" and the reload was reported as fully applied.
  live=$(mktemp)
  if ! wg show "$IFACE" preshared-keys > "$live"; then
    log "ERR SECURITY cannot read the live preshared keys of $IFACE - key removals were NOT applied"
    rm -f "$live"
    return 1
  fi
  while read -r pub psk; do
    case "$psk" in ''|'(none)') continue ;; esac
    # `&& continue` would abort the sidecar on a non-match under `set -e`.
    if printf '%s\n' "$want" | grep -qxF "$pub"; then continue; fi
    log "peer $pub has no preshared key in the config any more, clearing it on $IFACE"
    if ! wg set "$IFACE" peer "$pub" preshared-key /dev/null; then
      log "ERR SECURITY the preshared key of peer $pub is STILL LIVE on $IFACE and could not be removed - run: wg set $IFACE peer $pub preshared-key /dev/null"
      rc=1
    fi
  done < "$live"
  rm -f "$live"
  return "$rc"
}

# Wait for the app to drop the first config in.
log "waiting for $CONF"
until [ -s "$CONF" ]; do sleep 2; done
log "config present, bringing up $IFACE"

# marker identifies the config version: mtime (so a `touch` forces a resync)
# plus a content hash, because whole-second mtimes miss a rewrite within the
# same second - and a missed rewrite can be a revoked peer that stays live.
marker() {
  printf '%s %s' "$(stat -c %Y "$1" 2>/dev/null || echo 0)" \
    "$(sha256sum < "$1" 2>/dev/null || true)"
}

# Always-clean start: if a stale interface exists from a previous run,
# tear it down so wg-quick up can claim the name.
ip link show "$IFACE" >/dev/null 2>&1 && wg-quick down "$CONF" || true
# Read the marker and hooks from the same snapshot that wg-quick applies.
umask 077
work=$(mktemp -d)
active="$work/wg0.conf"
next="$work/next.conf"
trap 'rm -f "$active" "$next"; rmdir "$work"' EXIT
hooks() { awk '/^(Address|PreUp|PostUp|PreDown|PostDown)[[:space:]]*=/' "$1"; }
legacy() { grep -q '^PostUp.*-I FORWARD -i wg0 -j ACCEPT' "$1"; }
bring_up() {
  last=$(marker "$next")
  if legacy "$next"; then
    # Keep the mesh usable before the panel starts. Only replies may be
    # forwarded until the panel supplies its published callback endpoint.
    log "replacing legacy forwarding hooks in the working copy"
    awk '
      /^PostDown[[:space:]]*=/ { next }
      /^PostUp[[:space:]]*=/ {
        print "PreUp = while iptables -w -C FORWARD -i wg0 -j ACCEPT 2>/dev/null; do iptables -w -D FORWARD -i wg0 -j ACCEPT; done"
        print "PreUp = while iptables -w -C FORWARD -o wg0 -j ACCEPT 2>/dev/null; do iptables -w -D FORWARD -o wg0 -j ACCEPT; done"
        print "PreUp = iptables -w -t mangle -N HPG-WG0 2>/dev/null || iptables -w -t mangle -F HPG-WG0"
        print "PreUp = iptables -w -t mangle -A HPG-WG0 -m conntrack --ctdir REPLY --ctstate ESTABLISHED,RELATED -j RETURN"
        print "PreUp = iptables -w -t mangle -A HPG-WG0 -j DROP"
        print "PreUp = iptables -w -t mangle -C FORWARD -i wg0 -j HPG-WG0 2>/dev/null || iptables -w -t mangle -I FORWARD -i wg0 -j HPG-WG0"
        print "PostDown = iptables -w -t mangle -D FORWARD -i wg0 -j HPG-WG0"
        print "PostDown = iptables -w -t mangle -F HPG-WG0"
        print "PostDown = iptables -w -t mangle -X HPG-WG0"
        next
      }
      { print }
    ' "$next" > "$active"
    rm -f "$next"
  else
    mv "$next" "$active"
  fi
  applied_hooks=$(hooks "$active")
  wg-quick up "$active"
  # Teardown only needs the applied hooks and address.
  printf '[Interface]\n%s\n' "$applied_hooks" > "$active"
}
cp -p "$CONF" "$next"
bring_up
log "$IFACE up; entering watch loop"

trap 'log "SIGTERM, taking $IFACE down"; wg-quick down "$active" || true; exit 0' TERM INT

while true; do
  if [ "$(marker "$CONF")" != "$last" ]; then
    cp -p "$CONF" "$next"
    cur=$(marker "$next")
    # A legacy writer can still revoke peers. Strip its hooks for syncconf
    # and keep the live firewall and address until a current render arrives.
    if ! legacy "$next" && [ "$(hooks "$next")" != "$applied_hooks" ]; then
      log "interface settings changed, restarting $IFACE"
      wg-quick down "$active"
      bring_up
      continue
    fi
    log "config changed, wg syncconf"
    # syncconf adds/removes peers and updates AllowedIPs without resetting
    # the interface. Setting or changing a PresharedKey is applied too;
    # removing one is not, hence clear_removed_psks below.
    strip=$(mktemp)
    # `last` only moves once syncconf AND every key removal succeeded. An
    # unchanged render keeps the same mtime forever, so advancing it on a
    # partial failure would mean the retry never happens and a key that was
    # supposed to be gone stays live for good.
    if wg-quick strip "$next" > "$strip" && wg syncconf "$IFACE" "$strip" && clear_removed_psks "$strip"; then
      last="$cur"
    else
      log "ERR reload failed, keeping the applied marker at $last - retrying next tick"
    fi
    rm -f "$strip" "$next"
  fi
  sleep 10
done
