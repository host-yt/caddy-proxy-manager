#!/usr/bin/env bash
# Hostyt Proxy Gateway - WG sidecar.
#   - Brings wg0 up from /config/wg0.conf on first run.
#   - Watches the file contents and applies peer changes via `wg syncconf`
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
  ' "$stripped") || return 1
  # Via a file, not `< <(wg show ...)`: a process substitution hides the
  # producer's exit status, so a failing `wg show` used to read as "no peer
  # needs clearing" and the reload was reported as fully applied.
  live=$(mktemp) || return 1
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

# The app publishes complete configs by rename. Read one revision into a
# private snapshot so the digest and WireGuard commands see the same bytes.
umask 077
workdir=$(mktemp -d)
trap 'rm -rf "$workdir"' EXIT
snapshot="$workdir/$IFACE.conf" # wg-quick derives the interface from the basename
strip="$workdir/stripped"
snapshot_config() {
  cat "$CONF" > "$snapshot" && [ -s "$snapshot" ] && sha256sum < "$snapshot"
}

# Wait for the app to drop the first config in.
log "waiting for $CONF"
until [ -s "$CONF" ] && cur=$(snapshot_config); do sleep 2; done
log "config present, bringing up $IFACE"

# Always-clean start: if a stale interface exists from a previous run,
# tear it down so wg-quick up can claim the name.
ip link show "$IFACE" >/dev/null 2>&1 && wg-quick down "$snapshot" || true
wg-quick up "$snapshot"
last="$cur"
log "$IFACE up; entering watch loop"

trap 'log "SIGTERM, taking $IFACE down"; wg-quick down "$CONF" || true; exit 0' TERM INT

while true; do
  if ! cur=$(snapshot_config); then
    log "ERR could not snapshot $CONF - retrying next tick"
  elif [ "$cur" != "$last" ]; then
    log "applying config via wg syncconf"
    # A failed reload may have changed the interface. Invalidate the marker
    # so we retry even if the desired file goes back to the previous contents.
    last=
    if wg-quick strip "$snapshot" > "$strip" && wg syncconf "$IFACE" "$strip" && clear_removed_psks "$strip"; then
      last="$cur"
    else
      log "ERR config reload failed - retrying next tick"
    fi
    rm -f "$strip"
  fi
  sleep 10
done
