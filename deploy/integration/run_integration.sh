#!/usr/bin/env bash
# Runs the Go integration tests (internal/integration, build tag
# `integration`) against deploy/integration/docker-compose.yml.
#
# Brings the stack up under a per-run compose project, reads back the random
# loopback host ports, exports them as HPG_TEST_* env vars, runs go test and
# tears the stack down (volumes and orphans included) on exit.
#
# Usage: deploy/integration/run_integration.sh [go test args]
#   default args: -count=1 ./internal/integration/...
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"
COMPOSE=(docker compose -p "${E2E_PROJECT:-hpg-it-$$}" -f "$SCRIPT_DIR/docker-compose.yml")

log() { printf '[it] %s\n' "$*" >&2; }
fail() { log "FAIL: $*"; exit 1; }

cleanup() {
	local ec=$?
	log "tearing down compose stack (exit code so far: $ec)"
	"${COMPOSE[@]}" down -v --remove-orphans >/dev/null 2>&1 || true
	exit "$ec"
}
trap cleanup EXIT

log "docker compose up"
"${COMPOSE[@]}" up -d --wait --wait-timeout 180

# host_port SERVICE PORT - the random loopback port compose published.
host_port() {
	local p
	p=$("${COMPOSE[@]}" port "$1" "$2" | tail -1 | awk -F: '{print $NF}')
	[[ "$p" =~ ^[0-9]+$ ]] || fail "no published host port for $1:$2"
	printf '%s' "$p"
}

# Assign first, export after: `export X=$(...)` would mask a failed
# host_port under set -e.
HPG_TEST_PEBBLE_DIR="https://127.0.0.1:$(host_port pebble 14000)/dir"
HPG_TEST_SMTP_ADDR="127.0.0.1:$(host_port mailpit 1025)"
HPG_TEST_MAILPIT_URL="http://127.0.0.1:$(host_port mailpit 8025)"
HPG_TEST_DEX_URL="http://127.0.0.1:$(host_port dex 5556)"
HPG_TEST_SFTP_ADDR="127.0.0.1:$(host_port sftp 22)"
export HPG_TEST_PEBBLE_DIR HPG_TEST_SMTP_ADDR HPG_TEST_MAILPIT_URL HPG_TEST_DEX_URL HPG_TEST_SFTP_ADDR
# Not used by internal/integration; logged for manual use.
MARIADB_ADDR="127.0.0.1:$(host_port mariadb-it 3306)"
REDIS_ADDR="127.0.0.1:$(host_port redis-it 6379)"
log "pebble=$HPG_TEST_PEBBLE_DIR smtp=$HPG_TEST_SMTP_ADDR mailpit=$HPG_TEST_MAILPIT_URL"
log "dex=$HPG_TEST_DEX_URL sftp=$HPG_TEST_SFTP_ADDR"
log "mariadb-it=$MARIADB_ADDR (hpg/hpgpw, db hpg_it) redis-it=$REDIS_ADDR"

# Pebble has no container healthcheck (bare binary image): poll from here.
for _ in $(seq 1 30); do
	curl -skf -m 3 "$HPG_TEST_PEBBLE_DIR" >/dev/null 2>&1 && break
	sleep 1
done
curl -skf -m 3 "$HPG_TEST_PEBBLE_DIR" >/dev/null || fail "pebble $HPG_TEST_PEBBLE_DIR not answering"

[[ $# -gt 0 ]] || set -- -count=1 ./internal/integration/...
cd "$REPO_ROOT"
log "go test -tags=integration $*"
go test -tags=integration "$@"
