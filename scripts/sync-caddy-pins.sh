#!/usr/bin/env bash
# sync-caddy-pins.sh - make every stock Caddy pin match deploy/caddy/Dockerfile.
#
# Dependabot rolls the edge image's runtime stage forward
# (FROM caddy:X.Y.Z@sha256:...), but the same stock image is pinned in the
# compose files, the remote-node stack, node-join.sh and the docs. CI's
# "one Caddy version across every pin" gate then fails the PR. This script
# reads the version and digest from the Dockerfile's runtime stage (the
# single source of truth) and rewrites every other pin to it:
#
#   caddy:A.B.C@sha256:<old>  ->  caddy:X.Y.Z@sha256:<new>
#   caddy:A.B.C (bare text)   ->  caddy:X.Y.Z
#   caddy:A.B.C-builder@sha256:<old>  ->  caddy:X.Y.Z-builder@sha256:<builder>
#
# The builder stage must follow too: xcaddy builds the Caddy version of the
# builder image, and Dependabot never bumps that line. The builder image has
# its own digest, resolved from the registry with
# `docker buildx imagetools inspect caddy:X.Y.Z-builder` (no daemon needed)
# only when the builder version differs from the runtime one. Set
# CADDY_BUILDER_DIGEST=sha256:... to skip the lookup (offline, tests). A
# failed lookup exits non-zero and changes nothing.
#
# Run from the repository root. Idempotent; prints what it changed and exits
# 0 when done. Used by .github/workflows/caddy-pin-sync.yml (against a scratch
# copy of the PR's files) and by `make caddy-pins`.
set -euo pipefail

dockerfile=deploy/caddy/Dockerfile
# Same file set as CI's pin gate (.github/workflows/ci.yml).
files=(
  deploy/caddy/Dockerfile
  deploy/docker-compose.lite.yml
  deploy/integration/docker-compose.sqlite.yml
  deploy/integration/docker-compose.multinode.yml
  deploy/remote-node/docker-compose.yml
  scripts/node-join.sh
  README.md
)
while IFS= read -r f; do files+=("$f"); done < <(grep -rlE 'caddy:2\.[0-9]+\.[0-9]+' docs/ || true)

runtime=$(grep -E '^FROM caddy:[0-9]+\.[0-9]+\.[0-9]+@sha256:[0-9a-f]{64}' "$dockerfile" | tail -n1 || true)
[[ -n "$runtime" ]] || { echo "no 'FROM caddy:X.Y.Z@sha256:...' runtime stage in $dockerfile" >&2; exit 1; }
ver=$(sed -E 's/^FROM caddy:([0-9]+\.[0-9]+\.[0-9]+)@.*/\1/' <<<"$runtime")
digest=$(sed -E 's/^FROM caddy:[^@]+@(sha256:[0-9a-f]{64}).*/\1/' <<<"$runtime")

# Builder stage: resolve its digest only when it lags the runtime version, so a
# no-op run needs no network and a rebuilt upstream tag cannot cause churn.
bdigest=
bver=$(sed -nE 's/^FROM caddy:([0-9]+\.[0-9]+\.[0-9]+)-builder@sha256:[0-9a-f]{64}.*/\1/p' "$dockerfile" | tail -n1)
if [[ -n "$bver" && "$bver" != "$ver" ]]; then
  bdigest=${CADDY_BUILDER_DIGEST:-}
  if [[ -z "$bdigest" ]]; then
    bdigest=$(docker buildx imagetools inspect "caddy:$ver-builder" \
      | awk '$1 == "Digest:" {print $2; exit}') || true
  fi
  [[ "$bdigest" =~ ^sha256:[0-9a-f]{64}$ ]] || {
    echo "cannot resolve digest of caddy:$ver-builder (got '${bdigest}'); the builder stage must match the runtime $ver." >&2
    echo "Check 'docker buildx imagetools inspect caddy:$ver-builder', or set CADDY_BUILDER_DIGEST=sha256:..." >&2
    exit 1
  }
fi

existing=()
for f in "${files[@]}"; do [[ -f "$f" ]] && existing+=("$f"); done
before=$(cat "${existing[@]}" | sha256sum)

for f in "${existing[@]}"; do
  # Digest-pinned stock image, the digest-pinned builder (only when its digest
  # was resolved above), then bare mentions (incl. bare "-builder" text). The
  # bare rule never touches a digest-pinned image, so a builder pin keeps its
  # own digest unless it was resolved.
  VER="$ver" DIGEST="$digest" BDIGEST="$bdigest" perl -pi -e '
    s{caddy:\d+\.\d+\.\d+\@sha256:[0-9a-f]{64}}{caddy:$ENV{VER}\@$ENV{DIGEST}}g;
    s{caddy:\d+\.\d+\.\d+-builder\@sha256:[0-9a-f]{64}}{caddy:$ENV{VER}-builder\@$ENV{BDIGEST}}g if $ENV{BDIGEST};
    s{caddy:\d+\.\d+\.\d+(?!\d|\.\d|\@|-builder\@)}{caddy:$ENV{VER}}g;
  ' "$f"
done

if [[ "$(cat "${existing[@]}" | sha256sum)" == "$before" ]]; then
  echo "caddy pins already at $ver"
else
  echo "caddy pins synced to $ver ($digest)"
fi
