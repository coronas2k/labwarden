#!/usr/bin/env sh
# Give the design mock something real to talk to: this branch's server on a
# COPY of an install's findings, behind its own login and without internet.
# The install itself is mounted read-only and is not touched.
# Usage: mockups/console/api.sh [--fresh]   (--fresh copies the data again)
# LABWARDEN_MOCK_SOURCE  volume to copy (default labwarden_labwarden-data)
set -eu
DIR=$(cd "$(dirname "$0")" && pwd)
ROOT=$(cd "$DIR/../.." && pwd)
SRC=${LABWARDEN_MOCK_SOURCE:-labwarden_labwarden-data}
DATA=labwarden-mock-data
API=labwarden-mock-api
NET=labwarden-mock
TOOLS=alpine:3.24@sha256:f59abe656b692d901e184be3445e084786602108599d2a51d229c0f5a48c71bf

# The password lives in the gitignored .env next to this script.
if [ ! -s "$DIR/.env" ]; then
  (umask 077; printf 'LABWARDEN_ADMIN_PASSWORD=%s\n' "$(head -c 15 /dev/urandom | base64 | tr '+/' '-_')" > "$DIR/.env")
fi
if [ "${1:-}" = --fresh ]; then
  docker rm -f "$API" >/dev/null 2>&1 || true
  docker volume rm "$DATA" >/dev/null 2>&1 || true
fi
docker build -q -t labwarden:mock "$ROOT" >/dev/null
docker network inspect "$NET" >/dev/null 2>&1 || docker network create --internal "$NET" >/dev/null
if ! docker volume inspect "$DATA" >/dev/null 2>&1; then
  docker volume create "$DATA" >/dev/null
  # Findings, package lists and the scanner's database; no session key.
  docker run --rm --network none -v "$SRC:/src:ro" -v "$DATA:/dst" "$TOOLS" sh -c '
    for f in /src/labwarden.db*; do [ -e "$f" ] && cp -a "$f" /dst/; done
    for d in sboms grype-db; do [ -d "/src/$d" ] && cp -a "/src/$d" /dst/; done
    chown -R 10001:10001 /dst'
fi
docker rm -f "$API" >/dev/null 2>&1 || true
docker run -d --name "$API" --network "$NET" --env-file "$DIR/.env" \
  -e LABWARDEN_SCHEDULER=false -v "$DATA:/data" labwarden:mock >/dev/null
echo "API ready for the mock. The password is in mockups/console/.env"
