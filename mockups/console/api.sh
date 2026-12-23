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
NODE_IMAGE=node:24-alpine@sha256:116b800c3754b440ee0aa3ed2f20f5bf3d99a554bfd9adeea09ea8017f6e85f5

# The password lives in the gitignored .env next to this script.
if [ ! -s "$DIR/.env" ]; then
  (umask 077; printf 'LABWARDEN_ADMIN_PASSWORD=%s\n' "$(head -c 15 /dev/urandom | base64 | tr '+/' '-_')" > "$DIR/.env")
fi
if [ "${1:-}" = --fresh ]; then
  docker rm -f "$API" >/dev/null 2>&1 || true
  if docker volume inspect "$DATA" >/dev/null 2>&1; then
    docker volume rm "$DATA" >/dev/null
  fi
fi
docker build -q -t labwarden:mock "$ROOT" >/dev/null
docker network inspect "$NET" >/dev/null 2>&1 || docker network create --internal "$NET" >/dev/null

ready=0
if docker volume inspect "$DATA" >/dev/null 2>&1; then
  if docker run --rm --network none -v "$DATA:/dst:ro" "$TOOLS" test -f /dst/.mock-ready; then
    ready=1
  fi
fi

if [ "$ready" -eq 0 ]; then
  docker volume create "$DATA" >/dev/null
  # Clear any partial state from an earlier failed copy and prepare ownership for labwarden backup.
  docker run --rm --network none -v "$DATA:/dst" "$TOOLS" sh -eu -c '
    find /dst -mindepth 1 -maxdepth 1 -exec rm -rf -- {} +
    chown 10001:10001 /dst'
  # Consistent single-file SQLite snapshot (safe against a live WAL writer); source stays read-only.
  if docker run --rm --network none -v "$SRC:/src:ro" "$TOOLS" test -f /src/labwarden.db; then
    docker run --rm --network none -e LABWARDEN_DATA=/src \
      -v "$SRC:/src:ro" -v "$DATA:/dst" labwarden:mock backup /dst/labwarden.db >/dev/null
    # Neutralize copied token and credential hashes so source grants cannot authenticate to the mock.
    docker run --rm --network none -v "$DATA:/dst" "$NODE_IMAGE" node -e '
      const { DatabaseSync } = require("node:sqlite")
      const db = new DatabaseSync("/dst/labwarden.db")
      for (const table of ["tokens", "agent_credentials", "api_tokens"]) {
        const has = db.prepare("SELECT 1 FROM sqlite_master WHERE type = '\''table'\'' AND name = ?").get(table)
        if (has) db.exec(`UPDATE ${table} SET hash = '\''mock-disabled-'\'' || id`)
      }
      db.close()'
  fi
  # Copy SBOMs and scanner DB (never the source session key), then mark initialization complete.
  docker run --rm --network none -v "$SRC:/src:ro" -v "$DATA:/dst" "$TOOLS" sh -eu -c '
    for d in sboms grype-db; do [ -d "/src/$d" ] && cp -a "/src/$d" /dst/; done
    chown -R 10001:10001 /dst
    touch /dst/.mock-ready'
fi
docker rm -f "$API" >/dev/null 2>&1 || true
docker run -d --name "$API" --network "$NET" --env-file "$DIR/.env" \
  -e LABWARDEN_SCHEDULER=false -v "$DATA:/data" labwarden:mock >/dev/null
echo "API ready for the mock. The password is in mockups/console/.env"
