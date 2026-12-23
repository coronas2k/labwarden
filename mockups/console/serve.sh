#!/usr/bin/env sh
# Build the console design mock and serve it against the API from api.sh, all
# in containers. Usage: mockups/console/serve.sh [port] (default 4180)
# Stop both: docker rm -f labwarden-console-mock labwarden-mock-api
set -eu
DIR=$(cd "$(dirname "$0")" && pwd)
PORT=${1:-4180}
NAME=labwarden-console-mock
NODE_IMAGE=node:24-alpine@sha256:116b800c3754b440ee0aa3ed2f20f5bf3d99a554bfd9adeea09ea8017f6e85f5

[ "$(docker inspect -f "{{.State.Running}}" labwarden-mock-api 2>/dev/null || echo false)" = "true" ] || "$DIR/api.sh"
docker run --rm --user "$(id -u):$(id -g)" -e HOME=/tmp -v "$DIR:/app" -w /app "$NODE_IMAGE" \
  sh -c 'npm ci --no-audit --no-fund && npm test && npm run build'
docker rm -f "$NAME" >/dev/null 2>&1 || true
# Two networks: one publishes the port, the internal one reaches the API.
docker network inspect labwarden-mock-web >/dev/null 2>&1 || docker network create labwarden-mock-web >/dev/null
docker create --name "$NAME" --user "$(id -u):$(id -g)" -e HOME=/tmp --read-only --tmpfs /tmp \
  --network labwarden-mock-web -p "$PORT:4180" -v "$DIR/dist:/app/dist:ro" \
  -v "$DIR/node_modules:/app/node_modules:ro" -v "$DIR/vite.config.ts:/app/vite.config.ts:ro" \
  -v "$DIR/package.json:/app/package.json:ro" -w /app "$NODE_IMAGE" \
  node_modules/.bin/vite preview --configLoader native --host 0.0.0.0 --port 4180 >/dev/null
docker network connect labwarden-mock "$NAME"
docker start "$NAME" >/dev/null
echo "Mock on http://localhost:$PORT"
