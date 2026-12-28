#!/bin/sh
# There is no systemd here, so the two API sockets are served directly.
set -eu
: "${LABWARDEN_URL:?}" "${LABWARDEN_TOKEN:?}"
IMAGE=docker.io/library/alpine:3.14 # deliberately vulnerable, like testbed/docker
# vfs needs neither /dev/fuse nor overlay on overlay.
export STORAGE_DRIVER=vfs
unset CONTAINERS_STORAGE_CONF
run="run -d --replace --name web --network=none --cgroups=disabled $IMAGE sleep infinity"
alice() { (cd / && exec setpriv --reuid=1500 --regid=1500 --clear-groups env HOME=/home/alice XDG_RUNTIME_DIR=/run/user/1500 "$@"); }

mkdir -p /run/podman /run/user/1500/podman
chown -R 1500:1500 /run/user/1500
chmod 700 /run/user/1500
podman system service --time=0 unix:///run/podman/podman.sock &
alice podman system service --time=0 unix:///run/user/1500/podman/podman.sock &

podman image exists "$IMAGE" || podman pull -q "$IMAGE"
podman save -q "$IMAGE" | alice podman load -q
# shellcheck disable=SC2086 # a list of arguments
podman $run
# shellcheck disable=SC2086
alice podman $run

echo "testbed-podman: waiting for $LABWARDEN_URL"
until curl -fsS "$LABWARDEN_URL/healthz" >/dev/null 2>&1; do sleep 2; done
if [ ! -x /usr/local/bin/labwarden-agent ]; then
	curl -fsSL "$LABWARDEN_URL/install.sh" | LABWARDEN_RUN_NOW=0 sh
fi
touch /run/testbed-ready
wait
