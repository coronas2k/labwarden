# Agent Configuration

Agents accept configuration through environment variables:

- **Linux host agent:** Passed on the `install.sh` command line and persisted in `/etc/labwarden/agent.env` (owned by `root`, mode `0600`). Re-running `install.sh` preserves existing settings; pass an empty value (`VAR=""`) to clear one.
- **Docker host agent:** Set under `environment:` in your agent `compose.yaml` (keep `LABWARDEN_TOKEN` in a private `.env` file and remove it after initial enrollment).

## Environment variables

| Variable | Applies to | Default | Description |
|---|---|---|---|
| `LABWARDEN_URL` | Linux, Docker | *(required)* | Base URL of the LabWarden dashboard (always use `https://` in production; agents do not follow redirects). |
| `LABWARDEN_TOKEN` | Linux, Docker | *(first run)* | Enrollment token (`vxe_…`) used once on first run to obtain a per-host credential (`vxa_…`). Not needed after enrollment. |
| `LABWARDEN_HOST` | Linux, Docker | Hostname (Linux) / Container ID (Docker) | Host name displayed in the dashboard and bound to the host credential. Always set explicitly for Docker agents. |
| `LABWARDEN_GROUP` | Linux, Docker | `default` | Group label in the dashboard (e.g. `homelab`, `prod`, `media`). |
| `LABWARDEN_IP` | Docker | *(unset)* | Address of the host shown in the dashboard. The agent cannot see it from inside its container, so without this setting the address is not known. |
| `LABWARDEN_KIND` | Linux, Docker | `docker` when scanning the host's own containers, else `vm`. Rootless Podman that the agent finds by itself does not count | Host kind reported to the dashboard (`vm` or `docker`). |
| `LABWARDEN_INTERVAL` | Linux, Docker | `21600` (6h) | Expected interval between scans in seconds. The server marks a host **stale** after missing more than 2.5× this interval. Match this to `LABWARDEN_SCHEDULE` / `LABWARDEN_CRON` when customized. |
| `LABWARDEN_CA_FILE` | Linux, Docker | *(unset)* | Path to a PEM CA certificate to trust for an `https://` dashboard with a private CA. On Linux, `install.sh` copies it to `/etc/labwarden/ca.pem`. |
| `LABWARDEN_DOCKER_SOCK` | Linux, Docker | *(found)* | Docker or Podman sockets to read, separated by spaces (used when `LABWARDEN_DOCKER_URL` is unset). When unset, the agent reads `/var/run/docker.sock`, `/run/podman/podman.sock` and every user's `/run/user/<uid>/podman/podman.sock`. Podman's, and any that belongs to a user, need `jq` on the host. With one socket set here, its containers get no user name in front. The [limits for users](../setup/agent-podman.md#security) apply to every socket that belongs to a user, also to that of a rootless Docker. See [Podman](../setup/agent-podman.md). |
| `LABWARDEN_DOCKER_URL` | Linux, Docker | *(unset)* | URL of a read-only Docker socket proxy (e.g. `tcp://docker-proxy:2375` or `tcp://127.0.0.1:2375`) instead of mounting `/var/run/docker.sock` directly. |
| `LABWARDEN_DOCKER_LABEL` | Linux, Docker | *(unset)* | Limit container scanning to containers matching a Docker label filter (e.g. `labwarden.scan=true`). |
| `LABWARDEN_RESCAN_DAYS` | Linux, Docker | `7` | Days before a container image that has not changed since its last upload is cataloged again. `0` catalogs every image on every run. See [When nothing changed](../concepts/scanning-and-sizing.md#when-nothing-changed). |
| `LABWARDEN_STATE` | Linux, Docker | `/var/lib/labwarden` | Directory for the per-host `credential` file and the list of images already uploaded (`scanned`). |
| `LABWARDEN_SPOOL` | Linux, Docker | `$LABWARDEN_STATE/spool` | Directory holding failed SBOM uploads for retry (max 20 entries). |
| `LABWARDEN_SCAN_PATHS` | Linux | `/` | Space-separated filesystem paths to catalog with Syft. Set to `""` to skip filesystem scanning. |
| `LABWARDEN_EXCLUDES` | Linux | `./proc/** ./sys/** ./dev/** ./run/** ./tmp/** ./var/lib/docker/** ./var/lib/containerd/** ./var/lib/containers/** **/.local/share/containers/** ./var/lib/labwarden/** ./snap/** ./mnt/** ./media/**` | Space-separated Syft `--exclude` globs for filesystem scans. **Replaces** the default list rather than appending to it — repeat the defaults above if you add custom exclusions. |
| `LABWARDEN_SCAN_DOCKER` | Linux | `auto` | `auto` scans running containers when Docker or Podman is present; `true` or `false` forces container scanning on or off. |
| `LABWARDEN_SCHEDULE` | Linux (systemd) | `*-*-* 00/6:00:00` | systemd timer `OnCalendar` expression (plus `RandomizedDelaySec=15m` and `Persistent=true`). |
| `LABWARDEN_CRON` | Linux (cron) | Every 6h at random minute | Cron expression used on systems without systemd. |
| `LABWARDEN_RUN_NOW` | Linux (`install.sh`) | `1` | Set to `0` to install without triggering an immediate first scan. |
| `TZ` | Docker | `UTC` | Time zone for container log timestamps. |

## Paths installed on Linux hosts

| Path | Permissions | Purpose |
|---|---|---|
| `/usr/local/bin/labwarden-agent` | `0755` | POSIX `sh` agent script (verified against SHA-256 embedded in `install.sh`) |
| `/usr/local/bin/syft` | `0755` | Pinned Syft binary (verified against SHA-256 sums pinned in `install.sh`) |
| `/etc/labwarden/agent.env` | `0600` (`root:root`) | Persisted agent environment variables (refused if writable by non-root) |
| `/etc/labwarden/ca.pem` | `0644` | Copied private CA certificate when `LABWARDEN_CA_FILE` was supplied |
| `/var/lib/labwarden/credential` | `0600` (`root:root`) | Per-host credential (`vxa_…`) received from enrollment |
| `/var/lib/labwarden/scanned` | `root` only (`0700` directory) | Container images already uploaded, so unchanged ones are not cataloged again. Safe to delete: the next run catalogs every image |
| `/var/lib/labwarden/spool/` | `0700` (`root:root`) | Local retry queue for failed SBOM uploads (max 20 entries) |
| `labwarden-agent.service` & `.timer` | systemd unit | Sandboxed service (read-only rootfs except `/var/lib/labwarden`, private `/tmp` and `/var/tmp`, `NoNewPrivileges`, reduced capabilities, no hardware devices, a system call filter) |
| `/etc/cron.d/labwarden-agent` | `0644` | Fallback schedule on non-systemd hosts, logging to `/var/log/labwarden-agent.log` |
