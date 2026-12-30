# How LabWarden Works

LabWarden separates two tasks: your hosts **list their packages**, and one central server **matches them against vulnerabilities**. Agents stay small, the vulnerability database (about 3.4 GB) is stored once, and new CVEs are detected without rescanning your hosts.

## Architecture

```text
Linux machine (agent, systemd or cron) ──┐
                                         ├── SBOMs over HTTP(S) ──▶ LabWarden server ──▶ web UI
Docker host (agent container) ───────────┘                          Grype + vulnerability database
                                                                    results and SBOMs
```

## Components

| Component | What it does | Requirements |
|---|---|---|
| **Server** | Serves the web UI and API, stores SBOMs and results, matches vulnerabilities, checks image updates and OS end of life, sends alerts | Runs as a container: non-root (`uid 10001`), read-only root filesystem, health-checked, with Grype and Syft included |
| **Agent** | Lists packages with Syft and sends the list (a Syft JSON SBOM) to the server | `sh`, `curl`, `gzip` and Syft `v1.58.0` (the Linux installer and the agent image provide Syft) |

## Three ways to add something to scan

1. **Linux agent:** runs every 6 hours from a sandboxed `systemd` timer, or from cron on systems without systemd. It scans `/` by default and, if Docker or Podman is present, the running containers.
2. **Docker agent:** runs as a container and scans the image of every running container. It also reports the container list shown on the **Images** page. With the Compose setup, it reaches Docker through a read-only socket proxy.
3. **Central registry scans:** added under **Settings → Registry scans**. The server scans a registry image on a schedule, without an agent.

## Daily re-matching

The server keeps the latest SBOM of every target. Each day at `LABWARDEN_DB_UPDATE_AT` (default `03:00` in `TZ`), it checks for a new Grype database. When there is one, it downloads it, switches to it and matches every stored SBOM again. Your hosts do no extra work.

Between database updates, an SBOM that is the same as the target's last one is [not matched again](../concepts/scanning-and-sizing.md#when-nothing-changed): its findings stay as they are.

## Host status

- **Silent (`stale`):** the host has not reported for more than 2.5 times its scan interval.
- **Scan fails (`failing`):** the last run ended in an error.

## Security at a glance

- **Agents only push.** The server never connects to them or runs commands on them.
- **Each host has its own credential.** An enrollment token (`vxe_…`) only enrolls hosts. The credential a host receives (`vxa_…`) can only report for that host and list which SBOMs the server holds for it.
- **Read access is scoped.** Scripts and monitoring tools use read-only API tokens (`vxr_…`) that can only read a fixed list of endpoints.

See [Security Architecture](../security-architecture.md) for details.
