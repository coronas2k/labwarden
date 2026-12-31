<h1>
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/brand/exports/readme/labwarden-horizontal-on-ink.svg">
    <img src="docs/brand/exports/readme/labwarden-horizontal-on-paper.svg" alt="LabWarden" width="320">
  </picture>
</h1>

LabWarden is a self-hosted vulnerability dashboard for your homelab. Agents on your Linux machines and Docker hosts list the installed packages with [Syft](https://github.com/anchore/syft) and send the lists (SBOMs) to one central server. The server matches them against the [Grype](https://github.com/anchore/grype) vulnerability database, tracks which findings are new or fixed, and shows the results in a web UI. When a new database arrives, the server matches every stored SBOM again, so new CVEs appear without rescanning your hosts.

<!-- The top 1600 × 1000 px of screenshots/<name>/patch-{light,dark}-1600.png (scripts/screenshots.sh), testbed data. -->
<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/overview-dark.png">
  <img src="docs/images/overview-light.png" alt="The LabWarden Patch workspace: grouped package and image upgrades across hosts, critical severity heat cells, KEV markers, and copyable upgrade commands" width="100%">
</picture>

## Features

- **Patch:** groups open fixable findings into concrete package and image upgrades across your hosts with copyable upgrade commands, separates unfixable findings by cause (end-of-life OS, waiting on upstream, won't-fix), and surfaces known exploited (CISA KEV) counts and end-of-life warnings.
- **Findings:** view findings by vulnerability (CVE/GHSA), every place (package instance), host, file location, or triage decisions. Search, sort and filter by severity, KEV, fix state, triage status, age, group, host, ecosystem and package version. Triage in bulk and export to CSV.
- **Vulnerability details:** description, references, CVSS, EPSS, risk, CWEs and affected packages. Acknowledge, ignore or mark as a false positive, globally or for one group, host or target, with an optional expiry.
- **Packages:** search installed packages across all live hosts, including packages with no findings. See the hosts, targets, installation paths and vulnerability counts for each package version.
- **Hosts:** health (Reporting, Silent, Scan fails), end-of-life badges, findings, containers, vulnerability trend, scan history and logs, grouped by group or kind. Admins can download the SBOM of a target as Syft JSON.
- **Images:** the images of running containers, grouped by repository, tag and digest, with build date, vulnerability counts and the containers that use them. LabWarden checks each registry for a newer build or version and shows how long an update has been waiting.
- **Activity:** 24-hour scan timeline, 7/30/90/365-day vulnerability trends for the fleet or one host group, full scan history with per-scan diffs, and every agent run, warning and error in a live log view.
- **Alerts:** webhook alerts for new findings (Slack, Discord, Mattermost, Gotify, ntfy or any endpoint that accepts JSON), optional operational alerts, and daily or weekly digests.
- **Single sign-on:** sign in through your own OpenID Connect provider, next to the admin password or instead of it.

## Requirements

- **Server:** a Linux host with Docker Engine and Docker Compose v2.24 or newer, at least 2 GB of RAM, 10 GB of free disk and internet access.
- **Hosts to scan:** Linux on amd64 or arm64 with root access, or any amd64 or arm64 Docker or Podman host.

## Quick start

```bash
mkdir labwarden && cd labwarden
curl -fsSLO https://raw.githubusercontent.com/coronas2k/labwarden/main/docker-compose.yml
docker compose up -d
docker compose exec labwarden cat /data/admin-password   # the generated admin password
```

Sign in on the server itself at `http://localhost:8080`. If the server has no browser, run this on your computer and open the same address there:

```bash
ssh -L 8080:localhost:8080 <user>@<server-host>
```

Don't sign in over plain HTTP from another machine: the admin password would cross your network unencrypted.

On first start the server downloads the vulnerability database (about 3.4 GB). **Settings → Scanner and system** shows the progress.

Settings are optional. Put them in a `.env` file next to `docker-compose.yml`; [`.env.example`](.env.example) lists the common ones.

Before you sign in from other machines or connect hosts, serve the dashboard over HTTPS with [Caddy](docs/setup/reverse-proxy-caddy.md), [nginx](docs/setup/reverse-proxy-nginx.md) or the [built-in TLS support](docs/setup/server-docker-compose.md#https-without-a-reverse-proxy).

## Connect a host

1. Open the dashboard at its HTTPS address, not `localhost`: the commands use the address in your browser. Then click **Add host** in the top bar.
2. Choose the kind of host:

   | Kind | What it scans |
   |---|---|
   | **Linux machine** | The machine's packages and, if Docker or Podman is present, its running containers |
   | **Docker host** | The images of running containers, through the Docker socket |
   | **Docker Compose** | The same, through a read-only socket proxy (recommended for Docker hosts) |
   | **Podman host** | The same for [Podman](docs/setup/agent-podman.md), through root's Podman socket |

3. Run the commands shown on the host. The dashboard confirms when the host has enrolled.

The enrollment token is only used on the first run. Revoking it later does not affect enrolled hosts. The [Linux agent](docs/setup/agent-linux.md) and [Docker agent](docs/setup/agent-docker.md) guides describe every option.

Docker agent image for this release:

```text
ghcr.io/coronas2k/labwarden-agent:0.8.0@sha256:f75ed9b24ea89f87b7418de1dd205d844bc400fba012ca9c3f565685c897465b
```

## How it works

```text
Linux machine (agent) ──┐
                        ├── SBOMs over HTTP(S) ──▶ LabWarden server ──▶ web UI
Docker host (agent) ────┘                          Grype + vulnerability database
```

- Agents only push. The server never connects to them.
- Only the server holds the vulnerability database. The Linux installer downloads Syft from GitHub once; after that, agents need access to the dashboard only.
- The server can also scan registry images itself, without an agent (**Settings → Registry scans**).

## Documentation

Full documentation: **[coronas2k.github.io/labwarden](https://coronas2k.github.io/labwarden/)**

| Topic | Pages |
|---|---|
| Install | [Quick Start](docs/getting-started/quick-start.md), [Setup guides](docs/setup/README.md) |
| Operate | [Alerts](docs/guides/alerts-and-digests.md), [Triage](docs/guides/triage.md), [Single sign-on](docs/guides/single-sign-on.md), [Private registries](docs/guides/private-registries.md), [Backups and upgrades](docs/guides/backups-and-upgrades.md), [Troubleshooting](docs/guides/troubleshooting.md) |
| Reference | [Server configuration](docs/reference/server-configuration.md), [Agent configuration](docs/reference/agent-configuration.md), [HTTP API](docs/reference/api.md), [Metrics](docs/reference/metrics.md) |
| Security | [Security architecture](docs/security-architecture.md) |

## Security model

LabWarden is built for a home lab or a small trusted network. Don't expose it to the internet; use a VPN for remote access.

| Credential | What it can do |
|---|---|
| Admin password, or an account you let in through your [identity provider](docs/guides/single-sign-on.md) | Everything in the web UI. Sessions can be ended from Settings, and password logins are rate limited. |
| Read-only API token (`vxr_…`) | Read a fixed list of dashboard endpoints (and `/metrics` when enabled) until it expires. It cannot change anything or read secrets, logs, system status or raw SBOMs. |
| Enrollment token (`vxe_…`) | Only enroll new hosts, within its expiry and host limit. |
| Host credential (`vxa_…`) | Send reports for its own host only, and list which SBOMs the server holds for it. If one is stolen, reset it on the host's page and revoke the token that enrolled the host. |

- **Use HTTPS.** Without TLS, the admin password, tokens, credentials and SBOMs cross your network in clear text.
- **Check the installer.** It runs as root. Download it, compare its SHA-256 with the one shown in the dashboard, then run it.
- **Protect the Docker socket.** Access to it is root on that host, even when mounted read-only. Use the Docker Compose agent with its socket proxy.
- **Know the outbound calls.** Apart from the vulnerability database download, the server contacts allowed container registries and `endoflife.date`, plus your alert webhooks and identity provider if you set any. See [Restricted networks](docs/guides/air-gapped.md) to turn them off.
- **Verify images.** Images are pinned by tag and digest, and releases from v0.2.1 carry signed build provenance:

  ```sh
  gh attestation verify oci://ghcr.io/coronas2k/labwarden@sha256:<digest> --repo coronas2k/labwarden
  ```

To report a vulnerability, see [SECURITY.md](SECURITY.md).

## Upgrading

Upgrade the server first, then the agents. Read the [release notes](https://github.com/coronas2k/labwarden/releases) and [Backups and upgrades](docs/guides/backups-and-upgrades.md) first: some releases require action.

## Contributing

See the [development setup](docs/development/local-setup.md).

## License

LabWarden is licensed under the [GNU Affero General Public License v3.0](LICENSE).
