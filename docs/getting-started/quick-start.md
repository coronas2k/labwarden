# Quick Start

This tutorial takes you from nothing to a running dashboard with one enrolled host and its vulnerability findings.

## Prerequisites

- A Linux host with **Docker Engine** and **Docker Compose v2.24 or newer** (`docker compose version`)
- At least **2 GB of RAM** and **10 GB of free disk** for the server and its nightly Grype database
- Internet access from the server host to pull the container image and the vulnerability database
- One Linux VM or Docker host you want to scan

## Step 1: Start the dashboard

Create a directory for LabWarden, download the pinned Compose file, and start the container:

```bash
mkdir labwarden && cd labwarden
curl -fsSLO https://raw.githubusercontent.com/coronas2k/labwarden/main/docker-compose.yml
docker compose up -d
docker compose ps
```

Wait until `docker compose ps` shows the `labwarden` service as `healthy`.

## Step 2: Sign in

On first start, LabWarden generates a random admin password, stores it in the data volume (mode `0600`), and never prints it to logs. Read it once:

```bash
docker compose exec labwarden cat /data/admin-password
```

Sign in on the server itself at `http://localhost:8080`. If the server has no browser, run this on your computer and open the same address there:

```bash
ssh -L 8080:localhost:8080 <user>@<server-host>
```

Don't sign in over plain HTTP from another machine: the admin password would cross your network unencrypted.

On first start the server also downloads the Grype vulnerability database (about 3.4 GB). **Settings → Scanner and system** shows the progress.

## Step 3: Set up HTTPS

Serve the dashboard over HTTPS before you sign in from other machines or connect hosts, so that passwords, tokens, credentials and package lists are not sent as plain text. Use [HTTPS with Caddy](../setup/reverse-proxy-caddy.md), [HTTPS with nginx](../setup/reverse-proxy-nginx.md) or [direct TLS](../setup/server-docker-compose.md#https-without-a-reverse-proxy).

## Step 4: Enroll your first host

1. Open the dashboard at its HTTPS address, not `localhost`: the commands use the address in your browser. Then click **Add host** in the top bar.
2. Choose the kind of host:
   - **Linux machine:** scans the machine's packages and, if Docker or Podman is present, its running containers.
   - **Docker host:** scans running container images through the Docker socket.
   - **Docker Compose:** the same, through a read-only socket proxy. This is the recommended choice for Docker hosts.
   - **Podman host:** scans the images of root's Podman containers. For rootless ones, see [Podman](../setup/agent-podman.md).
3. Create the enrollment token. LabWarden fills in the commands with your dashboard URL, the token and, for Linux, the installer checksum.
4. Run the commands on the host.

The panel confirms when the host has enrolled.

## Step 5: Inspect your findings

Findings appear a few minutes after the first scan finishes:

- **Patch** groups fixable findings into concrete upgrades with copyable commands, separates unfixable findings by cause, and surfaces CISA KEV and end-of-life OS warnings.
- **Findings** lets you switch between per-CVE, every place, per-host, per-file, and triage decision views.
- **Packages** searches every installed package across live hosts, even packages with zero findings.
- **Images** lists running container images and checks their upstream registries for newer builds or tags.

## Next steps

- Harden your deployment with the [Setup Overview](../setup/README.md) and [Security Architecture](../security-architecture.md).
- Configure [Alerts & Digests](../guides/alerts-and-digests.md) so new critical or KEV findings notify you automatically.
- Explore every server setting in [Server Configuration](../reference/server-configuration.md).
