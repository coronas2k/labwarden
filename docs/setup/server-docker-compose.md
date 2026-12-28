# Dashboard with Docker Compose

This guide runs the LabWarden server, which holds the dashboard, the vulnerability database and all results, with Docker Compose on a Linux host. You need one file, `docker-compose.yml`, and nothing to build.

## What you need

- A Linux host with **Docker Engine** and **Docker Compose v2.24 or newer** (`docker compose version`).
- At least **2 GB of RAM** and **10 GB of free disk**. The vulnerability database is several GB, and each matching worker uses about 115 MB.
- Internet access from the host. Compose pulls the LabWarden image from GitHub's container registry, and the server downloads a fresh vulnerability database every night.

## 1. Download the Compose file

```bash
mkdir labwarden && cd labwarden
curl -fsSLO https://raw.githubusercontent.com/coronas2k/labwarden/main/docker-compose.yml
```

## 2. Start the dashboard

```bash
docker compose up -d
docker compose ps        # wait until the labwarden service shows "healthy"
```

## 3. Sign in

On first start the server generates a random admin password. It stores it in the data volume, readable only by the server, and never writes it to the log. To see it:

```bash
docker compose exec labwarden cat /data/admin-password
```

Sign in with it on the server itself at `http://localhost:8080`. If the server has no browser, run this on your computer and open the same address there:

```bash
ssh -L 8080:localhost:8080 <user>@<server-host>
```

Don't sign in over plain HTTP from another machine: the admin password would cross your network unencrypted. To sign in from other machines, set up HTTPS first: [without a reverse proxy](#https-without-a-reverse-proxy), with [Caddy](reverse-proxy-caddy.md) or with [nginx](reverse-proxy-nginx.md).

On first start the server also downloads the vulnerability database, which takes a few minutes. **Settings → Scanner and system** shows its progress.

## Your settings file

Settings are optional. They go in a `.env` file next to `docker-compose.yml`; without one, the defaults apply. [`.env.example`](https://github.com/coronas2k/labwarden/blob/main/.env.example) lists them. Create the file readable only by you:

```bash
touch .env && chmod 600 .env
```

To set your own admin password instead of the generated one, add `LABWARDEN_ADMIN_PASSWORD` with at least 12 characters. The server then deletes the generated file.

## Settings you are most likely to change

All settings go in `.env`. Apply changes with `docker compose up -d`.

| Setting | What it does |
|---|---|
| `LABWARDEN_ADMIN_PASSWORD` | Admin password, at least 12 characters. If unset, the server generates one in `/data/admin-password`. Setting it deletes that file. Changing it ends the sessions opened with the password. |
| `LABWARDEN_OIDC_ISSUER` and more | Sign in through your own identity provider. See [Single Sign-On](../guides/single-sign-on.md). |
| `LABWARDEN_PORT` | Where the dashboard is published on the host. `8080` listens on every interface. `127.0.0.1:8080` limits it to the host itself, which is what you want behind a reverse proxy. |
| `LABWARDEN_PUBLIC_URL` | The address you use to open the dashboard, such as `https://labwarden.example.lan`. Used for links in alerts, for single sign-on, and for the cross-site request check behind a proxy. |
| `LABWARDEN_TRUSTED_PROXIES` | The address of your reverse proxy, so login protection sees real client addresses. See the [Caddy](reverse-proxy-caddy.md) and [nginx](reverse-proxy-nginx.md) guides. |
| `LABWARDEN_TLS_CERT`, `LABWARDEN_TLS_KEY` | Let the dashboard serve HTTPS itself (see below). |
| `LABWARDEN_INGEST_TOKEN` | Optional bootstrap enrollment token that never expires. Short-lived tokens created in Settings are safer. |
| `LABWARDEN_NOTIFY_URL` | Webhook for alerts about new critical or known-exploited findings (Slack, Discord, ntfy, …). Webhook URLs often contain a secret, so keep them only in `.env`. |
| `LABWARDEN_DB_UPDATE_AT`, `TZ` | When the nightly vulnerability database check runs (default `03:00` UTC). On a small or shared host, see [below](#small-or-shared-hosts). |
| `LABWARDEN_SCAN_WORKERS` | How many matching jobs run at once (default `2`). Use `1` on a [small or shared host](#small-or-shared-hosts). |
| `LABWARDEN_IMAGE_CHECK_INTERVAL` | How often the Images page compares running images with their registries (default `24h`). `LABWARDEN_IMAGE_CHECK=false` turns the checks off. |
| `LABWARDEN_IMAGE_SCAN_NEWER` | Set `true` to download and scan newer images, so the Patch page shows what an update really fixes (default `false`). |
| `LABWARDEN_IMAGE_REGISTRIES` | Your own registries the image checks may ask, such as `registry.example.com:5000`. Well-known public registries are allowed already. |
| `LABWARDEN_METRICS`, `LABWARDEN_METRICS_TOKEN` | Set `LABWARDEN_METRICS=bearer` to expose Prometheus metrics on `GET /metrics` behind `Authorization: Bearer` (using a `vxr_` API token from Settings or an optional dedicated `LABWARDEN_METRICS_TOKEN`). |
| `LABWARDEN_EOL_CHECK` | Weekly OS support date refresh from `endoflife.date` (default `true`). Set `false` for air-gapped installs to use the embedded snapshot only. |

The full list is in [Server Configuration](../reference/server-configuration.md).

## HTTPS without a reverse proxy

If you already have a certificate and key, for example from your own CA or from an ACME client, the dashboard can serve HTTPS directly.

1. Put `fullchain.pem` and `privkey.pem` in a `certs` folder next to `docker-compose.yml`. Keep nothing else there, such as a CA key. The dashboard runs as user 10001, so let it read the key:

   ```bash
   sudo chown 10001 certs/privkey.pem && sudo chmod 600 certs/privkey.pem
   ```

2. Create `docker-compose.override.yml` next to `docker-compose.yml`. Compose merges it in automatically:

   ```yaml
   services:
     labwarden:
       volumes:
         - ./certs/fullchain.pem:/certs/fullchain.pem:ro
         - ./certs/privkey.pem:/certs/privkey.pem:ro
   ```

3. Add to `.env`:

   ```bash
   LABWARDEN_TLS_CERT=/certs/fullchain.pem
   LABWARDEN_TLS_KEY=/certs/privkey.pem
   LABWARDEN_PORT=8443
   LABWARDEN_PUBLIC_URL=https://labwarden.example.lan:8443
   ```

4. Run `docker compose up -d`. The dashboard is now at `https://labwarden.example.lan:8443`. When you renew the certificate, replace the files: the server picks them up within a minute.

If the certificate comes from your own CA, agents need that CA's certificate. See `LABWARDEN_CA_FILE` in the agent guides.

## Small or shared hosts

Updating the vulnerability database is the heaviest thing the server does. If the host is small, or shares one disk with other services, those services can slow down for a few minutes on first start and on most nights.

Measured with Grype `v0.121.2` and a 3.4 GB database. "Read" includes data already in memory, so the disk often does less:

| Step | Read | Written |
|---|---|---|
| Database update (about 200 MB downloaded) | 10.5 GB | 4.4 GB |
| Matching one SBOM | 6.8 GB | 0 |

Every SBOM is matched again after an update. This is fast while the database stays in memory, and slow when the host has to read it from disk each time.

What helps, best first:

1. **Put the data volume on an SSD.**
2. **Update when the host is quiet.** The default is `03:00` UTC. Pick a time away from your backups, and set your time zone.
3. **Match one SBOM at a time.** Matching everything again takes up to twice as long, but leaves more CPU and disk for other services.

For steps 2 and 3, add to `.env`:

```bash
TZ=Europe/Amsterdam
LABWARDEN_DB_UPDATE_AT=04:30
LABWARDEN_SCAN_WORKERS=1
```

### Limit the disk speed

If other services still slow down, limit how fast LabWarden may use the disk. Add this to `docker-compose.override.yml`:

```yaml
services:
  labwarden:
    blkio_config:
      device_read_bps:
        - path: /dev/sda
          rate: 100mb
      device_write_bps:
        - path: /dev/sda
          rate: 50mb
```

Replace `/dev/sda` with the whole disk that holds Docker's data, not a partition; `lsblk` lists the disks. The container does not start if the path does not exist.

Don't set the limits much lower. A database update is stopped after 30 minutes, and matches that read the database from disk take longer too.

### Why there is no memory limit

Most of the memory LabWarden appears to use during an update is the system's file cache, which Linux gives back when other programs need it. A memory limit (`mem_limit`) below the size of the database keeps it out of that cache, so every match reads it from disk again: a short burst becomes steady disk load. If you need a limit, leave room for the whole database, for example `6g`.

## Private registries

The **Images** page and central registry scans need credentials for private registries. Put a Docker `config.json` with inline `auths` in a `registry-auth` folder, mount it into the dashboard and set `DOCKER_CONFIG`. Follow [Private Registries](../guides/private-registries.md) for the steps.

## Prometheus metrics

To scrape the dashboard with Prometheus, set `LABWARDEN_METRICS=bearer` and follow [Prometheus Metrics](../guides/prometheus-metrics.md).

## Updating

Each release pins a new image in `docker-compose.yml`. Download the new file, then pull and restart:

```bash
curl -fsSLO https://raw.githubusercontent.com/coronas2k/labwarden/main/docker-compose.yml
docker compose pull && docker compose up -d
```

Read the [release notes](https://github.com/coronas2k/labwarden/releases) first. Some releases require agents to be re-installed. See [Backups and upgrades](../guides/backups-and-upgrades.md) for agent updates and notes for older versions.

## Backups

All data is in one Docker volume, `labwarden_labwarden-data`. Follow [Backups and upgrades](../guides/backups-and-upgrades.md) to back it up and restore it. Never run `docker compose down -v`: the `-v` deletes the volume.

## Secure setup checklist

- **Keep `.env` private.** It should be readable by you only (`chmod 600 .env`). Never commit it or paste it anywhere.
- **Use a long random admin password.** The generated one is. If you set your own, make it just as strong. Don't use `LABWARDEN_AUTH_DISABLED=true` outside a throwaway lab.
- **Don't publish the dashboard to the whole network** unless clients need to reach it directly. Behind a reverse proxy, set `LABWARDEN_PORT=127.0.0.1:8080` so only the proxy can reach it.
- **Use HTTPS**: the dashboard's own TLS, [Caddy](reverse-proxy-caddy.md) or [nginx](reverse-proxy-nginx.md). Without it, passwords, tokens and credentials cross the network in clear text.
- **Don't expose LabWarden to the internet.** It is built for a home lab or small trusted network. For remote access, use a VPN such as WireGuard or Tailscale.
- **Keep the hardening in `docker-compose.yml`**: read-only root filesystem, no Linux capabilities, `no-new-privileges`. Don't remove it in an override file.
- **Remove the bootstrap token when you don't need it.** Revoke it in **Settings → Enrollment** and delete `LABWARDEN_INGEST_TOKEN` from `.env`. Create short-lived tokens for each round of installs instead.
- **Watch Activity → Log.** Failed logins and rejected agent requests show up there as warnings.
- **Give registry credentials read access only**, and keep `registry-auth/config.json` readable by the dashboard alone (see [Private registries](#private-registries)).
- **Back up regularly and keep backups private.**
- **Update regularly**, so you get security fixes and current scanners.
