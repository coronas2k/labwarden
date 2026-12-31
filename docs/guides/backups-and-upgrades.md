# Backups & Upgrades

All persistent LabWarden state lives in a single Docker volume (`labwarden_labwarden-data`): SQLite databases (`labwarden.db`, `queue.db`), stored gzipped SBOMs, the session signing key, the key for notification channels (`notify.key`), and the generated admin password (if used).

## Backing up the dashboard

There are two kinds of backup:

| Backup | Contains | Downtime |
|---|---|---|
| Database only | Hosts, scans, findings, triage, tokens and settings (`labwarden.db`). Notification channels are included, but their webhook URLs are unreadable without `notify.key` | None |
| Full volume | Everything above, plus stored SBOMs, the job queue, the session key and `notify.key` | A short stop |

Take a full volume backup before an upgrade, and use it to move to a new server.

### Database only, while running

`labwarden backup` writes a consistent copy of the database and checks it before it reports success. It never overwrites an existing file.

```bash
mkdir -p backups && chmod 700 backups
name="labwarden-$(date +%F).db"
docker compose exec labwarden labwarden backup "/data/tmp/$name"
docker compose cp "labwarden:/data/tmp/$name" ./backups/
docker compose exec labwarden rm -f "/data/tmp/$name"
```

Copy the backup out straight away: `/data/tmp` is emptied each time the server starts. The copy needs free space of up to the size of the database.

If you have stored [notification channels](./alerts-and-digests.md#more-channels), also save their key once. Keep it apart from the database copies: together they reveal the webhook URLs.

```bash
docker compose cp labwarden:/data/notify.key ./notify.key && chmod 600 notify.key
```

To check the live databases for corruption at any time, run:

```bash
docker compose exec labwarden labwarden db-check
```

It prints a report for `labwarden.db` and `queue.db`, and exits with an error if it finds a problem.

### Full volume

Stop the dashboard so the databases are consistent, archive the volume, then start it again. The command leaves out the vulnerability database and temporary files, which are downloaded or created again, and the generated admin password, so the archive holds no plain-text password.

```bash
mkdir -p backups && chmod 700 backups
docker compose stop labwarden
docker run --rm \
  -v labwarden_labwarden-data:/data:ro \
  -v "$PWD/backups:/backup" \
  alpine:3.25@sha256:deacde40308b959536d03736c06b3d40e090189155a25fe244ec5c606cf9dc2e \
  tar czf "/backup/labwarden-$(date +%F).tar.gz" -C /data \
    --exclude ./grype-db --exclude ./tmp --exclude ./admin-password .
docker compose start labwarden
```

::: warning Treat backups as sensitive
Archives contain your host, package and vulnerability data, the session signing key, and the webhook URLs of notification channels together with their key. Tokens and credentials are stored only as SHA-256 hashes. Keep backup files private.
:::

Never run `docker compose down -v`. The `-v` option permanently deletes the data volume.

## Restoring from a backup

### Full volume

1. Stop LabWarden (`docker compose stop labwarden`).
2. Extract the archive into the `labwarden_labwarden-data` volume.
3. Start LabWarden (`docker compose start labwarden`).
4. On start, the server re-downloads the Grype DB automatically.
5. If `LABWARDEN_ADMIN_PASSWORD` is unset, LabWarden generates a new admin password (ending existing sessions); inspect it with `docker compose exec labwarden cat /data/admin-password`.
6. Review **Settings → API tokens** — any `vxr_` token that was active when the backup was taken will still be valid until it expires or is revoked.

### Database only

This replaces the current database in an existing volume. Use the same LabWarden version as the backup, or a newer one. Replace the date with your backup's:

```bash
docker compose stop labwarden
docker run --rm \
  -v labwarden_labwarden-data:/data \
  -v "$PWD/backups:/backup:ro" \
  alpine:3.25@sha256:deacde40308b959536d03736c06b3d40e090189155a25fe244ec5c606cf9dc2e \
  sh -c 'rm -f /data/labwarden.db-wal /data/labwarden.db-shm && cat /backup/labwarden-2026-01-31.db > /data/labwarden.db'
docker compose start labwarden
```

The two removed files belong to the old database and must not be combined with the restored one.

Notification channels need the `notify.key` from the time of the backup. In the same volume it is still there. On a new server, put your saved copy back before you start LabWarden:

```bash
docker run --rm \
  -v labwarden_labwarden-data:/data \
  -v "$PWD:/restore:ro" \
  alpine:3.25@sha256:deacde40308b959536d03736c06b3d40e090189155a25fe244ec5c606cf9dc2e \
  sh -c 'cp /restore/notify.key /data/notify.key && chown 10001:10001 /data/notify.key && chmod 600 /data/notify.key'
```

Without the key, channels stay off and show an error. Delete them and add them again.

## Upgrading LabWarden

Always upgrade the **server first**, then update agents.

### 1. Upgrade the server

Each release pins the new dashboard tag and multi-arch index digest in `docker-compose.yml`:

```bash
curl -fsSLO https://raw.githubusercontent.com/coronas2k/labwarden/main/docker-compose.yml
docker compose pull && docker compose up -d
```

The database is migrated automatically on startup. Migrations are one-way: if you need to roll back to an older release, restore the pre-upgrade backup rather than running an older server against a migrated database. Check the [GitHub Releases](https://github.com/coronas2k/labwarden/releases) notes before upgrading for any breaking changes.

### 2. Verify image provenance (optional)

Images of releases from v0.2.1 carry signed build provenance:

```bash
gh attestation verify oci://ghcr.io/coronas2k/labwarden@sha256:<digest> --repo coronas2k/labwarden
gh attestation verify oci://ghcr.io/coronas2k/labwarden-agent@sha256:<digest> --repo coronas2k/labwarden
```

### 3. Upgrade agents

Hosts running an older agent version are flagged in the **Hosts** view.

- **Linux VMs:** Copy the update commands from **Settings → Enrollment** (download `install.sh`, verify SHA-256, run `sudo sh lw-install.sh`). Current installers preserve `/etc/labwarden/agent.env` and require no enrollment token on an already enrolled host.
- **Docker hosts:** Update the pinned `ghcr.io/coronas2k/labwarden-agent:<tag>@sha256:<digest>` image in your agent's `compose.yaml` from **Add host → Docker Compose** (or copy the `docker run` update command from **Settings → Enrollment**), then run `docker compose pull && docker compose up -d`.

## Notes for older versions

**Registry images removed in LabWarden 0.7.3 or earlier.** Those versions left the findings of a removed image open, and upgrading does not close them. If a removed image still has open findings, add it again under **Settings → Registry scans** with the same image and the same **List under** name as before (the name of its host under **Hosts**), then remove it. That closes its findings. It does not work on a host that an agent has reported for as well: there, the agent's next complete run closes them.

**Agents older than 3.0.** Agents were numbered 3.x before LabWarden 0.4.0; since then they carry the LabWarden release version. Agent 3.0 broke compatibility:

- The admin password must have at least 12 characters. If you don't set one, the server generates one on first start.
- The server no longer accepts ingest tokens for reports, and `/api/v1/ingest/report` was removed.
- Upgrade the server, then re-run `install.sh` on every Linux host and update every Docker agent, so each one enrolls and receives its own credential. An existing ingest token works as an enrollment token if it contains only letters, digits, `_` and `-` (the Linux installer also requires 16 to 255 characters). Otherwise, create a new enrollment token in **Settings → Enrollment**. Pass it as `LABWARDEN_TOKEN` when you re-run the installer, which replaces the stored one, and set it in each Docker agent's configuration before you restart the agent.

**Installers from LabWarden 0.4.0 and earlier** rewrote `/etc/labwarden/agent.env` from the options given on each run. If you use `LABWARDEN_CA_FILE` or `LABWARDEN_DOCKER_URL`, pass them again when you update with one of these installers.

**Switching from a source build to the published image.** In your existing clone, run `git pull`, then `docker compose pull && docker compose up -d`. The `labwarden_labwarden-data` volume is kept. If you move to a new folder instead, copy `.env` and any `docker-compose.override.yml` there first; without the old `.env`, the server generates a new admin password, which ends all sessions. To keep building from source instead, see the [development setup](https://github.com/coronas2k/labwarden/blob/main/docs/development/local-setup.md).
