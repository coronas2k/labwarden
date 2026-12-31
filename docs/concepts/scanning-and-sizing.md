# Scanning, Scheduling & Sizing

This page explains when scans run and what hardware they need. Agents list packages with Syft; the server matches them with Grype.

## How scans are scheduled

| Source | Mechanism |
|---|---|
| **Linux VMs** | `install.sh` sets up a **systemd timer** (`OnCalendar` every 6 hours, `RandomizedDelaySec=15m`, `Persistent=true` so missed runs catch up after reboot). Without systemd (Alpine, containers), it writes `/etc/cron.d/labwarden-agent` at a random minute. A lock in `/var/lib/labwarden` prevents overlapping runs. |
| **Docker hosts** | The `labwarden-agent` container runs a scan, sleeps `LABWARDEN_INTERVAL` seconds (default `21600`), and repeats. It lists running containers through the Docker socket (mounted read-only) or a socket proxy and catalogs each distinct image that is new or [has changed](#when-nothing-changed). If a tag moved due to a rebuild, it scans the exact image ID currently running; if that image was already deleted, it falls back to the container filesystem. `LABWARDEN_DOCKER_LABEL` restricts scanning to labeled containers. |
| **Central registry scans** | Added under **Settings → Registry scans**. Every configured interval, the server catalogs `registry:<ref>` with Syft, stores the SBOM, and queues Grype matching — no agent needed. Removing an image closes its findings. The host it is listed under stays with its history, notes and decisions, and turns silent when nothing else reports there; delete it on its own page. On a host that an agent has reported for as well (possible before v0.5.0), the findings stay until that agent's next complete run. |
| **Nightly Grype DB update** | At `LABWARDEN_DB_UPDATE_AT` (default `03:00` in `TZ`), the server checks for a new Grype DB (~3.4 GB), downloads it beside the live copy, and swaps it in atomically so scans never wait. A new DB queues a re-match of every stored SBOM. On startup, the DB is only checked if missing or older than 36 hours. |

**Settings → Scanner and system** shows the database build date, the next update and the last re-match, and has **Update database** and **Match again** buttons. Agents need no vulnerability database.

### Images that share a tag

When a tag moves and only some of its containers are started again, a host runs two images under one reference. Each gets a result of its own:

- The image the tag points to now keeps the plain name, such as `myapp:latest`.
- Every other one is named after its image ID as well: `myapp:latest@3f1c0a9b2d4e`, also when it runs under a second tag. If the tag points to none of the running images, all of them are named that way until one has the tag again.

On **Images**, each container shows the findings of its own image, or none while that image has no result yet. An image's findings keep their age and do not alert again when its name changes, in either direction. The exception is an image that was deleted while its container runs: its findings alert once more when it gets the plain name back. Decisions for everywhere, a group or the host apply to the older image too; a decision for the target `myapp:latest` alone does not.

Once a single image is left under the reference, the next run uses the plain name again and retires the other one.

If Docker does not answer when the agent asks which image the tag points to, that run scans none of the images that share it and ends as failed. The dashboard keeps what it has, and the next run tries again. If this happens on the first run after the tag moved, **Images** can show one result for both containers until a run succeeds.

### When nothing changed

**On the agent:** a container image that has not changed since its last upload is not cataloged again for 7 days (`LABWARDEN_RESCAN_DAYS`; `0` catalogs every image on every run). The image stays in the run's report, and the server matches its stored SBOM against every new Grype database, so new vulnerabilities still show up. The agent catalogs an image earlier when:

- the image, its name, the agent or Syft is new,
- it was not running, or not scanned, on the run before,
- the server does not hold the SBOM this agent uploaded for it: the upload or its matching failed, another image's SBOM replaced it, or you restored a backup of the dashboard,
- the server's result for it is not from the current Grype version and database (a re-match failed or is still running, the server was upgraded, or you restored an older database), or its package list could not be read,
- the agent has an SBOM left over from an earlier failed upload to send,
- the image was deleted while its container runs, so the agent scans the container's own files.

::: tip Update the database between agent runs
A run that starts while the nightly update re-matches the stored SBOMs catalogs the images still waiting again. With the default schedule, Linux agents run at 00:00, 06:00, 12:00 and 18:00 in the host's time zone, plus up to 15 minutes, and the server updates at 03:00 UTC. That is 06:00 in UTC+3, for example. If the two meet, set `LABWARDEN_DB_UPDATE_AT` to a time between runs, such as `04:30`, and `TZ` to your time zone.
:::

The agent asks the server at the start of each run which SBOMs it holds with a current result. An image left out is cataloged and uploaded again, which repairs it. A server older than the agent does not know that question; the agent then catalogs every image on every run.

File systems (`LABWARDEN_SCAN_PATHS`) are cataloged on every run.

**On the server:** an agent often uploads the same package list as last time. When the SBOM, the Grype version and the Grype database are all the same as in the target's latest scan, the result cannot differ, so the server keeps the findings and does not run Grype. The same goes for registry scans.

The run still counts: the host stays fresh, and the scan appears under **Activity → All scans** with no new or fixed findings. **Activity → Log** says that the SBOM and the database are unchanged. **Match again** and a new database always match every SBOM. If you changed a Grype setting on the server, use **Match again** to apply it right away.

**Uploads that come too late:** matching runs after the upload, and two uploads of one target can finish in either order. A result is written only when it is still current. An older upload is skipped once a newer one of the same target is being matched or was matched. An upload for a host that you deleted meanwhile is skipped too, so the host does not come back. **Activity → Log** names what was skipped.

## Server sizing

Measured on a 6-CPU, 8 GB RAM host:

- **Job queue:** workers check for new jobs every 500 ms, so a queued job usually starts within about half a second when a worker is free. Grype is the limit, not the queue.
- **Per-match time:** 1–2.5 s per SBOM once the Grype DB is warm in page cache, using ~115 MB of RAM per concurrent Grype worker (`LABWARDEN_SCAN_WORKERS`, default `2`).
- **Cold-cache matches:** The first matches after a server restart or fresh DB download take longer (up to ~25 s for a full VM SBOM) while the DB warms into OS page cache.
- **Fleet re-match:** With `LABWARDEN_SCAN_WORKERS=2`, re-matching 500 targets after a nightly DB update completes in ~10 minutes.
- **Recommended minimum:** 2 GB RAM and 10 GB free disk (the server refuses new SBOM uploads with `503` if free disk drops below 1 GB).
- **Database updates are the heaviest step:** they can slow down other services on a small or shared host. See [Small or shared hosts](../setup/server-docker-compose.md#small-or-shared-hosts) for what helps.

### Storage limits

LabWarden keeps its data in SQLite files on the server and is built to run as a single instance:

- **Use a local disk.** Keep the data volume on local storage, preferably an SSD. Network file systems such as NFS and SMB can corrupt the database.
- **Run one server per data volume.** Two servers must never share it.
- **History is limited.** The server keeps the newest `LABWARDEN_EVENT_RETENTION` log events and `LABWARDEN_SCAN_RETENTION_DAYS` days of scan history. The findings of an image that no run reports any more, for example because its container is stopped, count as closed but stay stored for 30 days. If the image is back by then, they keep their age and do not alert again. Package lists of identical SBOMs are stored once.
- **Not supported:** several active servers for high availability. That would need a different database, such as PostgreSQL.

## Agent resource cost

An agent run is a short burst followed by idle sleep. Unchanged container images cost next to nothing until they are [cataloged again](#when-nothing-changed). Measured on 6 CPUs with pinned Syft `1.57` and agent defaults (file hashing disabled, `GOGC=50`):

| Target | Scan duration | Peak Syft RAM | Temporary disk |
|---|---|---|---|
| `postgres:17` / `python:3.13` image | 5–16 s | 0.2–0.4 GB | ~image size |
| `homeassistant/home-assistant` (3.4 GB) | 26 s | 0.9 GB | ~image size |
| `/` on a busy dev machine (35 GB home dirs) | 3 min | 2.7 GB | none |

### Priority and limits

- Exporting a Docker image costs Docker itself roughly half as much CPU again during the scan.
- Memory scales with the number of files cataloged, so hard container memory limits often cause OOM failures on large targets.
- Instead of hard memory caps, LabWarden lowers scheduling priority:
  - **systemd:** `Nice=10`, idle I/O scheduling class, `CPUWeight=20`
  - **cron:** `nice`
  - **Docker agent snippets:** `cpu_shares: 256` (adding `cpus: "1"` caps CPU strictly at roughly 2× scan duration)
