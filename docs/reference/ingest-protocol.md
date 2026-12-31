# Agent Ingest Protocol

This page describes what agents send to the server. Agents use only `/api/v1/ingest/*`, and the server never connects to them.

## Lifecycle of a scan run

```text
0. First run only:  POST /api/v1/ingest/enroll  (Bearer vxe_… enrollment token)
                      └─ returns per-host credential (vxa_…)
1. Start run:       POST /api/v1/ingest/run     { status: "started", ... }
2. Ask what is held: GET /api/v1/ingest/sboms   (skips unchanged images the server has)
3. For each target: POST /api/v1/ingest/sbom    (gzipped Syft JSON; not for unchanged images)
4. On warnings:     POST /api/v1/ingest/event   { host, level, message, run_id }
5. Finish run:      POST /api/v1/ingest/run     { status: "ok"|"error", targets, images, repos }
```

Steps 1–5 authenticate with `Authorization: Bearer <vxa_credential>`. Every credential is bound to a single host name — naming a different host returns `403 Forbidden` and logs a warning.

---

## `POST /api/v1/ingest/enroll`

Exchanges a valid enrollment token (`vxe_…`) for a per-host credential (`vxa_…`).

- **Auth:** `Authorization: Bearer <enrollment-token>`
- **Body:** `{ "host": "<hostname>" }` (`host` must match `^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`)
- **Responses:**
  - `201 Created` — returns `{"host": "<hostname>", "credential": "vxa_…"}`, which the agent stores in `/var/lib/labwarden/credential` (mode `0600`).
  - `401 Unauthorized` — missing, invalid, revoked, expired, or exhausted enrollment token.
  - `409 Conflict` — that host name already holds an active credential. Reset it on the host's page before re-enrolling. Also returned while a registry scan uses the name; once its last image is removed, an agent can enroll and takes over the host.
  - `429 Too Many Requests` — client IP is temporarily locked out after repeated bad enrollment attempts.

If an enrolled agent later receives `401` on a credentialed ingest call (for example, after an admin clicked **Reset credential**), it attempts to re-enroll once using its configured token.

---

## `POST /api/v1/ingest/run`

Records the start or completion of a scan run.

- **Auth:** `Authorization: Bearer <host-credential>`
- **Body (`application/json`):**

| Field | Type | Required | Description |
|---|---|---|---|
| `host` | `string` | Yes | Must match the credential's bound host |
| `kind` | `string` | No | `vm` (default), `docker`, or `host` |
| `group` | `string` | No | Host group (max 64 chars) |
| `os`, `arch`, `ip` | `string` | No | Host facts reported by the agent. When both `os` and `ip` are sent, an empty one means "not known" and clears the stored value; an omitted one keeps it. An empty `arch` keeps the stored value. An empty query parameter of `POST /api/v1/ingest/sbom` always keeps it, because uploads are processed later. |
| `agent_version` | `string` | No | Agent release version (used to flag outdated agents) |
| `interval` | `int` | No | Configured scan interval in seconds (`0`–`2592000`) |
| `run_id` | `string` | No | Identifier correlating run, SBOMs, and events |
| `status` | `string` | Yes | `started`, `ok`, or `error` |
| `message` | `string` | No | Optional human-readable summary |
| `targets` | `string[]` | On `ok` | Complete list of target names, including unchanged images whose SBOM was not sent again. On `status="ok"`, targets absent from this list are **retired** (`[]` retires all; omitted/`null` retires none). On `status="error"` nothing is retired; the names only tell which `images` have a target of their own (`<ref>@<image ID>`). |
| `images` | `object[]` | Docker only | Complete list of running containers on this host (max `1000` entries; more returns `400`). Each entry has `{ container, ref, image_id, repo_digests, created }`. `container` is the container's name, or `<label>/<name>` when it runs on another engine than the host's main one, such as a user's rootless Podman. The target of such an image is named `<ref> (<label>)`. When running images share a `ref`, the one the tag points to now keeps that name, and the target of each other one is named `<ref>@<first 12 characters of the image ID>`, followed by ` (<label>)` where there is one. Until that target has a result, its containers show none. Replaces the host's stored container list and queues upstream image checks. Omit the field to keep the stored list; `[]` means nothing is running. An entry with an invalid name, reference or image ID is dropped with a warning in **Activity → Log**. |
| `repos` | `object` | No | What the host's package manager would install, on the final call: `{ age, packages }`. `age` is the number of seconds since the package lists were refreshed. `packages` lists every installed OS package (max `10000`; more returns `400`) as `{ name, version, candidate, origin, held, source }`: `candidate` only when a newer version is on offer, `origin` only when the distribution did not publish the package, `held` only when it is on hold, `source` (the version of the source package the candidate was built from) only when the package manager tells it. Replaces the host's stored answer; omitting it on the final call removes that answer. |

- **Compatibility:** `images` requires LabWarden 0.3.0 or later, and `repos` a version after 0.7.3. An older server answers `400` to an unknown field, and the agent sends the run again without it. Upgrade the server before the agents. When a server refuses the container list for another reason, the agent reports the run as an error with that reason.
- **Response:** `202 Accepted` (`{"ok": true}` on `started`; `{"ok": true, "retired": <count>}` on `ok`/`error`).

---

## `GET /api/v1/ingest/sboms`

Lists the SBOMs the server holds for the host and has matched with its current Grype version and database. The agent skips an unchanged container image only when the SBOM it uploaded for it is still listed under the image's target name.

- **Auth:** `Authorization: Bearer <host-credential>`
- **Query parameters:** `host` (optional; another host's name returns `403`)
- **Response:** `200 OK`, `text/plain`: one `<sha256> <target>` line per target. `<sha256>` is the hash of the uncompressed SBOM as uploaded; everything after the first space is the target name. Retired targets are left out, and so is an SBOM that is still queued, could not be matched, was last matched with another Grype version or database, could not be indexed for the package inventory, or whose file is missing or empty. An empty answer means that every image has to be uploaded, for example because the server has no Grype database yet.
- **Compatibility:** needs a server version after 0.7.3. An older one answers `404`, and the agent catalogs and uploads every image.

---

## `POST /api/v1/ingest/sbom`

Uploads a Syft JSON SBOM for one scan target and queues asynchronous Grype matching and package indexing.

- **Auth:** `Authorization: Bearer <host-credential>`
- **Headers:** `Content-Encoding: gzip` (recommended; plain JSON also accepted)
- **Query parameters:** `host` (required), `target`, `kind`, `group`, `os`, `arch`, `ip`, `agent_version`, `interval`, `run_id`, `duration_ms`
- **Size limits:** Compressed body capped at `LABWARDEN_MAX_REPORT_MB` (default `256` MiB); decompressed gzip stream capped at `4 × LABWARDEN_MAX_REPORT_MB` to block decompression bombs.
- **Idempotency:** Retrying the same `(host, target, run_id)` is deduplicated and not matched twice.
- **Order:** When several uploads of one target are waiting, the one that arrived last wins: an older one is skipped once a newer one is being matched or was matched. An upload is also skipped when its host was deleted after it arrived.
- **Responses:**
  - `202 Accepted` — `{"queued": true, "job_id": <id>}`
  - `413 Payload Too Large` — upload or decompressed stream exceeds configured limit
  - `503 Service Unavailable` — job queue reached `LABWARDEN_QUEUE_MAX` or less than 1 GB of disk is free. The agent spools the SBOM locally (up to 20 files in `/var/lib/labwarden/spool`) and retries on the next run.

---

## `POST /api/v1/ingest/event`

Submits an agent warning or error, such as a Syft failure or a failed upload, to the dashboard's **Activity → Log** view.

- **Auth:** `Authorization: Bearer <host-credential>`
- **Body (`application/json`):** `{ "host": "...", "level": "info|warn|error", "message": "...", "run_id": "..." }`
- **Response:** `202 Accepted` (`{"ok": true}`)
