# HTTP API Reference

LabWarden exposes a JSON REST API under `/api/v1` plus `/healthz` and `/metrics` at the root.

## Authentication & authorization

| Credential | Header / mechanism | Access scope |
|---|---|---|
| **Admin session** | Session cookie from `POST /api/v1/auth/login` or single sign-on | Full read and write access to all dashboard endpoints, settings, logs, and raw SBOM export |
| **Read-only API token (`vxr_…`)** | `Authorization: Bearer vxr_…` | A fixed list of 25 read-only `GET /api/v1/*` endpoints (below) plus `GET /metrics` when `LABWARDEN_METRICS=bearer`. Cannot mutate state or read secrets, logs, system status, or raw SBOMs (`401`). |
| **Enrollment token (`vxe_…`)** | `Authorization: Bearer vxe_…` | `POST /api/v1/ingest/enroll` only |
| **Host credential (`vxa_…`)** | `Authorization: Bearer vxa_…` | `/api/v1/ingest/{run,sboms,sbom,event}` for its own bound host only (`403` for any other host) |

Create and revoke `vxr_` tokens in **Settings → API tokens**. Tokens are stored as SHA-256 hashes and shown once at creation.

### Rate limiting & errors

- Repeated bad tokens from one IP trigger `429 Too Many Requests` with a `Retry-After` header. Valid `vxr_` tokens and valid `vxa_` host credentials continue to pass behind shared NAT while bad tokens from that IP are throttled.
- All JSON error responses use the shape:

```json
{ "error": "human-readable message" }
```

### Common pagination & sorting parameters

List endpoints accept:

| Parameter | Default | Description |
|---|---|---|
| `page` | `1` | 1-based page number |
| `size` | `25` | Page size |
| `sort` | *(endpoint default)* | Whitelisted sort column |
| `order` | *(endpoint default)* | `asc` or `desc` |

### Shared finding filter parameters

The vulnerability, finding, and CSV export endpoints accept these query parameters:

`q`, `severity` (comma-separated or repeated), `fix` (comma-separated), `host_id`, `target_id`, `vuln_id`, `location`, `group` (repeated for multiple), `pkg_type` (comma-separated), `pkg_name`, `pkg_version`, `new_days` (`0`–`365`), `kev` (`true`), `status`.

---

## Health endpoint (unauthenticated)

| Method | Path | Response |
|---|---|---|
| `GET` | `/healthz` | `200 {"status":"ok"}` when SQLite is reachable; `503 {"error":"database unavailable"}` otherwise. Intentionally omits version info. |

---

## Read-only dashboard endpoints

Accessible with either an **admin session** or a **read-only API token (`Authorization: Bearer vxr_…`)**.

### Overview & trends

| Method | Path | Query parameters | Description |
|---|---|---|---|
| `GET` | `/api/v1/summary` | — | Fleet-wide severity counts, KEV count, fixable count, host/target totals, and EOL summary (supports `ETag` / `If-None-Match` → `304`) |
| `GET` | `/api/v1/patch` | `host_id`, `q` | Server-computed remediation plan (`fixes`, `blocks`, `summary` with a `by_group` breakdown, `kev_totals`, and `waiting_vulns` when scoped to `host_id`). A block's `reason` is `eol`, `image`, `unchecked`, `inexact`, `owned`, `unavailable`, `vendor`, `waiting`, `wontfix` or `unknown`; `unchecked` blocks carry `image_status` unless the image's references differ in status, `image` blocks carry `newer_tag` when a newer image was scanned and does not help, and `vendor` blocks name the publisher in `origin`. A fix is `unconfirmed` when a host did not confirm that it can install it, or when a newer image was not scanned. For a scanned one, `effect` counts the vulnerabilities `now`, `after` the update and `added` by it; `effect_error` says why a scan failed. Cached by store `data_version` (supports `ETag` / `If-None-Match` → `304`) |
| `GET` | `/api/v1/patch/advisories` | `id`, `stay` (`true`), `image_key` | Deduplicated advisories for a Fix ID, Block ID, or container `image_key` (including `remaining` advisories for images; supports `ETag` / `If-None-Match` → `304`) |
| `GET` | `/api/v1/trends` | `days` (`1`–`365`, default `30`), `host_id`, `group` (repeated for multiple) | One point per day (UTC) with severity counts. Without `host_id` and `group`: the open findings of the whole fleet, with `kev`. With either: computed from the stored scans of those hosts, so accepted findings are included, there is no `kev`, and the history reaches back only as far as [scan history is kept](server-configuration.md) (`400` on invalid `host_id`) |
| `GET` | `/api/v1/eol` | — | Hosts and live scan targets at `eol` or `approaching` (within 90 days), plus dataset `fetched_at`, `refresh_enabled`, and `cycles` |
| `GET` | `/api/v1/groups` | — | Distinct host groups with summary counts |

### Vulnerabilities, findings & triage

| Method | Path | Query parameters | Description |
|---|---|---|---|
| `GET` | `/api/v1/vulnerabilities` | Finding filters + pagination | Aggregated vulnerabilities (one row per CVE/GHSA) |
| `GET` | `/api/v1/vulnerabilities/scopes` | `id` (repeated or comma-separated, up to 200) | Deduplicated affected `hosts` and non-root `targets` across the requested vulnerabilities, for bulk triage scope selection |
| `GET` | `/api/v1/vulnerabilities/{id}` | — | Vulnerability metadata (`CVSS`, `EPSS`, references, CWEs), up to 500 affected instances, complete affected `hosts` / `targets`, `active_count`, `effective_status`, matching triage rules, and remediation `fix_ids` / `stay_fix_ids` / `stuck_count` |
| `GET` | `/api/v1/vulnerabilities/export.csv` | Finding filters | Streams matching findings as `text/csv` (`labwarden-findings.csv`) with spreadsheet formula neutralization |
| `GET` | `/api/v1/findings` | Finding filters + pagination | Individual finding instances (package on target) |
| `GET` | `/api/v1/findings/facets` | `status` (default `active`) | Generation-cached Findings filter rail counts: active smart queues (`needs`, `kev`, `fresh_7d`, `fixable`, `no_fix`) and status-scoped distinct-vulnerability facets (`severity`, `fix_state`, `pkg_type`, `group`; supports `ETag` / `If-None-Match` → `304`) |
| `GET` | `/api/v1/findings/by-package` | Finding filters + pagination | Findings grouped by remediation package and fixed version |
| `GET` | `/api/v1/findings/by-host` | Finding filters + pagination | Findings aggregated per host |
| `GET` | `/api/v1/findings/by-location` | Finding filters + pagination | Findings grouped by package installation path on a target |
| `GET` | `/api/v1/triage` | `q`, `status`, `scope`, `expired` (`true`\|`false`\|`soon`), `group`, `host_id`, `vuln_id` + pagination | Active and expired triage rules |

### Package inventory

| Method | Path | Query parameters | Description |
|---|---|---|---|
| `GET` | `/api/v1/packages` | `q`, `name`, `version`, `pkg_type` (comma-separated), `group` (repeated for multiple), `host_id` (comma-separated or repeated), `target_id`, `vulnerable` (`true`) + pagination | Installed packages across live hosts (including zero-CVE packages) plus `index_status` |
| `GET` | `/api/v1/packages/ecosystems` | — | Available `pkg_type` values in the inventory |

### Hosts, images & scans

| Method | Path | Query parameters | Description |
|---|---|---|---|
| `GET` | `/api/v1/hosts` | `q`, `group` (repeated for multiple), `kind`, `status`, `eol` (`eol`\|`approaching`\|`any`) + pagination | Enrolled hosts, health status, severity/fixable/KEV counts (`400` on invalid `eol`) |
| `GET` | `/api/v1/hosts/{id}` | — | Host details and its targets |
| `GET` | `/api/v1/images` | `q`, `host` (host ID), `registry`, `status` (`local`\|`pinned`\|`unchecked`\|`current`\|`outdated`\|`not_found`\|`error`), `vulnerable` (`true`), `kev` (`true`), `severity` + pagination | Running container images across hosts with upstream update status |
| `GET` | `/api/v1/images/registries` | — | Registries observed across running images |
| `GET` | `/api/v1/images/hosts` | — | Hosts reporting running container images |
| `GET` | `/api/v1/scans` | `host_id`, `target_id`, `q`, `source` (comma-separated) + pagination | Received scan history |
| `GET` | `/api/v1/scans/{id}/diff` | — | New and fixed findings introduced by a specific scan |

### Example: query critical KEV findings with a read-only token

```bash
curl -fsS \
  -H "Authorization: Bearer vxr_your_token_here" \
  "https://labwarden.example.lan/api/v1/vulnerabilities?kev=true&severity=Critical,High&size=50"
```

### Example: find every host running a specific package

```bash
curl -fsS \
  -H "Authorization: Bearer vxr_your_token_here" \
  "https://labwarden.example.lan/api/v1/packages?name=openssl&pkg_type=deb"
```

---

## Admin session endpoints (summary)

All mutating operations and sensitive reads require an admin session cookie. Requests that come from another site are refused.

- **Auth:** `POST /api/v1/auth/login`, `POST /api/v1/auth/logout`, `GET /api/v1/auth/me`, `POST /api/v1/auth/logout-all`. Browsers start [single sign-on](../guides/single-sign-on.md) at `GET /api/v1/auth/oidc/start` and come back to `GET /api/v1/auth/oidc/callback`.
- **Triage:** `PUT /api/v1/vulnerabilities/{id}/triage`, `POST /api/v1/triage` (bulk), `DELETE /api/v1/triage/{id}`. A `note` over 2,000 characters is refused with `400`, and so are the `notes` of a host.
- **Hosts & SBOMs:** `PATCH /api/v1/hosts/{id}`, `DELETE /api/v1/hosts/{id}`, `DELETE /api/v1/hosts/{id}/credential`, `GET /api/v1/targets/{id}/sbom`
- **Tokens & credentials:** `GET|POST /api/v1/tokens`, `DELETE /api/v1/tokens/{id}`, `GET /api/v1/agent-credentials`, `GET|POST /api/v1/api-tokens`, `DELETE /api/v1/api-tokens/{id}`
- **Central scans:** `GET|POST /api/v1/central-targets`, `PATCH|DELETE /api/v1/central-targets/{id}`, `POST /api/v1/central-targets/{id}/scan`. `DELETE` also closes the image's findings. The host it is listed under stays; remove it with `DELETE /api/v1/hosts/{id}`. On a host that an agent has reported for as well (possible before v0.5.0), the findings stay until that agent's next complete run.
- **Notification channels:** `GET|POST /api/v1/notify/channels`, `PATCH|DELETE /api/v1/notify/channels/{id}`, `POST /api/v1/notify/channels/{id}/test` (see below)
- **Operations & logs:** `GET /api/v1/events`, `GET /api/v1/system` (includes monotonic `data_version`), `POST /api/v1/images/check`, `POST /api/v1/db/update`, `POST /api/v1/rematch`, `POST /api/v1/notify/test`

### Notification channels

`GET` lists the webhook from `.env` first (`id` 0, `read_only`), then the stored [channels](../guides/alerts-and-digests.md#more-channels). `POST` needs `name` and `url`; `PATCH` changes only the fields you send.

| Field | Default | Values |
|---|---|---|
| `name` | *(required)* | 1–64 characters, unique |
| `url` | *(required)* | `http` or `https`. Write-only: answers contain `target` (scheme and host) and `has_secret` instead |
| `enabled` | `true` | |
| `format` | `json` | `json`, `ntfy` |
| `min_severity` | `Critical` | `Critical`, `High`, `Medium`, `Low` |
| `kev` | `true` | Also alert on known-exploited findings below `min_severity` |
| `fixable_only` | `false` | |
| `groups` | `[]` (all) | Host groups |
| `events` | `["scan","rematch"]` | `scan`, `rematch`, `op`, `digest` |

An `error` in the answer says why a channel cannot send, for example because `notify.key` is missing. A failed test answers `502` with the reason. While sign-in is off (`LABWARDEN_AUTH_DISABLED=true`), everything but `GET` answers `403`.

JSON and CSV responses under `/api/v1` support `Accept-Encoding: gzip` compression.
