# Server Configuration

All server settings are optional environment variables. Put them in a private `.env` file (`chmod 600 .env`) next to `docker-compose.yml` and apply changes with `docker compose up -d`. See [`.env.example`](https://github.com/coronas2k/labwarden/blob/main/.env.example) for a ready-to-copy template.

## Authentication & sessions

| Variable | Default | Description |
|---|---|---|
| `LABWARDEN_ADMIN_PASSWORD` | *(generated)* | Admin password for the web UI, at least 12 characters (any password containing `change-me` or `changeme`, case-insensitive, is rejected). If unset, LabWarden generates a random password on first start and writes it to `$LABWARDEN_DATA/admin-password` (mode `0600`, never logged). Setting this variable deletes the generated file. Changing it ends the sessions opened with the password; **Sign out everywhere** ends all of them. Sessions also end after 24 hours without use, after 7 days in any case, or with **Sign out everywhere** under **Settings → Scanner and system**. |
| `LABWARDEN_AUTH_DISABLED` | `false` | `true` lets anyone in without signing in (use only on a trusted private network; logs a warning every hour). Cannot be combined with `LABWARDEN_ADMIN_PASSWORD`. |
| `LABWARDEN_OIDC_ISSUER` | *(unset)* | Address of an OpenID Connect provider, exactly as it names itself. Turns on [single sign-on](../guides/single-sign-on.md); needs `LABWARDEN_OIDC_CLIENT_ID` and `LABWARDEN_PUBLIC_URL`. Cannot be combined with `LABWARDEN_AUTH_DISABLED`. |
| `LABWARDEN_OIDC_CLIENT_ID`, `LABWARDEN_OIDC_CLIENT_SECRET` | *(unset)* | The client registered at the provider, with the redirect URL `<LABWARDEN_PUBLIC_URL>/api/v1/auth/oidc/callback`. Leave the secret out for a public client. |
| `LABWARDEN_OIDC_SCOPES` | `openid profile email` | Scopes to ask for, separated by spaces. Many providers need `groups` added to send groups. |
| `LABWARDEN_OIDC_ALLOWED_EMAILS`, `LABWARDEN_OIDC_ALLOWED_GROUPS`, `LABWARDEN_OIDC_ALLOWED_SUBJECTS` | *(unset)* | Comma-separated lists of who may sign in; one match in any list is enough. With all three empty nobody can, unless `LABWARDEN_OIDC_ALLOW_ANY_USER` is on. Email addresses must be confirmed by the provider (`email_verified`). |
| `LABWARDEN_OIDC_ALLOW_ANY_USER` | `false` | `true` lets in everyone the provider signs in for this client, as an admin. [Limit who may use the client](../guides/single-sign-on.md#let-the-provider-decide) at the provider first. Cannot be combined with the lists above. |
| `LABWARDEN_OIDC_DISABLE_PASSWORD` | `false` | `true` turns the admin password off, so single sign-on is the only way in. Remove it to use the password again. |
| `LABWARDEN_INGEST_TOKEN` | *(unset)* | Optional bootstrap enrollment token (at least 16 characters, never expires; use only letters, digits, `_` and `-`, or agents reject it). Imported once on startup; revoking it in **Settings** persists across restarts. Short-lived tokens created in the UI are safer. |
| `LABWARDEN_COOKIE_SECURE` | `false` | `true` marks the session cookie `Secure` with the `__Host-` prefix. Enabled automatically for direct TLS, trusted proxy `X-Forwarded-Proto: https`, or matching an `https://` `LABWARDEN_PUBLIC_URL`. Leave off if you ever open the UI over plain HTTP: the browser drops a `Secure` cookie there, so sign-in fails. |

## Networking, TLS & reverse proxies

| Variable | Default | Description |
|---|---|---|
| `LABWARDEN_PORT` | `8080` | Compose host port binding (`8080` or `127.0.0.1:8080` behind a reverse proxy). |
| `LABWARDEN_ADDR` | `:8080` | Server listen address (`host:port`, e.g. `127.0.0.1:9000`, `[::1]:8080`). The container health check probes this same port on `127.0.0.1` when the host is empty, `0.0.0.0`, or `::`. |
| `LABWARDEN_PUBLIC_URL` | *(unset)* | External URL used to reach the dashboard (e.g. `https://labwarden.example.lan`). Used for links in alert messages, for single sign-on, and to accept requests from this origin when a reverse proxy rewrites the `Host` header. Without it, the proxy must pass `Host` through unchanged. |
| `LABWARDEN_TRUSTED_PROXIES` | *(unset)* | Comma-separated IP addresses or CIDRs of reverse proxies allowed to supply `X-Forwarded-For` and `X-Forwarded-Proto` (e.g. `172.30.0.10`). List only the proxy's fixed address, never a whole Docker subnet: it includes Docker's gateway, which direct connections to a published port come from. Without this setting, login lockouts behind a proxy apply to the proxy as a whole. |
| `LABWARDEN_TLS_CERT`, `LABWARDEN_TLS_KEY` | *(unset)* | Paths to a PEM certificate chain and private key inside the container to serve HTTPS directly (TLS 1.2+). Renewed files reload within one minute or immediately on `SIGHUP`. Set both or neither. |

## Storage, queue & scanning

| Variable | Default | Description |
|---|---|---|
| `LABWARDEN_DATA` | `./data` (`/data` in Docker) | Directory for SQLite databases (`labwarden.db`, `queue.db`), stored SBOMs, session key, notification key (`notify.key`), generated admin password, and Grype DB. |
| `LABWARDEN_GRYPE_BIN` | `grype` | Path or binary name for the Grype executable used for vulnerability matching. |
| `LABWARDEN_SYFT_BIN` | `syft` | Path or binary name for the Syft executable used for central registry scans. |
| `LABWARDEN_MAX_REPORT_MB` | `256` | Maximum SBOM upload size in MiB (up to `1048576`); gzipped uploads may decompress to at most 4× this limit. An invalid or out-of-range value logs a warning and uses the default. |
| `LABWARDEN_SCAN_WORKERS` | `2` | Concurrent Grype matching workers (~115 MB RAM each). An invalid or non-positive value logs a warning and uses the default. |
| `LABWARDEN_QUEUE_MAX` | `1000` | Maximum queued scan jobs before new SBOM uploads receive `503` (inventory and maintenance jobs do not count). An invalid or non-positive value logs a warning and uses the default. |
| `LABWARDEN_EVENT_RETENTION` | `50000` | Maximum number of log events retained in SQLite (`0` keeps none). An invalid or negative value logs a warning and uses the default. |
| `LABWARDEN_SCAN_RETENTION_DAYS` | `90` | Days of scan history retained in SQLite (`0` disables pruning). Always keeps at least the latest 2 scans per target so scan diffs and stale hosts stay intact. An invalid or negative value logs a warning and uses the default. |
| `LABWARDEN_SCHEDULER` | `true` | Enables scheduled central registry scans configured in **Settings**. |
| `LABWARDEN_DB_UPDATE_AT` | `03:00` | Daily time (`HH:MM`, in `TZ`) to check for a new Grype DB and re-match all stored SBOMs. On startup, only checked if missing or older than 36 hours. |
| `TZ` | `UTC` | Time zone for `LABWARDEN_DB_UPDATE_AT`, `LABWARDEN_NOTIFY_DIGEST_AT`, and the weekly OS EOL refresh (e.g. `Europe/Amsterdam`). |

## Alerts & digests

| Variable | Default | Description |
|---|---|---|
| `LABWARDEN_NOTIFY_URL` | *(unset: off)* | Webhook destination URL. Never logged or shown in the UI. Redirects are not followed, so use the final URL. |
| `LABWARDEN_NOTIFY_FORMAT` | `json` | `json` (Slack, Discord, Mattermost, Gotify, generic JSON) or `ntfy` (plain text with `ntfy` headers). |
| `LABWARDEN_NOTIFY_MIN_SEVERITY` | `Critical` | Minimum severity for finding alerts: `Critical`, `High`, `Medium`, or `Low`. |
| `LABWARDEN_NOTIFY_KEV` | `true` | Also alert on CISA KEV findings below `LABWARDEN_NOTIFY_MIN_SEVERITY`. |
| `LABWARDEN_NOTIFY_GROUPS` | *(all)* | Comma-separated host groups that finding alerts, host and image alerts, and digests cover. Grype DB update failures alert regardless. |
| `LABWARDEN_NOTIFY_FIXABLE_ONLY` | `false` | `true` alerts only on findings with a released fix. |
| `LABWARDEN_NOTIFY_WINDOW` | `60s` | Coalescing window before flushing queued finding alerts (Go duration, minimum `30s`). |
| `LABWARDEN_NOTIFY_OP` | `false` | `true` enables state-change operational alerts (stale/failing hosts, outdated vulnerable images, repeated Grype DB update failures). |
| `LABWARDEN_NOTIFY_DIGEST` | `off` | Periodic summary schedule: `off`, `daily`, or `weekly` (Mondays). |
| `LABWARDEN_NOTIFY_DIGEST_AT` | `07:30` | Time of day (`HH:MM`, in `TZ`) to send digests. |
| `LABWARDEN_NOTIFY_BLOCK_PRIVATE` | `false` | `true` refuses webhook receivers on private and loopback addresses, for this webhook and stored channels. Link-local (cloud metadata), multicast and unspecified addresses are always refused. |

These variables set one webhook. Further [channels](../guides/alerts-and-digests.md#more-channels) are stored in the database; they share `LABWARDEN_NOTIFY_WINDOW`, `LABWARDEN_NOTIFY_DIGEST_AT` and `LABWARDEN_NOTIFY_BLOCK_PRIVATE`.

## Image checks, registries, OS EOL & metrics

| Variable | Default | Description |
|---|---|---|
| `LABWARDEN_IMAGE_CHECK` | `true` | `false` stops all upstream registry checks for the **Images** page (air-gapped installs). |
| `LABWARDEN_IMAGE_CHECK_INTERVAL` | `24h` | How often each running image is checked upstream (Go duration, minimum `1h`). |
| `LABWARDEN_IMAGE_SCAN_NEWER` | `false` | `true` downloads and scans the newer images that the checks find, so **Patch** shows [what an update really fixes](../concepts/image-updates.md#scan-newer-images-to-see-what-they-fix). Needs `LABWARDEN_IMAGE_CHECK=true`. |
| `LABWARDEN_IMAGE_REGISTRIES` | *(defaults only)* | Extra registry host names allowed beyond the built-in public list (`docker.io`, `ghcr.io`, `quay.io`, `lscr.io`, `gcr.io`, `registry.k8s.io`, `mcr.microsoft.com`, `public.ecr.aws`). Registries with credentials are allowed automatically. |
| `DOCKER_CONFIG` | *(unset)* | Directory containing a Docker `config.json` with inline `auths` for private registries (used by both image checks and central scans). Never shown or logged. |
| `SYFT_REGISTRY_AUTH_AUTHORITY`, `…_USERNAME`, `…_PASSWORD`, `…_TOKEN` | *(unset)* | Single-registry credentials for central scans and image checks (legacy `GRYPE_REGISTRY_AUTH_*` names also work). |
| `LABWARDEN_EOL_CHECK` | `true` | `false` disables weekly refreshes from `endoflife.date` and evaluates OS support offline using the embedded snapshot and cached dates. |
| `LABWARDEN_METRICS` | `off` | `off` (default) disables `GET /metrics` (returns plain-text `404`); `bearer` enables Prometheus exposition behind `Authorization: Bearer`. Any other value is rejected at startup. |
| `LABWARDEN_METRICS_TOKEN` | *(unset)* | Optional dedicated bearer token for `/metrics` (at least 16 characters, must not start with `vxr_`, never logged or shown). Read-only `vxr_` API tokens are also accepted. |
