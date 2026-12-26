# Image Update Tracking

The **Images** page tracks every running Docker container's image across your fleet, grouped by repository, tag, and digest, with its build date, open vulnerability and KEV counts, and the containers that run it. It also shows how old the running build is and how long an update has been waiting.

## What LabWarden checks

Docker agents report the running containers of their host: name, image reference, image ID, digests and build date. The server then checks each eligible image in its registry:

1. **Newer build on the same tag:** Sends a lightweight `HEAD` request to compare the registry's current digest for the running tag against the running image's digest. Docker Hub does not count `HEAD` requests against pull rate limits.
2. **Newer version tag:** Fetches the repository's tag list once to detect newer semantic versions both within the same major release and across major releases.

### Image statuses

| Status | Meaning |
|---|---|
| `current` | Running digest matches upstream and no newer version tag was detected |
| `outdated` | Upstream tag points to a newer build or a newer version tag is available |
| `pinned` | Container is pinned by explicit `@sha256:…` digest |
| `local` | Image has no registry digest (for example, built locally on the classic image store) |
| `unchecked` | Registry checks are off, not yet run, or the registry is not on the allowlist |
| `not_found` | Tag or repository was not found upstream (e.g. removed or private without credentials) |
| `error` | Upstream check failed (network error, rate limit, auth failure) |

### What this means on the Patch page

A fixed package inside an image needs a newer image. The status decides what the **Patch** page says:

- `outdated` or `local`: listed under **Can be fixed now**, as an image update or a rebuild.
- `current`: **Waiting for a newer image**. The check ran, and no newer image exists.
- `pinned`, `unchecked`, `not_found` or `error`: **Newer image not checked**. A newer image may exist, but LabWarden does not know. The page names the reason and what to do about it.

## Scheduling and rate-limit etiquette

- New images reported by an agent are queued for checking within minutes.
- Existing images are re-checked every `LABWARDEN_IMAGE_CHECK_INTERVAL` (default `24h`, minimum `1h`).
- **One request at a time**, with a 20-second timeout each.
- **Graceful backoff:** Receiving HTTP `429` stops checking that repository until the next scheduled round.
- After a restart, only repositories that are due are checked.
- Clicking **Images → Check registries** queues an immediate sweep of all eligible repositories.

## Registry allowlist

Image names are reported by agents, so LabWarden only contacts allowed registries. This prevents a compromised host from making the server call arbitrary addresses on your network. The rule applies to every request, including redirects and token endpoints:

- Default public registries: `docker.io`, `ghcr.io`, `quay.io`, `lscr.io`, `gcr.io`, `registry.k8s.io`, `mcr.microsoft.com`, `public.ecr.aws`.
- Additional registries you list in `LABWARDEN_IMAGE_REGISTRIES` or provide credentials for via `DOCKER_CONFIG` / `SYFT_REGISTRY_AUTH_*`.
- Any redirect to a host outside the allowlist is refused. Set `LABWARDEN_IMAGE_CHECK=false` to disable all registry calls completely.
