# Image Update Tracking

The **Images** page tracks every running Docker container's image across your fleet, grouped by repository, tag, and digest, with its build date, open vulnerability and KEV counts, and the containers that run it. It also shows how old the running build is and how long an update has been waiting.

## What LabWarden checks

Docker agents report the running containers of their host: name, image reference, image ID, digests and build date. The server then checks each eligible image in its registry:

1. **Newer build on the same tag:** Sends a lightweight `HEAD` request to compare the registry's current digest for the running tag against the running image's digest. Docker Hub does not count `HEAD` requests against pull rate limits. An image pinned as `name:tag@sha256:…` is compared too. When its digest is not the tag's, LabWarden also reads which platform builds the tag holds, because a pin to one of those is up to date. This read counts as a pull.
2. **Newer version tag:** Fetches the repository's tag list once to detect newer semantic versions both within the same major release and across major releases.
3. **Build date, when the version is the same:** Tags such as `4.0.20-ls4` and `4.0.20-ls329` differ only in a build counter, and some projects start that counter again. When a tag looks newer only because of such a number, LabWarden reads the build dates of the running tag and of a few of the others. A build more than a day older is not offered. Docker Hub counts these reads as pulls, so LabWarden makes them only in this case.

### Image statuses

| Status | Meaning |
|---|---|
| `current` | Running digest matches upstream and no newer version tag was detected. After a project starts its build counter again, an image from the old count can show this until the next version |
| `outdated` | Upstream tag points to a newer build or a newer version tag is available |
| `pinned` | Container is pinned by `@sha256:…` digest without a tag, so there is nothing to compare it with |
| `local` | Image has no registry digest (for example, built locally on the classic image store) |
| `unchecked` | Registry checks are off, not yet run, the registry is not on the allowlist, or a pinned digest differs from its tag and has not been compared yet |
| `not_found` | Tag or repository was not found upstream (e.g. removed or private without credentials) |
| `error` | Upstream check failed (network error, rate limit, auth failure), a pinned digest could not be compared with its tag, or a tag looks newer but its build date could not confirm it |

### What this means on the Patch page

A fixed package inside an image needs a newer image. The status decides what the **Patch** page says:

- `outdated` or `local`: listed under **Can be fixed now**, as an image update or a rebuild.
- `current`: **Waiting for a newer image**. The check ran, and no newer image exists.
- `pinned`, `unchecked`, `not_found` or `error`: **Newer image not checked**. A newer image may exist, but LabWarden does not know. The page names the reason and what to do about it.

A newer image does not always carry the fix, so by default an image update says **Newer image, effect not checked** and lists what it *may* clear.

## Scan newer images to see what they fix

Set `LABWARDEN_IMAGE_SCAN_NEWER=true` to let the server download each newer image, scan it and compare it with the one you run. It is off by default, because it downloads whole images. It needs `LABWARDEN_IMAGE_CHECK=true`.

The **Patch** page then shows the result, such as *199 now, 13 in 16.16*:

- What the newer image no longer has is listed as **Clears**, also when the distribution never released a fix for the old package.
- What it still has moves to **Waiting for a newer image**.
- An image that is not better is not offered as a fix. LabWarden weighs vulnerabilities by severity and known exploitation, and counts the ones the newer image adds.

How it works:

- Images are compared by vulnerability, not by package. If the newer image has the same vulnerability in any package, it counts as not fixed. Vulnerabilities that you [ignored or marked as false positives](../guides/triage.md) do not count.
- The scans are kept apart: they never change your hosts, findings, trends or alerts.
- One image is scanned at a time, after uploaded reports and central scans. The server keeps the package list, not the image, so a new vulnerability database needs no new download.
- A tag is looked up again every `LABWARDEN_IMAGE_CHECK_INTERVAL`, or as soon as an update check sees that it moved, and the image is downloaded again only if it changed. Each new image counts as pulls against the registry's rate limit.
- An image with a download larger than 2 GB is skipped, and so is one that does not fit on the server's free disk space. The Patch page shows the reason.
- Of a multi-platform image, the server scans the build for its own CPU type, or the amd64 one if there is none. Results for hosts with another CPU type can differ slightly.

Turning the setting off deletes the stored comparisons at the next start.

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
- The fixed download servers of Docker Hub and GitHub (`production.cloudfront.docker.com`, `production.cloudflare.docker.com`, `pkg-containers.githubusercontent.com`), only to read a build date. If a firewall blocks them, such an image shows `error` with the reason.
- Any redirect to another host is refused. Set `LABWARDEN_IMAGE_CHECK=false` to disable all registry calls completely.
