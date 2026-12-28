# Air-Gapped & Restricted Networks

After installation, **agents need no internet access**; only the server contacts external services. You can turn off each optional connection separately.

## Outbound network traffic overview

| Feature | Destination | Disable flag | Impact when disabled |
|---|---|---|---|
| **Grype DB updates** | Anchore vulnerability DB CDN | *(required for matching)* | Server must have a pre-populated `/data/grype-db` volume |
| **Image update checks** | Container registries (allowlisted) | `LABWARDEN_IMAGE_CHECK=false` | Images stay `Not compared yet`; zero registry requests |
| **Scans of newer images** | Same registries (downloads whole images) | Off unless `LABWARDEN_IMAGE_SCAN_NEWER=true` | Image updates say `effect not checked` |
| **OS EOL refreshes** | `https://endoflife.date/api/v1/products/` | `LABWARDEN_EOL_CHECK=false` | Uses the embedded snapshot (or previously cached dates) offline |
| **Central registry scans** | Configured registries | `LABWARDEN_SCHEDULER=false` | Disables scheduled central registry scans |
| **Webhook alerts** | `LABWARDEN_NOTIFY_URL` | Leave unset, and store no notification channels | No outbound alert calls |
| **Single sign-on** | `LABWARDEN_OIDC_ISSUER` | Leave unset | Sign-in with the password only |

## Recommended `.env` for restricted servers

```bash
LABWARDEN_IMAGE_CHECK=false
LABWARDEN_EOL_CHECK=false
LABWARDEN_SCHEDULER=false
```

Apply with `docker compose up -d`.

## Agents on offline hosts

- **Docker host agent:** Pull `ghcr.io/coronas2k/labwarden-agent:<tag>@sha256:<digest>` and `tecnativa/docker-socket-proxy` into your internal registry (or transfer with `docker save` / `docker load`). Once running, the agent communicates only with your LabWarden server over LAN/VPN.
- **Linux host agent:** `install.sh` normally downloads the pinned Syft tarball from GitHub once and checks its SHA-256 sum. On a host with no internet access, copy the matching Syft binary to `/usr/local/bin/syft` ahead of time or mirror the release asset internally.
- **Private CA:** Pass `LABWARDEN_CA_FILE` to both the Linux installer and Docker agents so TLS verification stays enforced without public CAs. Never bypass certificate checks with `curl -k`.

## Internal container registries only

If your server cannot reach public registries (`docker.io`, `ghcr.io`) but *can* reach a local registry on your LAN:

1. Keep `LABWARDEN_IMAGE_CHECK=true`.
2. Add your internal registry via `LABWARDEN_IMAGE_REGISTRIES=registry.lan:5000` (or provide credentials as described in [Private Registries](private-registries.md)).
3. Any running image from an unreachable or unlisted registry is either skipped or backs off without blocking scans.
