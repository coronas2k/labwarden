# Security architecture

This page explains how LabWarden protects your dashboard, your hosts and the data that moves between them, and what you need to set up yourself.

To report a vulnerability, see [SECURITY.md](https://github.com/coronas2k/labwarden/blob/main/SECURITY.md). For step-by-step hardening guides, see [Setup & Deployment](./setup/).

## The big picture

LabWarden has three parts, and each one is only trusted as far as it needs to be.

```
  Your browser ──── admin password ────►  Dashboard (server)  ◄──── host credential ──── Agent on each host
                     (session cookie)        • stores results                             • lists packages (Syft)
                                             • matches CVEs (Grype)                       • pushes them to the dashboard
```

- **The dashboard** is the only place that holds vulnerability data and the only place you sign in to.
- **Agents** run on your VMs and Docker hosts. They only *push* package lists to the dashboard. The dashboard never connects to an agent and never sends it commands, so even a compromised dashboard cannot run anything on your hosts.
- **You**, the admin, use a single password to reach the dashboard, or your own [identity provider](guides/single-sign-on.md).

There are four kinds of secret, each with a narrow job:

| Secret | Who holds it | What it can do | What it cannot do |
|---|---|---|---|
| Admin password, or an account you let in through your identity provider | You | Everything in the web UI | — |
| Enrollment token (`vxe_…`) | You, briefly, while installing an agent | Register a *new* host, within its expiry and use limit | Read anything, or report for any host |
| Host credential (`vxa_…`) | One agent, created at enrollment | Report SBOMs, events and run status for **its own host only**, and list the names and SBOM hashes the server holds for that host | Read the rest of the dashboard, or speak for any other host |
| API token (`vxr_…`) | A tool you choose (dashboard, scraper, CLI) | `GET` the read-only dashboard endpoints, within its expiry | Change anything, or read secrets, the event log or system status |

## Signing in to the dashboard

**Signing in is required.** The admin password must have at least 12 characters, and the placeholder `change-me` is rejected. If you don't set `LABWARDEN_ADMIN_PASSWORD`, the server generates a random one on first start. It stores it in the data volume as `admin-password`, readable only by the server (mode 0600), and never writes it to the log. Unlike a password in `.env`, it does not appear in `docker inspect`. Show it with `docker compose exec labwarden cat /data/admin-password`. If you set your own password, the server deletes the generated file. If you really want an open dashboard on a network you fully trust, you have to say so with `LABWARDEN_AUTH_DISABLED=true`, and the server repeats a warning about it every hour.

**Guessing is slowed down.** After 5 wrong passwords from one address, that address is locked out, and the lockout grows by 30 seconds with each further failure. The server also counts failures across *all* addresses. If more than 30 fail within 10 minutes, addresses that have already failed are paused, and the event appears under **Activity → Log**. You can still sign in from an address that hasn't failed. This stops an attacker from spreading guesses over many addresses.

**Single sign-on is closed by default.** With an [identity provider](guides/single-sign-on.md) set up, being able to sign in there is not enough: LabWarden lets in only the email addresses, groups or subjects you list, and nobody while the lists are empty. If you would rather decide at the provider, `LABWARDEN_OIDC_ALLOW_ANY_USER=true` lets in everyone it signs in for LabWarden; the server warns about that at every start. An email address counts only if the provider confirms it. Each login uses the Authorization Code flow with PKCE, works once, within 10 minutes, and only in the browser that started it, and the provider's answer must be signed, meant for LabWarden and match that login. One address can start 60 logins at once and then one every 2 seconds, so a stranger cannot crowd out the logins of others or flood the provider. LabWarden stores no token from the provider and never logs one. The rest of a login is as strong as the provider: use HTTPS for both.

**Your real address is used, not one a client claims.** Requests can carry an `X-Forwarded-For` header that names an address, and anyone can forge it. LabWarden ignores it unless the request comes from a reverse proxy you listed in `LABWARDEN_TRUSTED_PROXIES`, so the lockout can't be dodged by inventing addresses. If a listed proxy sends an entry that is not an IP address, LabWarden uses the proxy's own address and logs a warning naming the proxy, at most once an hour per proxy.

**Sessions live on the server and can be ended.** Signing in creates a session that the server tracks. It ends:
- when you sign out
- after 24 hours without use, and after 7 days in any case
- for every session at once when you click **Sign out everywhere** under **Settings → Scanner and system**, or change the admin password (sessions opened with it) or who may use single sign-on (sessions opened with that)

**The session cookie is locked down.**
- Page scripts cannot read it.
- Your browser does not send it along with requests that start on other websites.
- Over HTTPS it is marked `Secure` and gets the `__Host-` name prefix, so it never travels over plain http and other sites on your domain cannot overwrite it.

**Other websites cannot act on your behalf.** If you are signed in and visit a malicious page, that page cannot make your browser change anything in LabWarden: requests that come from another site are refused.

**Little is shown before you sign in.** The health check (`/healthz`) only says whether the server is up, and the version number is only shown to signed-in users. That gives an outsider less to go on.

### Read-only API tokens

For tools that should see the dashboard without holding the admin password — a monitoring scraper, a reporting script, a second UI — Settings can issue a **read-only API token** (`vxr_…`). It is sent as `Authorization: Bearer vxr_…` and is deliberately weaker than a session:

- **A fixed list of read endpoints.** It works only on `GET` requests to the dashboard data endpoints (summary, trends, vulnerabilities, findings, hosts, OS end of life, images, packages, groups, scans, triage). Anything that mutates, and the `GET` requests that expose secrets or internals — `/tokens`, `/agent-credentials`, `/api-tokens`, `/events`, `/system`, `/central-targets`, and the raw SBOM download — need a session and refuse a token with 401.
- **Raw SBOMs stay behind the session.** `GET /api/v1/targets/{id}/sbom` returns the stored Syft JSON, i.e. the target's complete package inventory, so only the admin session may pull it; a `vxr_` token gets 401. The file is decompressed as it streams with a bounded size cap (a gzip bomb fails instead of filling memory, and the body is never buffered whole), and the download's filename is built from sanitized host and target names — quotes, newlines and `..` are stripped — so a hostile agent-controlled name cannot break the `Content-Disposition` header.
- **Stored hashed, scoped, revocable.** Like the other secrets, only a SHA-256 hash is kept, and the token is shown once. Each token can have an expiry and can be revoked in Settings; revocation and expiry are checked on every request.
- **Throttled without punishing NAT.** An address that keeps presenting bad tokens is locked out for a while, logged without filling the event log, and the token itself is never logged. As with agent credentials, the lockout only refuses *bad* tokens: a valid token still gets through, so one misconfigured client cannot lock out the other tools behind the same NAT address or proxy. A token's last-used time and address are updated at most once a minute.

A token is better than handing out the password — it can only read, and revoking it doesn't end your sessions — but it still sees everything on the read endpoints, so give it an expiry and keep it over HTTPS like every other secret.

### The `/metrics` scrape endpoint

With `LABWARDEN_METRICS=bearer` the dashboard exposes a Prometheus text exposition on `GET /metrics` (anything else answers a plain-text `404`, never the web UI). It is built for scrapers, not browsers:

- **Bearer only, never a session.** The endpoint requires an explicit `Authorization: Bearer …` header with either a read-only `vxr_` API token or the dedicated `LABWARDEN_METRICS_TOKEN` (at least 16 characters, and refused at startup if it starts with the reserved `vxr_` prefix). A request holding only a valid admin session cookie is refused with 401 — a cookie is no proof that its holder meant to hand the data to a scraper, and a leaked browser session can never unlock it.
- **Throttled with static-secret lockout.** Bad bearer tokens count against the client's address through the same per-IP limiter as the read endpoints, and the token itself is never logged. Because a static `LABWARDEN_METRICS_TOKEN` may be operator-chosen, a locked-out address is refused with 429 before comparing it (like enrollment tokens), while valid managed `vxr_` tokens still get through behind shared NAT.
- **Low cardinality.** Label values come only from fixed lists (severities, host and image statuses, queue states) plus host *group* names — the one dynamic label, bounded by the fleet itself. No host names, target names, image names or vulnerability IDs ever become labels, so the series count stays flat and the output never carries the detail the dashboard pages show.
- **Nothing extra leaks.** `GET /api/v1/system` reports only whether metrics are on and whether a dedicated token is set; the token value never appears in any response.

**The browser is told to be strict.** Every page is sent with headers that:
- only allow the dashboard's own scripts
- block embedding the dashboard in other sites
- turn off camera, microphone and location access
- keep API answers out of the browser cache
- over HTTPS, tell the browser to always use HTTPS for this dashboard from then on

## Connecting agents

### Enrollment: one token to join, one credential per host

1. In **Settings → Enrollment** you create a token. It expires after 1 hour, 24 hours (the default), 7 days, or never, and can be limited to a number of hosts.
2. The installer gives the token to the agent, and the agent uses it once to *enroll*. The dashboard answers with a new **host credential** bound to that host's name.
3. From then on the agent uses only its credential. The token isn't needed any more, and revoking it doesn't affect hosts that already enrolled.

What this protects against:
- **One host cannot speak for another.** If a credential is used to report as a different host, the dashboard refuses (403) and records a warning. A stolen credential can only feed false data for its own host and list that host's target names and SBOM hashes.
- **A host cannot be enrolled twice.** If someone tries to enroll a name that already has a credential, they get an error until you click **Reset credential** on that host's page.
- **Credentials are stored hashed.** The dashboard keeps only a hash of each token and credential, so a copy of its database does not hand out working secrets.
- **Revocation sticks.** A revoked enrollment token stays revoked after a restart, including the bootstrap token from `LABWARDEN_INGEST_TOKEN`. Deleting a host also revokes its credential.
- **Bad credentials are throttled.** An address that keeps presenting bad credentials or enrollment tokens is locked out for a while, and these failures are logged without filling the event log. The lockout only refuses bad credentials: a valid one still gets through, so one misconfigured agent cannot lock out the other hosts behind the same NAT address or proxy. Enrollment is different: a locked-out address cannot enroll at all until the lockout runs out, because an enrollment token may be your own bootstrap token and easier to guess than a credential.

On the host, the agent keeps its credential in `/var/lib/labwarden/credential`, readable by root only. The credential is tied to the host name, so if you rename the machine, the agent enrolls again instead of reusing it.

### Agents can't change vulnerability data

Agents send only package lists (SBOMs). The dashboard does all vulnerability matching with its own database, so an agent cannot alter the vulnerability details that other hosts see.

A Docker agent also lists its running containers for the Images page: each container's name, image reference, image ID, digests and build date. The dashboard checks each entry (a valid image reference, a `sha256` image ID, at most 1000 per run), and a host's list only replaces that host's own containers.

### The dashboard asks registries about running images

To tell you when a running image is out of date, the dashboard asks container registries about each image: one list of the tags and one short `HEAD` request per running tag, once a day by default. If a tag differs from the running one only by a build number, it also reads the build dates of a few tags. Image names come from agents, so a compromised host could report a made-up image on an internal address and try to make the dashboard call it. To prevent that:
- **Only allowed registries are asked.** The allowlist holds the well-known public registries (Docker Hub, GitHub, Quay, LinuxServer, Google, Kubernetes, Microsoft, Amazon ECR Public), any you add with `LABWARDEN_IMAGE_REGISTRIES`, and those you gave credentials for. Other images stay *Not compared yet* and cause no request at all.
- **Every request is checked, not just the first.** A redirect to a host that is not allowed is refused. The only additions are the fixed download servers of Docker Hub and GitHub, which hold the build dates, and a registry's token server is allowed only because an allowed registry named it.
- **Credentials go only to their own registry.** They come from a read-only Docker `config.json` you mount, or from `SYFT_REGISTRY_AUTH_*` settings. They are never stored in the database, shown in the UI or logged; Settings shows only which registries have them.
- **It backs off.** One request runs at a time, each with a 20-second limit. A rate limit stops the check of that repository until the next round instead of retrying.

`LABWARDEN_IMAGE_CHECK=false` turns this off entirely.

With `LABWARDEN_IMAGE_SCAN_NEWER=true` (off by default) the dashboard also downloads the newer images it finds and lists their packages with Syft, as a central scan does. It never runs them. Only images on the allowlist are looked up, each is downloaded by digest, one at a time, and downloads above 2 GB are refused.

### OS support dates are matched locally

By default the server downloads support dates weekly from `https://endoflife.date/api/v1/products/`. It requests a fixed list of products, regardless of what you run. No agent data, host names or credentials go into those requests. The server refuses redirects and limits each response to 16 MiB and each request to 20 seconds. If a refresh fails, you get a warning under **Activity → Log** and keep the last good dates.

For an air-gapped install, set `LABWARDEN_EOL_CHECK=false`. This stops all connections to endoflife.date, including work queued before a restart. The server uses its embedded snapshot unless a newer date is cached for that release. You can check dataset freshness at `GET /api/v1/eol` with a session or read-only token.

Only VMs get a host OS assessment. Docker agents read `/etc/os-release` inside their own Alpine container, so that value cannot tell you whether the machine is supported. The server checks scan targets separately using Grype's distribution information and leaves unknown releases unclassified.

### Webhook URLs and where alerts may go

A webhook URL often is the secret: whoever has it can post to your chat. The one in `.env` stays there. Those of stored notification channels are protected like this:

- **Write-only.** The API never returns a URL, only its scheme and host. URLs are not logged or put in events, and delivery errors leave them out.
- **Encrypted in the database.** Each URL is encrypted with AES-256-GCM and tied to its channel. The key is a separate file, `notify.key`, in the data volume (mode 0600), made when you add the first channel.
- **What that protects.** A copy of the database alone, such as one made with `labwarden backup`, does not reveal the URLs. It does show channel names, filters and receiver hosts. A full volume backup, or anyone who can read the data volume, has both the database and the key, so encryption does not help there.
- **A lost key is never replaced silently.** If `notify.key` is missing, damaged or the wrong one, the affected channels stay off, new URLs are refused, **Activity → Log** says so, and the rest of the dashboard and the webhook in `.env` keep working.

Because a channel makes the server call an address someone typed in, the destination is checked:

- **Some addresses are always refused:** link-local ones (which serve cloud credentials on many hosts), multicast and unspecified addresses. Receivers on your LAN are allowed; set `LABWARDEN_NOTIFY_BLOCK_PRIVATE=true` to refuse private and loopback addresses too.
- **The check happens when connecting,** on the address the name resolved to, so a DNS name cannot be pointed elsewhere after the check. If you run the server behind an HTTP proxy (`HTTPS_PROXY`), the proxy resolves names, so only addresses written in the URL are checked.
- **Redirects are not followed,** and each request ends after 15 seconds.
- **It needs sign-in.** Read-only API tokens cannot see channels. With `LABWARDEN_AUTH_DISABLED=true` nobody can add, change, test or delete one, because anyone on the network could then send your alerts elsewhere.

### Links are checked

Vulnerability data includes reference links. LabWarden keeps only `http` and `https` links, and the UI only turns those into clickable links, so a crafted entry can't slip a `javascript:` link into the dashboard.

## Installing agents safely

The installer runs as root, so it checks everything it downloads:

1. **Check the installer before running it.** The commands in **Add host** (and **Settings → Enrollment** for updates) download `install.sh` to a file, check it against the SHA-256 shown there, and only then run it. Don't pipe `curl` into `sudo sh`.
2. **Syft is verified.** The installer downloads the exact Syft release LabWarden is pinned to and checks it against SHA-256 checksums built into the installer, for both amd64 and arm64. It runs no remote install script.
3. **The agent script is verified.** The dashboard writes the agent script's checksum into the installer it serves, and the installer refuses a download that doesn't match.
4. **Your settings are validated.** Before writing any configuration, the installer rejects odd values: a URL that isn't http(s), a token with unexpected characters, or a schedule containing extra lines. Values such as a group name with a quote in it are safely quoted.
5. **Unexpected answers stop the download.** If the dashboard answers with a redirect or an error, the installer stops with a clear message instead of saving whatever came back.

> **Note:** over plain http, the checksum shown in the dashboard comes from the same server as the installer. It catches a broken download, but not an attacker on your network who can change both. Use HTTPS (below) for that protection.

## What the agent does on your host

The agent runs as root (it has to read the whole filesystem and, optionally, Docker), so it is written defensively:

- **Secrets stay off the command line.** The token and credential are passed to `curl` through a private file, never as command arguments, so other users on the host can't see them in the process list.
- **It never evaluates host files.** The OS name is parsed from `/etc/os-release` (or, in the Docker agent, from Docker's or Podman's engine information) as text instead of being run as shell code. The settings file `/etc/labwarden/agent.env` is only loaded if root owns it and nobody else can write to it.
- **Its lock is private.** The lock that stops two runs at once lives in `/var/lib/labwarden`, not in the shared `/tmp`.
- **What it prints is cleaned.** Control characters are stripped from what it sends and from what it logs, so a crafted package name or server reply can't mess with your terminal or logs.
- **Unpacked container images are kept harmless.** When it unpacks a container's filesystem to catalogue it, it doesn't keep the original owners or permissions, and clears any setuid or setgid bits.
- **It only talks http(s) and doesn't follow redirects** when it calls the dashboard.
- **The systemd service runs in a sandbox.** On systemd hosts the agent service:
  - cannot gain new privileges
  - sees most of the filesystem as read-only (only `/var/lib/labwarden` is writable)
  - gets a private `/tmp` and `/var/tmp`, removed when the run ends (scan files go to the private `/var/tmp`, on disk)
  - cannot change kernel settings or modules
  - sees no hardware devices, such as disks
  - may only make the system calls an ordinary service needs, none of the privileged ones
  - can only use ordinary network and local sockets
  - runs with a reduced set of root capabilities

  `systemd-analyze security labwarden-agent.service` rates it 2.4 (0 is the tightest, 10 is no protection). What remains is mostly what the job needs: root, to read every file, and the network.

## Encrypting traffic (TLS)

Without TLS, the admin password, enrollment tokens, host credentials and package lists cross your network as plain text. LabWarden warns about this in three places: Settings shows a banner, and the installer and agent print a notice whenever the dashboard is plain http on another machine.

You have two options:

- **Let LabWarden serve HTTPS itself.** Set `LABWARDEN_TLS_CERT` and `LABWARDEN_TLS_KEY`. It uses TLS 1.2 or newer and picks up a renewed certificate within a minute (or at once on `SIGHUP`). If you use your own certificate authority, give agents and the installer its certificate with `LABWARDEN_CA_FILE`. The installer keeps a copy in `/etc/labwarden/ca.pem`.
- **Put it behind an HTTPS reverse proxy.** Set `LABWARDEN_TRUSTED_PROXIES` to the proxy's own address, so login throttling sees real client addresses. List only the proxy itself, not a whole Docker network. Also set `LABWARDEN_PUBLIC_URL` to the `https://` address.

## Docker access

Access to the Docker socket is effectively root on that host, even when it is mounted read-only. To limit this, a Docker agent can read Docker through a **socket proxy** instead of the socket itself. The Compose snippet in **Add host → Docker Compose** sets this up with `tecnativa/docker-socket-proxy`, allowing only reading containers, images and general engine information (`CONTAINERS=1 IMAGES=1 INFO=1 POST=0`). Engine information includes details such as the host name, kernel version and configured registries; the agent keeps only the name of the operating system. Point the agent at it with `LABWARDEN_DOCKER_URL`.

Podman's root socket is just as powerful. A [rootless Podman](setup/agent-podman.md#security) socket belongs to an ordinary user, who decides what it answers. The Linux agent, which runs as root, treats it as untrusted: it only uses a socket owned by that user, connects with that user's rights so a socket that turns into a link leads nowhere they could not go themselves, limits the time, disk space and memory it takes, and scans images only from an exported file. Any other socket counts as root's only if root owns every directory and link on the way to it. What it finds is labelled with the user's name, so one user can't stand in for another or for root. If you point the agent at a single socket, there is nothing to tell apart and the label is left out.

## The containers themselves

The shipped `docker-compose.yml` runs the dashboard this way. The Docker agent in the Compose snippet from **Add host → Docker Compose** runs the same way:
- with a **read-only root filesystem** (only the data volume and a small `/tmp` are writable)
- with **no Linux capabilities**. The agent keeps one, `DAC_OVERRIDE`, so it can unpack container filesystems.
- with **no-new-privileges**, so nothing inside can gain privileges

The dashboard runs as an unprivileged user (uid 10001).

## Keeping dependencies honest

- **Pinned images.** The dashboard image comes from GitHub's container registry (`ghcr.io/coronas2k/labwarden`), and `docker-compose.yml` pins it by tag *and* by digest. Every other image LabWarden ships or runs (the agent image, base and tool images, and the socket proxy) is pinned the same way, so a tag that is later changed upstream cannot sneak in different code.
- **Current Alpine packages.** The dashboard and agent images install Alpine's newest package updates when they are built, because the base image can lag behind Alpine's security fixes.
- **Signed builds.** From v0.2.1, each release signs a build provenance attestation for the dashboard and agent images, tying each image digest to this repository's release workflow. The release page lists the digests. With the GitHub CLI, `gh attestation verify oci://ghcr.io/coronas2k/labwarden@sha256:<digest> --repo coronas2k/labwarden` confirms an image was built here (the same works for `labwarden-agent`).
- **Pinned tools.** Grype and Syft versions are pinned and updated together on purpose, along with Syft's checksums in the installer.
- **Automatic checks.** `govulncheck` and `npm audit` check the dependencies on every change, and the published images are scanned weekly. Fixable findings are listed in the repository's Security tab.

## Your checklist

1. Use a strong admin password: keep the generated one, or set your own long random `LABWARDEN_ADMIN_PASSWORD`. With [single sign-on](guides/single-sign-on.md), let in only people who may change everything, and require a second factor at the provider.
2. Serve the dashboard over HTTPS, either directly or through a reverse proxy with `LABWARDEN_TRUSTED_PROXIES` and `LABWARDEN_PUBLIC_URL` set.
3. Give enrollment tokens a short expiry and a host limit, and revoke them when you're done.
4. Give read-only API tokens (`vxr_…`) an expiry, keep them over HTTPS, and revoke unused ones in Settings.
5. Install agents with the download, check, run snippet from Settings.
6. Use the socket proxy for Docker agents.
7. Give registry credentials read access only.
8. If a host is compromised or retired, delete it or click **Reset credential**, and revoke the token that enrolled it.
9. Look at **Activity → Log** now and then for refused logins and rejected agent requests.

## Known limitations

LabWarden is built for a home lab or a small trusted network.

## Upgrading from an earlier version

Some earlier upgrades require action. See [Notes for older versions](guides/backups-and-upgrades.md#notes-for-older-versions).
