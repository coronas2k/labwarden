# CLAUDE.md

LabWarden: a homelab vulnerability aggregation dashboard. Agents on VMs and Docker hosts run Syft and push SBOMs to a central Go server, which matches them with Grype on a job queue, stores the results in SQLite and serves a React (Tailwind CSS v4 + shadcn/ui) dashboard. The Grype DB lives on the server only; a new one each night re-matches every stored SBOM. The server can also scan images centrally.

Generic rules live in `~/.claude/CLAUDE.md`. This file adds the project rules.
`AGENTS.md` holds the same project rules for other coding agents. Change both files together.

## Rules

1. **Code runs in Docker only.** Never run go, node or the app directly on the host. Use `scripts/go.sh`, `scripts/npm.sh`, `scripts/docs.sh`, `docker compose`.
2. **Never commit or push to `main`.** All work happens on a branch and reaches `main` only through a merged pull request. Use small conventional commits, each one building and passing `scripts/test.sh`.
3. **Never force-push**, on any branch. Never rewrite pushed history; update a branch by merging `main` into it.
4. No secrets in git. Tokens and passwords live in the gitignored `.env` (for development, generate it with `scripts/dev-env.sh`). Enrollment tokens, host credentials and read-only API tokens are stored hashed.
5. `testbed/` contains **deliberately vulnerable** packages. Never reuse its pins or images outside the testbed.
6. Pin tool versions (`GRYPE_VERSION` in the root `Dockerfile`, `SYFT_VERSION` in both Dockerfiles and `agent/install.sh`, each with its image digest `ARG`, together with the Syft release SHA-256 sums pinned in `install.sh`, River in `go.mod`, govulncheck in `scripts/test.sh`). Shipped images (Dockerfiles, the Go toolchain image in `scripts/go.sh`, which must match the Dockerfile's server stage, the Node image in `scripts/docs.sh`, which must match the Dockerfile's web stage, `docker-compose.yml`, `docker-compose.dev.yml`, the agent snippets in `web/src/lib/agent.ts`) are pinned by tag and multi-arch index digest (`docker buildx imagetools inspect`); update both together. Bump Grype and Syft together, deliberately. Our own images (`ghcr.io/coronas2k/labwarden`, `ghcr.io/coronas2k/labwarden-agent`) are published by `.github/workflows/release.yml`; the release embeds its own agent image in the dashboard's agent snippets (build arg `AGENT_IMAGE`), signs a build provenance attestation for both indexes and publishes the GitHub Release, whose notes list both tag@index digests. Releases come from release-please (`.github/workflows/release-please.yml`, `release-please-config.json`, `.release-please-manifest.json`): merging its release PR tags `vX.Y.Z`, sets `AGENT_VERSION` in the agent script, and dispatches `release.yml` on the tag. Do not merge a release PR that lacks `autorelease: pending`; without that label the merge does not tag. Do not tag by hand unless release-please is broken, and then follow `docs/development/releasing.md`. `release.yml` then opens the follow-up pin PR itself (tag and index digest in `docker-compose.yml` for the dashboard, and in `docs/setup/agent-docker.md`, `README.md` and the fallback in `web/src/lib/agent.ts` for the agent); review and merge it. Conventional commit types decide the version (bar below). Dependabot (`.github/dependabot.yml`) opens weekly PRs for actions, base images, Compose, Go modules, and web and docs npm (shipped dependencies as `fix(deps)`, so they start a release); it never touches `testbed/`, Grype/Syft, our own images, the snippets or Node majors (LTS bumps of `node` and `@types/node` are by hand), and CI fails a Go or Node image bump until `scripts/go.sh` and `scripts/docs.sh` match the Dockerfile.
   Commit types: pick each one by what someone running the images notices. PRs are squash-merged using the PR title (blank body), so the PR title sets the commit type on `main` (checked by `.github/workflows/pr-title.yml`); keep branch commits conventional too.
   - `feat`: something they can now do or see that they could not before (a new page or card, setting, API endpoint, agent ability). Test: would it appear under "New" in release notes? Starts a release.
   - `fix`: something wrong or broken now works as intended (bug, security fix, shipped dependency update, wrong UI text). Starts a release.
   - `perf`: same behaviour, cheaper or faster. Starts a release.
   - `feat!` / `fix!` in the PR title (blank-body squash drops branch commit footers; add a `BREAKING CHANGE:` footer inside `BEGIN_COMMIT_OVERRIDE` in the PR body if an extended note is needed): they must act when they upgrade (agent API change, Compose change, re-enrollment, a manual migration).
   - `refactor`, `test`, `docs`, `ci`, `chore`: nothing changes for them. No release.
   - When unsure between `feat` and `fix`, use `fix`. A wrong commit type or changelog entry on a merged PR can be fixed by adding a `BEGIN_COMMIT_OVERRIDE` / `END_COMMIT_OVERRIDE` block to that PR's body; a wrong version on an open release PR is corrected by putting a `Release-As: X.Y.Z` line inside a merged PR's `BEGIN_COMMIT_OVERRIDE` block (or in the squash commit body at merge time). After editing a merged PR's body, dispatch `release-please.yml` (`gh workflow run release-please.yml`) or wait for the next merge to `main` so the open release PR updates before you merge it.
7. Library APIs (Tailwind CSS v4, Radix UI, TanStack Query, chi, modernc sqlite, River, go-containerregistry) change often: check current docs with ctx7 before writing against them.
8. Brand: the logo and palette live in `docs/brand/` (read `GUIDELINES.md` first; its section 8 holds the product UI rules). Use the semantic tokens in `web/src/index.css` (`background`, `muted`, `code`, `critical`, `signal`), keep Signal orange for the logo light and the KEV marker only, and never retype the wordmark in a font: use the `brand.tsx` components. URL-backed sheets use `useSheet.ts` (`?sheet=`); destructive confirms stay alert dialogs. Workspace panes stay flat (no pane shadows); floating surfaces use `shadow-float`. Check a UI change in light and dark with `scripts/screenshots.sh`.

## Layout

| Part | Where |
|---|---|
| Go server entrypoint | `server/cmd/labwarden` |
| Grype JSON parser (fixtures in `testdata/`) | `server/internal/grype` |
| SQLite store, schema, queries | `server/internal/store` |
| HTTP API (`/api/v1`), auth (password, and OIDC in `oidc.go`), ingest | `server/internal/api` |
| Scanner (runs the grype binary) and the single Grype DB | `server/internal/scanner` |
| Image references (parsed with `distribution/reference`), the upstream checker (go-containerregistry: tag list and `HEAD`, build dates when only a suffix number differs, a registry allowlist enforced in its transport, credentials from `DOCKER_CONFIG` inline auths and `SYFT_REGISTRY_AUTH_*`) and newer-tag picking for the Images page | `server/internal/registry` |
| Job queue (River on `queue.db`): SBOM matching, package indexing, central scans, re-matches, DB update, image update checks (`registry` queue, one worker), weekly EOL refresh, alert flush, operational checks, digests and unused-SBOM cleanup, optional scans of newer images (`image_effect.go`; compared in `store/image_effects.go`) | `server/internal/jobs` |
| Stored SBOM files (content-addressed, gzipped, bounded streaming export) | `server/internal/sboms` |
| Streaming Syft JSON package parser for fleet-wide package inventory | `server/internal/packages` |
| Ecosystem version comparison and upgrade target resolution for server-side Patch aggregation | `server/internal/version` |
| Prometheus text exposition (0.0.4) renderer for `/metrics` | `server/internal/metrics` |
| OS and distro EOL normalization, embedded `endoflife.date` snapshot (`data/endoflife.json`), weekly fetcher (`scripts/gen-eol.sh` refreshes the snapshot) | `server/internal/eol` |
| Coalesced finding alerts, operational alerts and daily/weekly digests; stored channels (URLs encrypted with `notify.key` in the data directory) and the webhook destination policy | `server/internal/notify` |
| React UI (Vite, Tailwind CSS v4, shadcn/ui, TanStack Query), embedded into the binary | `web/` |
| Agent script, installer, Docker agent image | `agent/` |
| Proving ground (vulnerable "VM", docker agent, Podman host with root and rootless containers) | `testbed/` |
| End-user Compose file: published dashboard image, hardening | `docker-compose.yml` |
| Development override: source build and testbed, loaded through `COMPOSE_FILE` | `docker-compose.dev.yml` |
| Security model, how to report a vulnerability | `README.md` (Security model), `docs/security-architecture.md` (for users), `SECURITY.md` |
| Weekly Grype scan of the published images (pinned Grype from the Dockerfile) into the Security tab | `.github/workflows/image-scan.yml` |
| Weekly and manual full-stack E2E workflow (`scripts/e2e.sh`) | `.github/workflows/e2e.yml` |
| Setup guides for users (Compose, agents, Caddy, nginx) | `docs/setup/` |
| Other user docs: tutorial and architecture, task guides, concepts, reference | `docs/getting-started/`, `docs/guides/`, `docs/concepts/`, `docs/reference/` |
| Developer docs (local setup, testing, releasing; not on the published site) | `docs/development/` |
| Documentation site (VitePress, published to GitHub Pages by `.github/workflows/docs.yml`) | `docs/`, `scripts/docs.sh` |
| Logo masters, guidelines, generator scripts (dashboard copies in `web/public/` and `web/src/assets/brand/`) | `docs/brand/` |
| Release: release PRs and tags (release-please), then multi-arch (amd64 + arm64) images to GHCR, release notes and the pin PR | `.github/workflows/release-please.yml`, `release-please-config.json`, `.github/workflows/release.yml` |
| Images of a `main` commit without a release (run by hand, tag `main-<commit>`) | `.github/workflows/publish-main-image.yml` |
| Weekly dependency-update PRs (reviewed, never auto-merged) | `.github/dependabot.yml` |
| CI: the `scripts/test.sh` sections, Compose and toolchain pin checks, image builds; conventional PR-title check | `.github/workflows/ci.yml`, `.github/workflows/pr-title.yml` |

## Build and test

```bash
scripts/test.sh          # every section (go, web, vuln, shell), all in containers
scripts/test.sh go web    # only these sections; go: vet + test; web: lint, test, typecheck + build; vuln: govulncheck + npm audit; shell: shellcheck + agent self-test; CI runs each as a parallel job (LABWARDEN_COVERAGE=1 reports and enforces floors)
scripts/e2e.sh           # full stack + testbed, asserts known CVEs arrive in the dashboard
scripts/screenshots.sh   # every page, light and dark, three widths, into screenshots/ (gitignored)
scripts/docs.sh run build  # build the docs site and check page links, not anchors, in a container (first: scripts/docs.sh ci)
scripts/dev-env.sh       # .env with dev secrets and COMPOSE_FILE=docker-compose.yml:docker-compose.dev.yml
docker compose up -d --build   # after dev-env.sh: dashboard built from source on http://localhost:8080
```

## Contracts

- The agent script talks to the server only through `/api/v1/ingest/*`; installing also downloads `/install.sh` and `/agent/labwarden-agent.sh`. `POST /ingest/enroll` trades an enrollment token for a host credential; every other ingest call sends `Authorization: Bearer <credential>` and may only speak for that host. Changing these endpoints or their query parameters means updating `agent/labwarden-agent.sh` and `docs/reference/ingest-protocol.md` in the same commit.
- Schema changes are additive migrations appended in `server/internal/store/migrations.go`; never edit an applied migration.
- **What the server holds is not lost by accident.** Notes, decisions, the age of findings and the hosts themselves cannot be scanned again. `TestLifecycleInAnyOrder` (`server/internal/jobs/lifecycle_test.go`) checks these rules with random steps: add a step for every new way to add, remove, replace or expire data.
  - Only an explicit deletion of a host removes it. Removing something else (a registry image, a credential, a token) never does.
  - Missing from one run is not deleted. Retire a target, and let findings expire later (`PruneRetiredFindings`).
  - A job that ran for a while checks inside its write transaction that its result is still current (`IngestMeta.HostSince`, `Outdated`, `CentralID`, `ExpectedSBOMSHA`). Order uploads by job ID, not by clocks, and do not take a row ID for an identity after a deletion: SQLite uses it again.
  - Skip work as "already there" only when the server confirms that it holds a usable result.
  - Refuse input that is too long or invalid. Never cut or change what a person typed without a word.
- **Documentation changes with the code, in the same commit.** Before committing a change to code, configuration, scripts or workflows, search the documentation for what you changed (variables, endpoints, commands, UI labels, defaults, limits, versions) and fix every statement it makes stale: `rg -n '<term>' README.md SECURITY.md CLAUDE.md AGENTS.md .env.example docs`. Document anything new that users can see or do. `CHANGELOG.md` is generated: never edit it.
  - `README.md` and the published `docs/` pages are for end users; developer detail goes in `docs/development/`. Add a new published page to the sidebar in `docs/.vitepress/config.ts`.
  - Run `scripts/docs.sh run build` after changing `docs/`.
  - Dependabot does not update image pins written in the docs (socket proxy in `docs/setup/agent-docker.md`, Caddy and nginx in the reverse proxy guides, Alpine in `docs/guides/backups-and-upgrades.md`). Keep the socket proxy pin the same as in `web/src/lib/agent.ts`.
  - Keep what other files depend on: the agent image line in `README.md` and `docs/setup/agent-docker.md` (the release pin job fails without it), the `#private-registries` anchor in `docs/setup/server-docker-compose.md` (linked from Settings) and the README "Security model" heading (named by `agent/install.sh` and `SECURITY.md`).
