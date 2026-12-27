# Releasing

LabWarden uses [release-please](https://github.com/googleapis/release-please) and GitHub Actions to cut versioned multi-arch releases with signed SLSA build provenance attestations.

## Branching & conventional commits

Never commit or push directly to `main`. All changes reach `main` via squash-merged pull requests using the PR title with a blank commit body, so the PR title decides the release version and changelog entry (`.github/workflows/pr-title.yml` enforces the format):

| Commit type | Triggers release? | Use when |
|---|---|---|
| `feat:` | Yes (minor pre-1.0) | Users can do or see something new (page, card, setting, API endpoint, agent capability) |
| `fix:` | Yes (patch) | Broken behavior, security fix, shipped dependency update (`fix(deps)`), wrong UI copy |
| `perf:` | Yes (patch) | Same behavior, measurably faster or cheaper |
| `feat!:` / `fix!:` (in PR title) | Yes (minor pre-1.0) | Upgrade requires user action (agent API change, Compose change, re-enrollment, manual migration); branch commit `BREAKING CHANGE:` footers are dropped by blank-body squash unless placed in `BEGIN_COMMIT_OVERRIDE` |
| `docs:`, `test:`, `ci:`, `chore:`, `refactor:` | **No** | No user-facing change to shipped images |

When unsure between `feat` and `fix`, choose `fix`. To fix a merged PR's release note or commit type before the next release cuts, edit that merged PR's body to add a `BEGIN_COMMIT_OVERRIDE` / `END_COMMIT_OVERRIDE` block with the corrected conventional commit line. To override the calculated version on an open release PR, put a `Release-As: X.Y.Z` line inside a merged PR's `BEGIN_COMMIT_OVERRIDE` block (or in the squash commit body at merge time). Because editing a PR body does not push to `main`, dispatch `release-please.yml` (`gh workflow run release-please.yml`) — or wait for the next merge to `main` — so the open release PR updates before you merge it.

## Automated release pipeline

1. **Release PR (`.github/workflows/release-please.yml`):** Every push to `main` updates one open PR (`chore: release X.Y.Z`) with the computed version, `CHANGELOG.md` entry, and updated `AGENT_VERSION` in `agent/labwarden-agent.sh`. That PR must keep the `autorelease: pending` label: release-please tags a merged release PR only when the label is still present. The workflow retries the label if GitHub's write races the new PR, and restores it on a merged release commit whose tag is missing. If `.release-please-manifest.json` names a version with no `vX.Y.Z` tag, release-please runs only on that release commit, or after the merged release PR has `autorelease: pending` again; any other push fails before a new release PR can open. The job also fails if the tag is still missing after release-please. Do not merge a release PR that lacks the label.
2. **Tag & image build (`.github/workflows/release.yml`):** Merging the release PR creates tag `vX.Y.Z` and a draft GitHub Release, then dispatches `release.yml` on the tag:
   - Runs `scripts/test.sh`.
   - Builds and pushes multi-arch (`linux/amd64`, `linux/arm64`) `ghcr.io/coronas2k/labwarden-agent` first, tagged `X.Y.Z`, `X.Y`, and `latest`, with SBOM and signed provenance attestation (`actions/attest`).
   - Builds and pushes `ghcr.io/coronas2k/labwarden` with `AGENT_IMAGE` embedded so the release's UI snippets always reference its own agent tag and index digest.
   - Prepends both `tag@sha256:<index-digest>` references and `gh attestation verify` commands to the GitHub Release notes and publishes the release.
3. **Follow-up pin PR (`pin-pr` job in `release.yml`):** For the newest stable tag, `release.yml` automatically opens `chore: pin vX.Y.Z images by tag and index digest`, updating:
   - `docker-compose.yml` (dashboard image)
   - `README.md`, `docs/setup/agent-docker.md`, and `web/src/lib/agent.ts` (agent image)
   - Review and merge this PR like any other PR.

## Publish images without a release

To run what is on `main` before the next release, publish its images by hand (`.github/workflows/publish-main-image.yml`): **Actions → publish-main-image → Run workflow**, or

```bash
gh workflow run publish-main-image.yml                    # newest commit of main
gh workflow run publish-main-image.yml -f commit=<sha>    # an older commit of main
```

- It pushes `ghcr.io/coronas2k/labwarden:main-<commit>` and `ghcr.io/coronas2k/labwarden-agent:main-<commit>` (first 8 digits of the commit), multi-arch and with signed provenance like a release. The dashboard's agent snippets name that agent image.
- The run's summary page lists both `tag@sha256:<index-digest>` references to copy into a Compose file.
- `latest`, version tags, the changelog, the release PR and the pins do not change.
- It refuses a commit that is not on `main` or whose `ci` run on `main` has not passed.
- Publishing the same commit again moves its tag to the new build, so pin the digest.
- The images are public. They can hold database migrations that an older version cannot read: back up before upgrading, as for a release.

## Manual tag (fallback)

Use this only if release-please is broken. The release workflow builds what the tag holds and does not set the agent version.

1. In a pull request, set `AGENT_VERSION` in `agent/labwarden-agent.sh` to the new version, keeping the `x-release-please-version` comment, and merge it. Otherwise the new dashboard does not flag older agents as outdated.
2. Tag the merged commit on `main`: `git fetch origin main && git tag vX.Y.Z origin/main && git push origin vX.Y.Z`. The release workflow runs, and the release gets GitHub's generated notes.
3. In a second pull request, set `.release-please-manifest.json` and `version.txt` to the new version.

## Tooling pins & Dependabot

- **Pinned by tag and multi-arch index digest:** Dockerfiles, `scripts/go.sh` (must match `Dockerfile`'s Go stage — CI enforces this), `docker-compose.yml`, `docker-compose.dev.yml`, `scripts/docs.sh`, and agent snippets.
- **Not pinned:** Alpine packages. Both images run `apk upgrade` during the build, because the pinned base image can lag behind Alpine's security updates. The release and `main` image workflows build without a layer cache, so they always get the newest packages; a local or CI build can reuse a cached layer.
- **Bumped together by hand:** `GRYPE_VERSION` and `SYFT_VERSION` (along with Syft's pinned SHA-256 checksums in `agent/install.sh`).
- **Weekly Dependabot PRs (`.github/dependabot.yml`):** Grouped updates for GitHub Actions (`ci:`), Docker base images (`fix(deps):`), Docker Compose (`chore:`), Go modules (`fix(deps):`), `web/` npm (`fix(deps):` / `chore:`), and `docs/` npm (`docs:`). Never auto-merged; `testbed/` is excluded by design.
