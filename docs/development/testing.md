# Testing & Verification

Every pull request must pass the containerized test suite before merge. All verification scripts execute inside containers so local runs match CI.

## Unit tests & static checks (`scripts/test.sh`)

Run all sections:

```bash
scripts/test.sh
```

Or run specific sections (CI executes each section as a parallel matrix job):

```bash
scripts/test.sh go      # go vet + go test -count=1 ./...
scripts/test.sh web     # oxlint + vitest + tsc + vite build
scripts/test.sh vuln    # pinned govulncheck + npm audit --omit=dev --audit-level=high
scripts/test.sh shell   # shellcheck on agent & scripts + agent-selftest on Alpine and Debian
```

To enforce the same statement coverage floors as CI (`GO_COVERAGE_MIN=80`, `WEB_COVERAGE_MIN=24`):

```bash
LABWARDEN_COVERAGE=1 scripts/test.sh go web
```

## Store benchmarks (`BenchmarkStore`)

`server/internal/store/bench_test.go` builds a synthetic fleet (about 52,000 current findings of 19,000 vulnerabilities on 40 targets, two triage rules) and times the reads behind the dashboard's pages, plus storing one unchanged scan, with and without matching it again. Run it before and after a performance change, on the same otherwise idle machine, and compare the two with [benchstat](https://pkg.go.dev/golang.org/x/perf/cmd/benchstat):

```bash
mkdir -p bench   # gitignored
scripts/go.sh test -run '^$' -bench BenchmarkStore -count=6 ./server/internal/store > bench/before.txt
# change the code
scripts/go.sh test -run '^$' -bench BenchmarkStore -count=6 ./server/internal/store > bench/after.txt
scripts/go.sh run golang.org/x/perf/cmd/benchstat@v0.0.0-20261209194708-331cfee220ce bench/before.txt bench/after.txt
```

Each run takes a few minutes. To time one read, name it: `-bench 'BenchmarkStore/patch/cold'`. The data is made up, so rely on the ratio between two runs, not on the times. CI does not time anything; `TestBenchFleet` runs every benchmarked read once on a small fleet so that the benchmarks keep working.

## Documentation build check

Build the documentation site and verify there are no broken internal links:

```bash
scripts/docs.sh ci
scripts/docs.sh run build
```

Preview locally at `http://127.0.0.1:5173/labwarden/`:

```bash
scripts/docs.sh run dev
```

## End-to-end test (`scripts/e2e.sh`)

Spins up the full stack plus `testbed/` and asserts that known CVEs arrive in the dashboard, triage rules work, central scans complete, and vanished targets retire cleanly:

```bash
scripts/e2e.sh
```

GitHub Actions also runs `scripts/e2e.sh` on a weekly schedule and on manual dispatch (`.github/workflows/e2e.yml`).

## Visual verification (`scripts/screenshots.sh`)

For any UI change, render every page in both light and dark modes at three viewport widths into `screenshots/` (gitignored):

```bash
scripts/screenshots.sh
```

Inspect both themes before opening a pull request.
