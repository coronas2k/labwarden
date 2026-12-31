import { afterEach, describe, expect, it, vi } from "vitest"
import { act, screen, within } from "@testing-library/react"
import userEvent from "@testing-library/user-event"
import { useQuery } from "@tanstack/react-query"
import { Route, Routes } from "react-router"
import { EventList } from "@/components/records"
import { readScanner } from "@/components/scanner"
import { Shell } from "@/components/shell"
import { DAY, imageKey, imageNewest, useDataSync } from "@/lib/model"
import { targetNameQuery } from "@/lib/queries"
import { useStore } from "@/lib/store"
import type { FindingsFacets, FindingRow, HostRow, ImageRow, LocationRow, PatchCounts, PatchFix, PatchHostCell, PatchResponse, ScanRow, SystemInfo, VulnRow } from "@/lib/api"
import { ActivityPage } from "@/pages/activity"
import { FindingsPage } from "@/pages/findings"
import { HostPage } from "@/pages/host"
import { HostsPage } from "@/pages/hosts"
import { ImagesPage } from "@/pages/images"
import { NotFoundPage } from "@/pages/not-found"
import { PackagesPage } from "@/pages/packages"
import { PatchPage } from "@/pages/patch"
import { SettingsPage } from "@/pages/settings"
import { createTestQueryClient, renderWithProviders } from "@/test/render"

const HOST: HostRow = {
  id: 1,
  name: "web-01",
  kind: "vm",
  group: "prod",
  ip: "10.0.0.10",
  os: "Debian GNU/Linux 12 (bookworm)",
  arch: "amd64",
  agent_version: "0.6.0",
  notes: "Primary app server",
  first_seen: "2026-01-01T00:00:00Z",
  last_seen: "2026-01-02T00:00:00Z",
  interval_sec: 21600,
  status: "ok",
  last_run_status: "ok",
  targets: 2,
  score: 95,
  critical: 1,
  high: 1,
  medium: 0,
  low: 0,
  negligible: 0,
  unknown: 0,
  total: 2,
  fixable: 2,
}

const IMAGE: ImageRow = {
  name: "nginx",
  repository: "nginx",
  registry: "docker.io",
  tag: "1.25",
  ref: "nginx:1.25",
  pinned_digest: "",
  digest: "sha256:abc",
  image_id: "sha256:def",
  image_created: "2026-01-01T00:00:00Z",
  status: "outdated",
  hosts: [{ id: 1, name: "web-01", target_id: 20, containers: ["proxy"] }],
  containers: 1,
  first_seen: "2026-01-01T00:00:00Z",
  last_seen: "2026-01-02T00:00:00Z",
  target_id: 20,
  vulns: 1,
  kev: 0,
  score: 10,
  upstream_digest: "sha256:new",
  drift: false,
  newest_tag: "1.27.3",
  newest_in_major: "1.25.5",
  checked_at: "2026-01-02T00:00:00Z",
  check_error: "",
  critical: 1,
  high: 0,
  medium: 0,
  low: 0,
  negligible: 0,
  unknown: 0,
  total: 1,
  fixable: 1,
} as ImageRow

const VULNS: VulnRow[] = [
  {
    id: "CVE-2026-0001",
    severity: "Critical",
    cvss: 9.8,
    epss: 0.9,
    epss_pct: 0.99,
    risk: 95,
    kev: true,
    description: "Remote code execution in OpenSSL.",
    aliases: "[]",
    packages: "openssl",
    hosts: 1,
    host_names: "web-01",
    instances: 1,
    open: 1,
    fixable: true,
    first_seen: "2026-01-01T00:00:00Z",
    status: "open",
  },
  {
    id: "CVE-2026-0002",
    severity: "High",
    cvss: 7.5,
    epss: 0.1,
    epss_pct: 0.5,
    risk: 60,
    kev: false,
    description: "Denial of service in nginx.",
    aliases: "",
    packages: "nginx",
    hosts: 1,
    host_names: "web-01",
    instances: 1,
    open: 1,
    fixable: true,
    first_seen: "2026-01-01T00:00:00Z",
    status: "open",
  },
]

const FINDINGS: FindingRow[] = [
  {
    id: 101,
    vuln_id: "CVE-2026-0001",
    severity: "Critical",
    cvss: 9.8,
    epss: 0.9,
    risk: 95,
    kev: true,
    pkg_name: "libssl3",
    pkg_version: "3.0.11-1~deb12u2",
    pkg_type: "deb",
    purl: "pkg:deb/debian/libssl3@3.0.11-1~deb12u2?upstream=openssl",
    fix_state: "fixed",
    fix_versions: "3.0.17-1~deb12u2",
    location: "/var/lib/dpkg/status",
    first_seen: "2026-01-01T00:00:00Z",
    status: "open",
    host_id: 1,
    host_name: "web-01",
    group: "prod",
    target_id: 10,
    target_name: "/",
  },
  {
    id: 102,
    vuln_id: "CVE-2026-0002",
    severity: "High",
    cvss: 7.5,
    epss: 0.1,
    risk: 60,
    kev: false,
    pkg_name: "nginx",
    pkg_version: "1.25.0",
    pkg_type: "deb",
    purl: "pkg:deb/debian/nginx@1.25.0",
    fix_state: "fixed",
    fix_versions: "1.25.5",
    location: "/var/lib/dpkg/status",
    first_seen: "2026-01-01T00:00:00Z",
    status: "open",
    host_id: 1,
    host_name: "web-01",
    group: "prod",
    target_id: 20,
    target_name: "nginx:1.25",
  },
]

const SYSTEM = {
  version: "0.6.0",
  agent_version: "0.6.0",
  auth_enabled: true,
  install_sha256: "deadbeef",
  data_version: 1,
  scanner: { available: true, grype_version: "0.90.0", db_built: new Date().toISOString() },
  queue: { queued: 0, running: 0, failed_24h: 0, rematching: 0, next_db_update: "", image_checks: 0 },
  image_check: { enabled: true, interval_hours: 24, registries: [], with_credentials: [], last_checked: "", scan_newer: false },
} as unknown as SystemInfo

const zeroCounts = (): PatchCounts => ({ critical: 0, high: 0, medium: 0, low: 0, negligible: 0, unknown: 0 })
const isActiveStatus = (s: string) => s === "open" || s === "acknowledged"

function countFindings(fs: FindingRow[]): PatchCounts {
  const c = zeroCounts()
  for (const f of fs) {
    const k = f.severity.toLowerCase() as keyof PatchCounts
    if (k in c) c[k]++
  }
  return c
}

function buildTestPatch(images: ImageRow[], findings: FindingRow[], hostId = 0): PatchResponse {
  const active = findings.filter((f) => isActiveStatus(f.status) && (!hostId || f.host_id === hostId))
  const byHostSummary: Record<number, number> = {}
  const fixableByHost: Record<number, number> = {}
  const waitingByHost: Record<number, number> = {}
  const kevTotals: Record<string, number> = {}
  const fixes: PatchFix[] = []

  const cells = (fs: FindingRow[]) => {
    const out: Record<number, PatchHostCell> = {}
    for (const [hid, list] of Map.groupBy(fs, (x) => x.host_id)) {
      const c = countFindings(list)
      out[hid] = { count: list.length, critical: c.critical, kev: list.some((x) => x.kev), counts: c }
    }
    return out
  }
  const kevClears = (fs: FindingRow[]) => {
    const out: Record<string, number> = {}
    for (const f of fs) if (f.kev) out[f.vuln_id] = (out[f.vuln_id] ?? 0) + 1
    return out
  }

  const imageTargets = new Map<number, ImageRow[]>()
  for (const img of images) {
    for (const h of img.hosts) {
      if (h.target_id == null) continue
      const list = imageTargets.get(h.target_id) ?? []
      list.push(img)
      imageTargets.set(h.target_id, list)
    }
  }

  const claimed = new Set<number>()
  for (const img of images) {
    const tids = new Set(img.hosts.filter((h) => !hostId || h.id === hostId).map((h) => h.target_id))
    const fs = active.filter((f) => tids.has(f.target_id))
    if (!fs.length) continue
    for (const f of fs) claimed.add(f.id)
    const c = countFindings(fs)
    const byTarget = Map.groupBy(fs, (x) => `${x.host_id}:${x.target_id}`)
    fixes.push({
      id: `image:${imageKey(img)}`,
      kind: "image",
      name: img.name,
      type: "image",
      from: img.tag,
      to: imageNewest(img) || img.tag,
      unconfirmed: true,
      image_key: imageKey(img),
      host_ids: [...new Set(fs.map((f) => f.host_id))],
      packages: [...new Set(fs.map((f) => f.pkg_name))],
      count: fs.length,
      stay_count: fs.length,
      kev: new Set(fs.filter((f) => f.kev).map((f) => f.vuln_id)).size,
      vuln_count: new Set(fs.map((f) => f.vuln_id)).size,
      stay_vuln_count: new Set(fs.map((f) => f.vuln_id)).size,
      counts: c,
      stay_counts: c,
      by_host: cells(fs),
      kev_clears: kevClears(fs),
      items: [...byTarget.values()].map((list) => ({
        host_id: list[0].host_id,
        target_id: list[0].target_id,
        target: list[0].target_name,
        count: list.length,
        pieces: [{ name: img.name, installed: img.tag, to: imageNewest(img) || img.tag, path: "" }],
      })),
    })
  }

  for (const f of active) {
    if (claimed.has(f.id) || f.fix_state !== "fixed") continue
    const upstream = /upstream=([^&]+)/.exec(f.purl)?.[1]
    const name = upstream || f.pkg_name
    const c = countFindings([f])
    fixes.push({
      id: `os:${f.pkg_type}:${name}`,
      kind: "os",
      name,
      type: f.pkg_type,
      from: f.pkg_version,
      to: f.fix_versions,
      unconfirmed: false,
      host_ids: [f.host_id],
      packages: [f.pkg_name],
      count: 1,
      stay_count: 1,
      kev: f.kev ? 1 : 0,
      vuln_count: 1,
      stay_vuln_count: 1,
      counts: c,
      stay_counts: c,
      by_host: cells([f]),
      kev_clears: kevClears([f]),
      items: [{ host_id: f.host_id, target_id: f.target_id, target: f.target_name, count: 1, pieces: [{ name: f.pkg_name, installed: f.pkg_version, to: f.fix_versions, path: "" }] }],
    })
    claimed.add(f.id)
  }

  for (const f of active) {
    byHostSummary[f.host_id] = (byHostSummary[f.host_id] ?? 0) + 1
    if (claimed.has(f.id)) fixableByHost[f.host_id] = (fixableByHost[f.host_id] ?? 0) + 1
    else waitingByHost[f.host_id] = (waitingByHost[f.host_id] ?? 0) + 1
    if (f.kev) kevTotals[f.vuln_id] = (kevTotals[f.vuln_id] ?? 0) + 1
  }

  return {
    data_version: 1,
    summary: {
      active: active.length,
      fixable: claimed.size,
      waiting: active.length - claimed.size,
      kev: Object.keys(kevTotals).length,
      fresh_7d: 0,
      by_host: byHostSummary,
      fixable_by_host: fixableByHost,
      waiting_by_host: waitingByHost,
      by_group: {},
    },
    kev_totals: kevTotals,
    fixes,
    blocks: [],
    ...(hostId ? { waiting_vulns: [] } : {}),
  }
}

function buildTestFacets(findings: FindingRow[], status: string): FindingsFacets {
  const active = findings.filter((f) => isActiveStatus(f.status))
  const scoped = status === "all" ? findings : status === "active" ? active : findings.filter((f) => f.status === status)
  const weekAgo = Date.now() - 7 * DAY
  const distinct = (list: FindingRow[]) => new Set(list.map((f) => f.vuln_id)).size
  const byKey = (list: FindingRow[], fn: (f: FindingRow) => string) => {
    const m = new Map<string, Set<string>>()
    for (const f of list) {
      const k = fn(f)
      if (!k) continue
      const s = m.get(k) ?? new Set<string>()
      s.add(f.vuln_id)
      m.set(k, s)
    }
    return m
  }
  const sevMap = byKey(scoped, (f) => f.severity.toLowerCase())
  const fixMap = byKey(scoped, (f) => f.fix_state)
  const ecoMap = byKey(scoped, (f) => f.pkg_type)
  const grpMap = byKey(scoped, (f) => f.group)
  return {
    data_version: 1,
    total_vulns: distinct(scoped),
    queues: {
      needs: distinct(active),
      kev: distinct(active.filter((f) => f.kev)),
      fresh_7d: distinct(active.filter((f) => Date.parse(f.first_seen) >= weekAgo)),
      fixable: distinct(active.filter((f) => f.fix_state === "fixed")),
      no_fix: distinct(active.filter((f) => f.fix_state !== "fixed")),
    },
    severity: Object.fromEntries([...sevMap.entries()].map(([k, v]) => [k, v.size])),
    fix_state: Object.fromEntries([...fixMap.entries()].map(([k, v]) => [k, v.size])),
    pkg_type: [...ecoMap.entries()].map(([name, v]) => ({ name, count: v.size })).sort((a, b) => b.count - a.count || a.name.localeCompare(b.name)),
    group: [...grpMap.entries()].map(([name, v]) => ({ name, count: v.size })).sort((a, b) => b.count - a.count || a.name.localeCompare(b.name)),
  }
}

function filterFindings(findings: FindingRow[], vulns: VulnRow[], sp: URLSearchParams): FindingRow[] {
  const status = sp.get("status") || "active"
  const sevs = (sp.get("severity") || "").split(",").filter(Boolean).map((s) => s.toLowerCase())
  const fixes = (sp.get("fix") || "").split(",").filter(Boolean)
  const types = (sp.get("pkg_type") || "").split(",").filter(Boolean)
  const grps = sp.getAll("group").filter(Boolean)
  const kev = sp.get("kev") === "true"
  const days = Number(sp.get("new_days") || "0")
  const since = days > 0 ? Date.now() - days * DAY : 0
  const q = (sp.get("q") || "").trim().toLowerCase()
  const hostId = Number(sp.get("host_id") || "0")
  const targetId = Number(sp.get("target_id") || "0")
  const pkgName = sp.get("pkg_name") || ""
  const pkgVersion = sp.get("pkg_version") || ""
  const location = sp.get("location") || ""
  const vulnById = new Map(vulns.map((v) => [v.id, v]))

  return findings.filter((f) => {
    if (status === "active" ? !isActiveStatus(f.status) : status !== "all" && f.status !== status) return false
    if (sevs.length && !sevs.includes(f.severity.toLowerCase())) return false
    if (fixes.length && !fixes.includes(f.fix_state)) return false
    if (types.length && !types.includes(f.pkg_type)) return false
    if (grps.length && !grps.includes(f.group)) return false
    if (kev && !f.kev) return false
    if (since > 0 && Date.parse(f.first_seen) < since) return false
    if (hostId && f.host_id !== hostId) return false
    if (targetId && f.target_id !== targetId) return false
    if (pkgName && f.pkg_name !== pkgName) return false
    if (pkgVersion && f.pkg_version !== pkgVersion) return false
    if (location && f.location !== location) return false
    if (q) {
      const v = vulnById.get(f.vuln_id)
      const hay = `${f.vuln_id}\n${v?.description ?? ""}\n${f.pkg_name}\n${f.host_name}\n${f.target_name}`.toLowerCase()
      if (!hay.includes(q)) return false
    }
    return true
  })
}

function stubApi(hosts: HostRow[] = [HOST], images: ImageRow[] = [IMAGE], findings: FindingRow[] = FINDINGS, vulns: VulnRow[] = VULNS) {
  const vulnById = new Map(vulns.map((v) => [v.id, v]))
  vi.stubGlobal(
    "fetch",
    vi.fn().mockImplementation(async (input: RequestInfo | URL) => {
      const raw = String(input)
      const parsed = new URL(raw, "http://localhost")
      const { pathname, searchParams: sp } = parsed

      if (pathname === "/api/v1/findings/facets") {
        return new Response(JSON.stringify(buildTestFacets(findings, sp.get("status") || "active")), { status: 200 })
      }
      if (pathname === "/api/v1/vulnerabilities") {
        const matched = filterFindings(findings, vulns, sp)
        const byVuln = Map.groupBy(matched, (f) => f.vuln_id)
        const items: VulnRow[] = [...byVuln.entries()].map(([vid, fs]) => {
          const base = vulnById.get(vid)
          return {
            id: vid,
            severity: base?.severity ?? fs[0].severity,
            cvss: base?.cvss ?? fs[0].cvss,
            epss: base?.epss ?? fs[0].epss,
            epss_pct: base?.epss_pct ?? 0.5,
            risk: base?.risk ?? fs[0].risk,
            kev: base?.kev ?? fs[0].kev,
            description: base?.description ?? "",
            aliases: base?.aliases ?? "",
            packages: [...new Set(fs.map((f) => f.pkg_name))].join(","),
            hosts: new Set(fs.map((f) => f.host_id)).size,
            host_names: [...new Set(fs.map((f) => f.host_name))].join(","),
            instances: fs.length,
            open: fs.filter((f) => f.status === "open").length,
            fixable: fs.some((f) => f.fix_state === "fixed"),
            first_seen: fs[0].first_seen,
            status: fs[0].status,
          }
        })
        return new Response(JSON.stringify({ items, total: items.length, page: 1, size: 100 }), { status: 200 })
      }
      if (pathname.startsWith("/api/v1/vulnerabilities/")) {
        const vid = decodeURIComponent(pathname.slice("/api/v1/vulnerabilities/".length))
        const v = vulnById.get(vid)
        if (!v) return new Response(JSON.stringify({ error: "not found" }), { status: 404 })
        const aff = findings.filter((f) => f.vuln_id === vid)
        return new Response(
          JSON.stringify({
            vulnerability: {
              id: v.id,
              severity: v.severity,
              description: v.description,
              data_source: "",
              namespace: "nvd:cpe",
              urls: "",
              cvss: v.cvss,
              cvss_vector: "",
              epss: v.epss,
              epss_pct: v.epss_pct,
              kev: v.kev,
              cwes: "",
              aliases: v.aliases,
              risk: v.risk,
              first_seen: v.first_seen,
              updated_at: v.first_seen,
              status: v.status,
              note: "",
              expires_at: "",
            },
            affected: aff,
            affected_total: aff.length,
            triage_rules: [],
            fix_ids: [],
            stay_fix_ids: [],
          }),
          { status: 200 },
        )
      }
      if (pathname === "/api/v1/findings") {
        const items = filterFindings(findings, vulns, sp)
        return new Response(JSON.stringify({ items, total: items.length, page: 1, size: 100 }), { status: 200 })
      }
      if (pathname === "/api/v1/hosts") {
        return new Response(JSON.stringify({ items: hosts, total: hosts.length, page: 1, size: 500 }), { status: 200 })
      }
      if (pathname === "/api/v1/images") {
        return new Response(JSON.stringify({ items: images, total: images.length, page: 1, size: 500 }), { status: 200 })
      }
      if (pathname === "/api/v1/patch") {
        const hid = Number(sp.get("host_id") || "0")
        return new Response(JSON.stringify(buildTestPatch(images, findings, hid)), { status: 200 })
      }
      if (pathname.startsWith("/api/v1/patch/advisories")) {
        return new Response(JSON.stringify({ advisories: [], remaining: [] }), { status: 200 })
      }
      if (pathname.startsWith("/api/v1/packages")) {
        return new Response(
          JSON.stringify({
            items: [{ name: "libssl3", version: "3.0.11-1~deb12u2", pkg_type: "deb", purl: "pkg:deb/debian/libssl3@3.0.11-1~deb12u2", hosts: 1, vulns: 1, total: 1, fixable: 1, kev: 1, targets: [{ id: 10, name: "/", host_id: 1, host_name: "web-01", group: "prod", location: "/var/lib/dpkg" }], critical: 1, high: 0, medium: 0, low: 0, negligible: 0, unknown: 0 }],
            total: 1,
            page: 1,
            size: 50,
            index_status: { indexed: 1, pending: 0, failed: 0 },
          }),
          { status: 200 },
        )
      }
      if (pathname.startsWith("/api/v1/eol")) return new Response(JSON.stringify({ hosts: [], targets: [] }), { status: 200 })
      if (pathname.startsWith("/api/v1/trends")) return new Response("[]", { status: 200 })
      if (pathname.startsWith("/api/v1/triage")) return new Response(JSON.stringify({ items: [], total: 0, page: 1, size: 50 }), { status: 200 })
      if (pathname.startsWith("/api/v1/scans")) return new Response(JSON.stringify({ items: [], total: 0, page: 1, size: 50 }), { status: 200 })
      if (pathname.startsWith("/api/v1/events")) return new Response(JSON.stringify({ items: [], total: 0, page: 1, size: 50 }), { status: 200 })
      if (pathname.startsWith("/api/v1/targets")) return new Response(JSON.stringify({ items: [], total: 0, page: 1, size: 50 }), { status: 200 })
      return new Response(JSON.stringify(SYSTEM), { status: 200 })
    }),
  )
}

function seedClientWith(hosts: HostRow[], images: ImageRow[], findings: FindingRow[], vulns: VulnRow[]) {
  stubApi(hosts, images, findings, vulns)
  const qc = createTestQueryClient()
  const patch = buildTestPatch(images, findings)
  qc.setQueryData(["hosts"], hosts)
  qc.setQueryData(["images"], images)
  qc.setQueryData(["patch", 0, ""], patch)
  for (const h of hosts) qc.setQueryData(["patch", h.id, ""], buildTestPatch(images, findings, h.id))
  qc.setQueryData(["system"], SYSTEM)
  qc.setQueryData(["me"], { authenticated: true, auth_enabled: true })
  return { qc, patch }
}

function seededClient() {
  return seedClientWith([HOST], [IMAGE], FINDINGS, VULNS).qc
}

/** Answers one endpoint with body, and the others as seedClientWith does. */
function answer(path: string, body: unknown) {
  const rest = globalThis.fetch
  vi.stubGlobal("fetch", vi.fn(async (u: string, init?: RequestInit) => (u.startsWith(path) ? new Response(JSON.stringify(body), { status: 200 }) : rest(u, init))))
}

describe("Main console pages and Shell", () => {
  afterEach(() => {
    vi.unstubAllGlobals()
    useStore.setState({ commandOpen: false, plan: [], stay: [] })
  })

  it("renders PatchPage with Shell navigation and displays open fixes", async () => {
    const user = userEvent.setup()
    const qc = seededClient()
    renderWithProviders(
      <Routes>
        <Route element={<Shell />}>
          <Route index element={<PatchPage />} />
        </Route>
      </Routes>,
      { queryClient: qc, initialEntries: ["/"] },
    )

    expect(screen.getByRole("heading", { name: "Choose what to patch" })).toBeInTheDocument()
    expect(screen.getAllByText("openssl").length).toBeGreaterThanOrEqual(1)
    expect(screen.getAllByText("nginx").length).toBeGreaterThanOrEqual(1)

    // Navbar polish: search trigger field, theme icon button, sign out icon button, and Add host action.
    const searchBtns = screen.getAllByRole("button", { name: "Search everything" })
    expect(searchBtns.length).toBeGreaterThanOrEqual(1)
    expect(screen.getByRole("button", { name: /Switch to (dark|light) theme/i })).toBeInTheDocument()
    expect(screen.getByRole("button", { name: "Sign out" })).toBeInTheDocument()
    expect(screen.getByRole("button", { name: "Add host" })).toBeInTheDocument()

    await user.click(searchBtns[0])
    expect(await screen.findByPlaceholderText("CVE, host, image, package or page")).toBeInTheDocument()
  })

  it("renders FindingsPage, HostsPage, ImagesPage, PackagesPage, ActivityPage, and NotFoundPage", async () => {
    const user = userEvent.setup()

    const r1 = renderWithProviders(<FindingsPage />, { queryClient: seededClient(), initialEntries: ["/findings"] })
    expect(screen.getByRole("heading", { name: "Findings" })).toBeInTheDocument()
    expect(await screen.findByText(/CVE-2026-0001/)).toBeInTheDocument()
    r1.unmount()

    const r2 = renderWithProviders(<HostsPage />, { queryClient: seededClient(), initialEntries: ["/hosts"] })
    expect(screen.getByRole("heading", { name: "Hosts" })).toBeInTheDocument()
    expect(screen.getByText("web-01")).toBeInTheDocument()
    r2.unmount()

    const r3 = renderWithProviders(<ImagesPage />, { queryClient: seededClient(), initialEntries: ["/images"] })
    expect(screen.getByRole("heading", { name: "Images" })).toBeInTheDocument()
    expect(screen.getAllByText("nginx").length).toBeGreaterThanOrEqual(1)
    r3.unmount()

    const r4 = renderWithProviders(<PackagesPage />, { queryClient: seededClient(), initialEntries: ["/packages"] })
    expect(screen.getByRole("heading", { name: "Packages" })).toBeInTheDocument()
    expect((await screen.findAllByText("libssl3")).length).toBeGreaterThanOrEqual(1)
    r4.unmount()

    const r5 = renderWithProviders(
      <Routes>
        <Route path="/activity/:view?" element={<ActivityPage />} />
      </Routes>,
      { queryClient: seededClient(), initialEntries: ["/activity"] },
    )
    expect(screen.getByRole("heading", { name: "Activity" })).toBeInTheDocument()
    // Empty trend still keeps the period selector accessible (review fix)
    expect(await screen.findByRole("tab", { name: "7 days" })).toBeInTheDocument()
    await user.click(screen.getByRole("tab", { name: "7 days" }))
    r5.unmount()

    renderWithProviders(<NotFoundPage />, { queryClient: seededClient(), initialEntries: ["/missing"] })
    expect(screen.getByRole("heading", { name: "There is no page here" })).toBeInTheDocument()
  })

  it("redirects legacy /settings?sheet=add-image to /settings/registry and opens the sheet", async () => {
    renderWithProviders(
      <Routes>
        <Route path="/settings/:section?" element={<SettingsPage />} />
      </Routes>,
      { queryClient: seededClient(), initialEntries: ["/settings?sheet=add-image"] },
    )

    expect(await screen.findByRole("dialog")).toHaveTextContent("Add a registry image")
    expect(screen.getByRole("heading", { name: "Registry scans", hidden: true })).toBeInTheDocument()
  })

  it("filters FindingsPage with left rail smart queues and multi-select Severity, Ecosystem, and Group facets", async () => {
    const user = userEvent.setup()
    const host2: HostRow = { ...HOST, id: 2, name: "edge-01", group: "edge" }
    const finding2: FindingRow = {
      ...FINDINGS[1],
      id: 103,
      pkg_type: "apk",
      host_id: 2,
      host_name: "edge-01",
      group: "edge",
      fix_state: "not-fixed",
      fix_versions: "",
    }
    const { qc } = seedClientWith([HOST, host2], [IMAGE], [FINDINGS[0], finding2], VULNS)

    renderWithProviders(
      <Routes>
        <Route path="/findings/:id?" element={<FindingsPage />} />
      </Routes>,
      { queryClient: qc, initialEntries: ["/findings"] },
    )

    // Both vulnerabilities shown initially
    expect(await screen.findByText("Remote code execution in OpenSSL")).toBeInTheDocument()
    expect(screen.getByText("Denial of service in nginx")).toBeInTheDocument()

    // Smart queue: Known exploited narrows to CVE-2026-0001 only
    const queues = screen.getByRole("list", { name: "Queues" })
    await user.click(within(queues).getByRole("button", { name: /Known exploited/ }))
    await vi.waitFor(() => expect(screen.queryByText("Denial of service in nginx")).not.toBeInTheDocument())
    expect(screen.getByText("Remote code execution in OpenSSL")).toBeInTheDocument()

    // Back to Needs action
    await user.click(within(queues).getByRole("button", { name: /Needs action/ }))
    expect(await screen.findByText("Denial of service in nginx")).toBeInTheDocument()

    // Multi-select Ecosystem: check Debian and Ubuntu, then add Alpine
    await user.click(await screen.findByRole("checkbox", { name: "Filter ecosystem Debian and Ubuntu" }))
    await vi.waitFor(() => expect(screen.queryByText("Denial of service in nginx")).not.toBeInTheDocument())
    expect(screen.getByText("Remote code execution in OpenSSL")).toBeInTheDocument()

    await user.click(screen.getByRole("checkbox", { name: "Filter ecosystem Alpine" }))
    expect(await screen.findByText("Denial of service in nginx")).toBeInTheDocument()
    expect(screen.getByText("Remote code execution in OpenSSL")).toBeInTheDocument()

    // Export CSV link carries comma-separated pkg_type=deb,apk
    const csvLink = screen.getByRole("link", { name: "Export as CSV" })
    expect(csvLink.getAttribute("href")).toContain("pkg_type=deb%2Capk")

    // Multi-select Group: filter to edge only
    await user.click(screen.getByRole("checkbox", { name: "Filter group edge" }))
    await vi.waitFor(() => expect(screen.queryByText("Remote code execution in OpenSSL")).not.toBeInTheDocument())
    expect(screen.getByText("Denial of service in nginx")).toBeInTheDocument()
  })

  it("filters ImagesPage with left rail smart queues and multi-select state/registry facets", async () => {
    const user = userEvent.setup()
    const img2: ImageRow = {
      ...IMAGE,
      name: "redis",
      repository: "library/redis",
      ref: "ghcr.io/org/redis:7.2",
      registry: "ghcr.io",
      tag: "7.2",
      status: "current",
      critical: 0,
      high: 0,
      medium: 0,
      total: 0,
      hosts: [{ id: 1, name: "web-01", target_id: 99, containers: ["cache"] }],
    }
    const { qc } = seedClientWith([HOST], [IMAGE, img2], FINDINGS, VULNS)

    renderWithProviders(<ImagesPage />, { queryClient: qc, initialEntries: ["/images"] })
    expect(screen.getAllByText("nginx").length).toBeGreaterThanOrEqual(1)
    expect(screen.getAllByText("redis").length).toBeGreaterThanOrEqual(1)

    const queues = screen.getByRole("list", { name: "Queues" })
    await user.click(within(queues).getByRole("button", { name: /Newer available/ }))
    expect(screen.getAllByText("nginx").length).toBeGreaterThanOrEqual(1)
    expect(screen.queryByText("redis")).not.toBeInTheDocument()

    await user.click(within(queues).getByRole("button", { name: /All images/ }))
    await user.click(screen.getByRole("checkbox", { name: "Filter registry ghcr.io" }))
    expect(screen.getAllByText("redis").length).toBeGreaterThanOrEqual(1)
    expect(screen.queryByText("nginx")).not.toBeInTheDocument()

    await user.click(screen.getByRole("checkbox", { name: "Filter registry docker.io" }))
    expect(screen.getAllByText("nginx").length).toBeGreaterThanOrEqual(1)
    expect(screen.getAllByText("redis").length).toBeGreaterThanOrEqual(1)
  })

  it("filters PackagesPage with left rail queues and multi-select ecosystem checkboxes", async () => {
    const requested: string[] = []
    const qc = seededClient()
    vi.stubGlobal(
      "fetch",
      vi.fn(async (input: RequestInfo | URL) => {
        const url = String(input)
        requested.push(url)
        if (url.startsWith("/api/v1/packages/ecosystems")) return new Response(JSON.stringify(["deb", "apk"]), { status: 200 })
        if (url.startsWith("/api/v1/packages")) {
          return new Response(
            JSON.stringify({
              items: [{
                name: "libssl3", version: "3.0.13-1", pkg_type: "deb", purl: "pkg:deb/debian/libssl3@3.0.13-1",
                hosts: 1, targets: [{ id: 10, name: "/", host_id: 1, host_name: "web-01", group: "prod", location: "/var/lib/dpkg" }],
                vulns: 1, kev: 1, critical: 1, high: 0, medium: 0, low: 0, negligible: 0, unknown: 0, total: 1, fixable: 1,
              }],
              total: 1, page: 1, size: 50, index_status: { indexed: 1, pending: 0, failed: 0 },
            }),
            { status: 200 },
          )
        }
        return new Response(JSON.stringify(SYSTEM), { status: 200 })
      }),
    )

    const user = userEvent.setup()
    renderWithProviders(<PackagesPage />, { queryClient: qc, initialEntries: ["/packages"] })
    expect((await screen.findAllByText("libssl3")).length).toBeGreaterThanOrEqual(1)

    await user.click(screen.getByRole("checkbox", { name: "Filter ecosystem Debian and Ubuntu" }))
    await user.click(screen.getByRole("checkbox", { name: "Filter ecosystem Alpine" }))
    await vi.waitFor(() => expect(requested.some((u) => u.includes("pkg_type=deb%2Capk"))).toBe(true))

    const queues = screen.getByRole("list", { name: "Queues" })
    await user.click(within(queues).getByRole("button", { name: "With findings" }))
    await vi.waitFor(() => expect(requested.some((u) => u.includes("vulnerable=true"))).toBe(true))
  })

  it("filters HostsPage with left rail smart queues and multi-select health and kind facets", async () => {
    const user = userEvent.setup()
    const host2: HostRow = {
      ...HOST,
      id: 2,
      name: "docker-01",
      kind: "docker",
      group: "lab",
      status: "stale",
      os: "Alpine Linux v3.20",
      ip: "10.0.0.22",
      agent_version: "0.4.0",
    }
    const { qc } = seedClientWith([HOST, host2], [IMAGE], FINDINGS, VULNS)

    renderWithProviders(<HostsPage />, { queryClient: qc, initialEntries: ["/hosts"] })
    expect(screen.getByText("web-01")).toBeInTheDocument()
    expect(screen.getByText("docker-01")).toBeInTheDocument()

    const queues = screen.getByRole("list", { name: "Host queues" })
    await user.click(within(queues).getByRole("button", { name: /Need attention/ }))
    expect(screen.getByText("docker-01")).toBeInTheDocument()
    expect(screen.queryByText("web-01")).not.toBeInTheDocument()

    await user.click(within(queues).getByRole("button", { name: /All hosts/ }))
    await user.click(screen.getByRole("checkbox", { name: "Filter kind Docker host" }))
    expect(screen.getByText("docker-01")).toBeInTheDocument()
    expect(screen.queryByText("web-01")).not.toBeInTheDocument()

    await user.click(screen.getByRole("checkbox", { name: "Filter kind Linux machine" }))
    expect(screen.getByText("web-01")).toBeInTheDocument()
    expect(screen.getByText("docker-01")).toBeInTheDocument()
  })

  it("navigates ActivityPage via left rail and filters Log with multi-select level and source facets", async () => {
    const requested: string[] = []
    const qc = seededClient()
    vi.stubGlobal(
      "fetch",
      vi.fn(async (input: RequestInfo | URL) => {
        const url = String(input)
        requested.push(url)
        if (url.startsWith("/api/v1/events")) return new Response(JSON.stringify({ items: [], total: 0, page: 1, size: 50 }), { status: 200 })
        if (url.startsWith("/api/v1/scans")) return new Response(JSON.stringify({ items: [], total: 0, page: 1, size: 50 }), { status: 200 })
        if (url.startsWith("/api/v1/trends")) return new Response("[]", { status: 200 })
        return new Response(JSON.stringify(SYSTEM), { status: 200 })
      }),
    )

    const user = userEvent.setup()
    renderWithProviders(
      <Routes>
        <Route path="/activity/:view?" element={<ActivityPage />} />
      </Routes>,
      { queryClient: qc, initialEntries: ["/activity/logs"] },
    )

    await user.click(screen.getByRole("checkbox", { name: "Filter level Error" }))
    await user.click(screen.getByRole("checkbox", { name: "Filter level Warning" }))
    await user.click(screen.getByRole("checkbox", { name: "Filter source Agent" }))
    await user.click(screen.getByRole("checkbox", { name: "Filter source Scanner" }))

    await vi.waitFor(() => {
      expect(requested.some((u) => u.includes("level=error%2Cwarn") && u.includes("source=agent%2Cscanner"))).toBe(true)
    })
  })

  it("ranks exact Go to page matches above CVE descriptions in CommandMenu", async () => {
    const user = userEvent.setup()
    const vulnsWithPackagesWord: VulnRow[] = [
      { ...VULNS[0], description: "Vulnerability in Python packages parser" },
      VULNS[1],
    ]
    const { qc } = seedClientWith([HOST], [IMAGE], FINDINGS, vulnsWithPackagesWord)

    renderWithProviders(
      <Routes>
        <Route element={<Shell />}>
          <Route index element={<PatchPage />} />
          <Route path="packages" element={<h1>Packages Destination</h1>} />
          <Route path="findings/:id" element={<h1>Finding Destination</h1>} />
        </Route>
      </Routes>,
      { queryClient: qc, initialEntries: ["/"] },
    )

    await user.click(screen.getAllByRole("button", { name: "Search everything" })[0])
    const input = await screen.findByPlaceholderText("CVE, host, image, package or page")
    await user.type(input, "Packages{Enter}")

    expect(await screen.findByRole("heading", { name: "Packages Destination" })).toBeInTheDocument()
  })

  it("keeps a selected zero-finding group visible in the FindingsPage rail while hiding unselected empty groups", async () => {
    const quietHost: HostRow = { ...HOST, id: 2, name: "db-01", group: "empty-grp" }
    const otherQuietHost: HostRow = { ...HOST, id: 3, name: "db-02", group: "hidden-empty-grp" }
    const { qc } = seedClientWith([HOST, quietHost, otherQuietHost], [IMAGE], FINDINGS, VULNS)

    renderWithProviders(
      <Routes>
        <Route path="/findings/:id?" element={<FindingsPage />} />
      </Routes>,
      { queryClient: qc, initialEntries: ["/findings?group=empty-grp"] },
    )

    const rail = screen.getByRole("complementary", { name: "Filters" })
    const checkbox = await within(rail).findByRole("checkbox", { name: /empty-grp/i })
    expect(checkbox).toBeChecked()
    expect(within(rail).queryByRole("checkbox", { name: /hidden-empty-grp/i })).not.toBeInTheDocument()
  })

  it("deduplicates shared image findings when multiple tags of the same target are ticked in PatchPage", async () => {
    const user = userEvent.setup()
    const imgA: ImageRow = { ...IMAGE, name: "app", repository: "app", tag: "1.0", ref: "app:1.0", hosts: [{ id: 1, name: "web-01", target_id: 2, containers: ["app-a"] }] }
    const imgB: ImageRow = { ...IMAGE, name: "app", repository: "app", tag: "latest", ref: "app:latest", hosts: [{ id: 1, name: "web-01", target_id: 2, containers: ["app-b"] }] }
    const sharedFinding: FindingRow = { ...FINDINGS[0], id: 901, target_id: 2, target_name: "app:1.0" }
    const { qc, patch } = seedClientWith([HOST], [imgA, imgB], [sharedFinding], [VULNS[0]])
    expect(patch.fixes).toHaveLength(2)
    useStore.setState({ plan: patch.fixes.map((f) => f.id), stay: [] })

    renderWithProviders(<PatchPage />, { queryClient: qc, initialEntries: ["/"] })
    await user.click(screen.getByRole("tab", { name: "2 ticked" }))
    expect(await screen.findByText(/Plus up to 1 finding if the new versions are available and carry the fixes/i)).toBeInTheDocument()
  })

  it("says why a host cannot install a fix in PatchPage", async () => {
    const { qc, patch } = seedClientWith([HOST], [], FINDINGS, VULNS)
    const block = { detail: "", host_ids: [1], count: 1, kev: 0, vuln_count: 1, counts: patch.fixes[0].counts, by_host: {} }
    patch.blocks.push(
      { ...block, id: "unavailable:grub2", reason: "unavailable", name: "grub2", packages: ["grub2-common"] },
      { ...block, id: "vendor:Example:corosync", reason: "vendor", name: "corosync", packages: ["corosync"], origin: "Example" },
    )
    patch.summary.waiting = 2
    renderWithProviders(<PatchPage />, { queryClient: qc, initialEntries: ["/?view=wait"] })
    expect(await screen.findByRole("region", { name: "Not in the host’s repositories" })).toBeInTheDocument()
    expect(screen.getByRole("region", { name: "Built by another publisher" })).toBeInTheDocument()
  })

  it("filters FindingsPage by decision status from the rail and preserves literal commas in group names", async () => {
    const user = userEvent.setup()
    const commaHost: HostRow = { ...HOST, id: 2, name: "east-01", group: "prod,east" }
    const ignoredFinding: FindingRow = {
      ...FINDINGS[1],
      id: 301,
      vuln_id: "CVE-2026-8888",
      host_id: 2,
      host_name: "east-01",
      group: "prod,east",
      status: "ignored",
    }
    const commaFinding: FindingRow = {
      ...FINDINGS[0],
      id: 302,
      vuln_id: "CVE-2026-7777",
      host_id: 2,
      host_name: "east-01",
      group: "prod,east",
      status: "open",
    }
    const extraVulns: VulnRow[] = [
      ...VULNS,
      { ...VULNS[1], id: "CVE-2026-8888", status: "ignored", description: "Ignored vulnerability" },
      { ...VULNS[0], id: "CVE-2026-7777", description: "Comma group vulnerability" },
    ]
    const { qc } = seedClientWith([HOST, commaHost], [IMAGE], [...FINDINGS, ignoredFinding, commaFinding], extraVulns)

    renderWithProviders(
      <Routes>
        <Route path="/findings/:id?" element={<FindingsPage />} />
      </Routes>,
      { queryClient: qc, initialEntries: ["/findings"] },
    )

    const rail = screen.getByRole("complementary", { name: "Filters" })
    // Default Active hides ignored CVE-2026-8888
    expect(await screen.findByText(/CVE-2026-7777/)).toBeInTheDocument()
    expect(screen.queryByText(/CVE-2026-8888/)).not.toBeInTheDocument()

    // Select a group containing a comma
    await user.click(await within(rail).findByRole("checkbox", { name: /Filter group prod,east/i }))
    await vi.waitFor(() => expect(screen.queryByText(/CVE-2026-0001/)).not.toBeInTheDocument())
    expect(screen.getByText(/CVE-2026-7777/)).toBeInTheDocument()
    const exportLink = screen.getByRole("link", { name: "Export as CSV" })
    expect(exportLink.getAttribute("href")).toContain("group=prod%2Ceast")

    // Switch Status to Ignored from the rail
    const statusTrigger = within(rail).getByRole("combobox", { name: "Status" })
    statusTrigger.focus()
    await user.keyboard("{ArrowDown}")
    await user.click(await screen.findByRole("option", { name: "Ignored" }))
    expect(await screen.findByText(/CVE-2026-8888/)).toBeInTheDocument()
    await vi.waitFor(() => expect(screen.queryByText(/CVE-2026-7777/)).not.toBeInTheDocument())
    expect(exportLink.getAttribute("href")).toContain("status=ignored")
    expect(exportLink.getAttribute("href")).toContain("group=prod%2Ceast")
  })

  it("filters FindingsPage by First seen (30d/90d) and granular Fix state facets", async () => {
    const user = userEvent.setup()
    const now = Date.now()
    const daysAgo = (d: number) => new Date(now - d * 86_400_000).toISOString()
    const recentWontFix: FindingRow = {
      ...FINDINGS[0],
      id: 401,
      vuln_id: "CVE-2026-4101",
      fix_state: "wont-fix",
      fix_versions: "",
      first_seen: daysAgo(15),
    }
    const oldNotFixed: FindingRow = {
      ...FINDINGS[1],
      id: 402,
      vuln_id: "CVE-2026-4102",
      fix_state: "not-fixed",
      fix_versions: "",
      first_seen: daysAgo(60),
    }
    const extraVulns: VulnRow[] = [
      { ...VULNS[0], id: "CVE-2026-4101", description: "Recent wont-fix issue" },
      { ...VULNS[1], id: "CVE-2026-4102", description: "Older not-fixed issue" },
    ]
    const { qc } = seedClientWith([HOST], [IMAGE], [recentWontFix, oldNotFixed], extraVulns)

    renderWithProviders(
      <Routes>
        <Route path="/findings/:id?" element={<FindingsPage />} />
      </Routes>,
      { queryClient: qc, initialEntries: ["/findings"] },
    )

    const rail = screen.getByRole("complementary", { name: "Filters" })
    expect(await screen.findByText(/CVE-2026-4101/)).toBeInTheDocument()
    expect(screen.getByText(/CVE-2026-4102/)).toBeInTheDocument()

    // First seen: New in 30 days narrows to the 15-day-old finding
    const firstSeenTrigger = within(rail).getByRole("combobox", { name: "First seen" })
    firstSeenTrigger.focus()
    await user.keyboard("{ArrowDown}")
    await user.click(await screen.findByRole("option", { name: "New in 30 days" }))
    await vi.waitFor(() => expect(screen.queryByText(/CVE-2026-4102/)).not.toBeInTheDocument())
    expect(screen.getByText(/CVE-2026-4101/)).toBeInTheDocument()
    const exportLink = screen.getByRole("link", { name: "Export as CSV" })
    expect(exportLink.getAttribute("href")).toContain("new_days=30")

    // Switch back to Any time, then select Won't fix in Fix state facet
    firstSeenTrigger.focus()
    await user.keyboard("{ArrowDown}")
    await user.click(await screen.findByRole("option", { name: "Any time" }))
    await user.click(await within(rail).findByRole("checkbox", { name: /Filter fix state No fix scheduled/i }))
    await vi.waitFor(() => expect(screen.queryByText(/CVE-2026-4102/)).not.toBeInTheDocument())
    expect(screen.getByText(/CVE-2026-4101/)).toBeInTheDocument()
    expect(exportLink.getAttribute("href")).toContain("fix=wont-fix")
  })

  it("keeps Fix state choices visible when matching findings exist only under Ignored status", async () => {
    const user = userEvent.setup()
    const ignoredWontFix: FindingRow = {
      ...FINDINGS[1],
      id: 403,
      vuln_id: "CVE-2026-4103",
      fix_state: "wont-fix",
      fix_versions: "",
      status: "ignored",
    }
    const extraVulns: VulnRow[] = [
      VULNS[0],
      { ...VULNS[1], id: "CVE-2026-4103", status: "ignored", description: "Ignored wont-fix issue" },
    ]
    const { qc } = seedClientWith([HOST], [IMAGE], [FINDINGS[0], ignoredWontFix], extraVulns)

    renderWithProviders(
      <Routes>
        <Route path="/findings/:id?" element={<FindingsPage />} />
      </Routes>,
      { queryClient: qc, initialEntries: ["/findings"] },
    )

    const rail = screen.getByRole("complementary", { name: "Filters" })
    expect(await screen.findByText(/CVE-2026-0001/)).toBeInTheDocument()
    expect(within(rail).queryByRole("checkbox", { name: /Filter fix state No fix scheduled/i })).not.toBeInTheDocument()

    const statusTrigger = within(rail).getByRole("combobox", { name: "Status" })
    statusTrigger.focus()
    await user.keyboard("{ArrowDown}")
    await user.click(await screen.findByRole("option", { name: "Ignored" }))

    const wontFixBox = await within(rail).findByRole("checkbox", { name: /Filter fix state No fix scheduled/i })
    await user.click(wontFixBox)
    expect(await screen.findByText(/CVE-2026-4103/)).toBeInTheDocument()
  })

  it("keeps selected zero-count ecosystems visible and uncheckable across status switches", async () => {
    const user = userEvent.setup()
    const activeNpm: FindingRow = {
      ...FINDINGS[0],
      id: 404,
      vuln_id: "CVE-2026-4104",
      pkg_type: "npm",
      pkg_name: "lodash",
      status: "open",
    }
    const ignoredDeb: FindingRow = {
      ...FINDINGS[1],
      id: 405,
      vuln_id: "CVE-2026-4105",
      pkg_type: "deb",
      status: "ignored",
    }
    const extraVulns: VulnRow[] = [
      { ...VULNS[0], id: "CVE-2026-4104", description: "Active npm issue" },
      { ...VULNS[1], id: "CVE-2026-4105", status: "ignored", description: "Ignored deb issue" },
    ]
    const { qc } = seedClientWith([HOST], [IMAGE], [activeNpm, ignoredDeb], extraVulns)

    renderWithProviders(
      <Routes>
        <Route path="/findings/:id?" element={<FindingsPage />} />
      </Routes>,
      { queryClient: qc, initialEntries: ["/findings"] },
    )

    const rail = screen.getByRole("complementary", { name: "Filters" })
    await user.click(await within(rail).findByRole("checkbox", { name: /Filter ecosystem npm/i }))
    expect(await screen.findByText(/CVE-2026-4104/)).toBeInTheDocument()

    const statusTrigger = within(rail).getByRole("combobox", { name: "Status" })
    statusTrigger.focus()
    await user.keyboard("{ArrowDown}")
    await user.click(await screen.findByRole("option", { name: "Ignored" }))

    // Status chip matches rail label and selected npm ecosystem stays visible & checked so user can untick it
    expect(await screen.findByText("Status: Ignored")).toBeInTheDocument()
    const npmBox = within(rail).getByRole("checkbox", { name: /Filter ecosystem npm/i })
    expect(npmBox).toBeChecked()
    await user.click(npmBox)
    expect(await screen.findByText(/CVE-2026-4105/)).toBeInTheDocument()
  })

  it("highlights Fixes tab for legacy /hosts/:id?tab=findings and preserves Packages scope on findings links", async () => {
    const rHost = renderWithProviders(
      <Routes>
        <Route path="/hosts/:id" element={<HostPage />} />
      </Routes>,
      { queryClient: seededClient(), initialEntries: ["/hosts/1?tab=findings"] },
    )
    expect(screen.getByRole("link", { name: /^Fixes/ })).toHaveAttribute("aria-current", "page")
    rHost.unmount()

    renderWithProviders(
      <Routes>
        <Route path="/packages" element={<PackagesPage />} />
      </Routes>,
      { queryClient: seededClient(), initialEntries: ["/packages?group=prod&host_id=1"] },
    )
    const link = await screen.findByRole("link", { name: "See its findings" })
    expect(link.getAttribute("href")).toContain("pkg_name=libssl3")
    expect(link.getAttribute("href")).toContain("group=prod")
    expect(link.getAttribute("href")).toContain("host_id=1")
  })

  it("scopes the PatchPage headline and its links to the picked group", async () => {
    const other: HostRow = { ...HOST, id: 2, name: "lab-01", group: "R&D", status: "stale" }
    const { qc, patch } = seedClientWith([HOST, other], [IMAGE], FINDINGS, VULNS)
    patch.summary = {
      ...patch.summary, active: 90, fixable: 60, waiting: 30, kev: 9, fresh_7d: 8,
      by_group: { "R&D": { active: 7, fixable: 5, waiting: 2, kev: 1, fresh_7d: 3 } },
    }
    qc.setQueryData(["patch", 0, ""], patch)

    const lab = renderWithProviders(<PatchPage />, { queryClient: qc, initialEntries: ["/?group=R%26D"] })
    expect(screen.getByText(/^7 open findings on 1 host\./)).toBeInTheDocument()
    expect(screen.getByRole("link", { name: "1 vulnerability" })).toHaveAttribute("href", "/findings?kev=true&group=R%26D")
    expect(screen.getByRole("link", { name: "3 findings" })).toHaveAttribute("href", "/findings?new_days=7&group=R%26D")
    expect(screen.getByRole("link", { name: "1 host" })).toHaveAttribute("href", "/hosts?status=stale&group=R%26D")
    expect(screen.getByRole("link", { name: /^Can be fixed now\s*5$/ })).toHaveAttribute("href", "/?group=R%26D")
    expect(screen.getByRole("link", { name: /^No fix to install\s*2$/ })).toHaveAttribute("href", "/?view=wait&group=R%26D")
    lab.unmount()

    // A group without open findings has no entry, whatever its name.
    for (const [group, on] of [["prod", "1 host"], ["constructor", "0 hosts"]]) {
      const clean = renderWithProviders(<PatchPage />, { queryClient: qc, initialEntries: [`/?group=${group}`] })
      expect(screen.getByText(new RegExp(`^0 open findings on ${on}\\.`))).toBeInTheDocument()
      clean.unmount()
    }

    renderWithProviders(<PatchPage />, { queryClient: qc, initialEntries: ["/"] })
    expect(screen.getByText(/^90 open findings on 2 hosts\./)).toBeInTheDocument()
    expect(screen.getByRole("link", { name: "9 vulnerabilities" })).toHaveAttribute("href", "/findings?kev=true")
  })

  it("shows the history of one host, one group or the whole fleet", async () => {
    const asked: string[] = []
    const point = (day: string, total: number, critical: number) => ({ day, critical, high: 0, medium: 0, low: 0, negligible: 0, unknown: 0, total, fixable: 0, hosts: 1 })
    const qc = seedClientWith([HOST, { ...HOST, id: 2, name: "lab-01", group: "lab" }], [IMAGE], FINDINGS, VULNS).qc
    const api = globalThis.fetch
    vi.stubGlobal("fetch", vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input instanceof Request ? input.url : input)
      if (!url.includes("/api/v1/trends")) return api(input, init)
      asked.push(url.slice(url.indexOf("?")))
      return new Response(JSON.stringify([point("2026-01-01", 40, 4), point("2026-01-02", 30, 3)]), { status: 200 })
    }))
    const show = (path: string) => renderWithProviders(
      <Routes>
        <Route path="/hosts/:id" element={<HostPage />} />
        <Route path="/activity/:view?" element={<ActivityPage />} />
      </Routes>,
      { queryClient: qc, initialEntries: [path] },
    )

    const host = show("/hosts/1?tab=history")
    expect(await screen.findByRole("heading", { name: /^Findings fell from 40 to 30 since/ })).toBeInTheDocument()
    expect(screen.getByText(/^Counted from the stored scans, so accepted/)).toBeInTheDocument()
    expect(screen.getByRole("link", { name: "History" })).toHaveAttribute("aria-current", "page")
    host.unmount()

    const group = show("/activity?group=lab")
    expect(await screen.findByRole("heading", { name: /^Findings fell from 40 to 30 since/ })).toBeInTheDocument()
    expect(screen.getByText(/of the hosts that are in this group now/)).toBeInTheDocument()
    group.unmount()

    show("/activity")
    expect(await screen.findByRole("heading", { name: /^Open findings fell from 40 to 30 since/ })).toBeInTheDocument()
    expect(screen.queryByText(/^Counted from the stored scans/)).not.toBeInTheDocument()
    expect(asked).toEqual(["?days=30&host_id=1", "?days=30&group=lab", "?days=30"])
  })

  it("summarizes scanner status across ready, scanning, updating, and error states", () => {
    expect(readScanner(SYSTEM).level).toBe("ok")
    expect(readScanner({ ...SYSTEM, queue: { ...SYSTEM.queue, queued: 2, running: 1 } }).level).toBe("busy")
    expect(readScanner({ ...SYSTEM, scanner: { ...SYSTEM.scanner, db_error: "offline" } }).level).toBe("error")
  })

  it("keeps ticked PatchPage fixes in selection and commands while searching for another fix", async () => {
    const user = userEvent.setup()
    useStore.getState().setPlan(["os:deb:openssl"])
    const qc = seededClient()
    renderWithProviders(
      <Routes>
        <Route path="/" element={<PatchPage />} />
      </Routes>,
      { queryClient: qc, initialEntries: ["/"] },
    )

    expect(await screen.findByText("1 ticked")).toBeInTheDocument()
    const search = screen.getByPlaceholderText("Package, host or CVE")
    await user.type(search, "nginx")
    // Searching for nginx filters out openssl from shown rows, but openssl stays ticked in the plan.
    expect(await screen.findByText("1 ticked")).toBeInTheDocument()
    await user.click(screen.getByRole("tab", { name: "1 ticked" }))
    expect(await screen.findByText(/sudo apt-get install --only-upgrade libssl3/)).toBeInTheDocument()
  })

  it.each([
    ["pinned", true, /pinned to one build by digest/],
    ["unchecked", false, /LABWARDEN_IMAGE_CHECK=true/],
    ["error", true, /The registry gave no full answer/],
    [undefined, true, /under several references/],
  ] as const)("says why a %s image was not compared (checks on: %s)", async (status, enabled, text) => {
    const qc = seededClient()
    const system = { ...SYSTEM, image_check: { ...SYSTEM.image_check, enabled } }
    qc.setQueryData(["system"], system)
    const served = globalThis.fetch
    vi.stubGlobal("fetch", (input: RequestInfo | URL, init?: RequestInit) =>
      String(input).includes("/api/v1/system") ? Promise.resolve(new Response(JSON.stringify(system), { status: 200 })) : served(input, init))
    const patch = buildTestPatch([IMAGE], FINDINGS)
    patch.summary.waiting = 1
    patch.blocks = [{
      id: "unchecked:1", reason: "unchecked", image_status: status, name: "web:1.0", detail: "3.0", host_ids: [HOST.id], packages: ["openssl"],
      count: 1, kev: 0, vuln_count: 1, counts: { ...zeroCounts(), high: 1 }, by_host: {},
    }]
    qc.setQueryData(["patch", 0, ""], patch)
    renderWithProviders(<PatchPage />, { queryClient: qc, initialEntries: ["/?view=wait"] })

    expect(await screen.findByRole("heading", { name: /Newer image not checked/ })).toBeInTheDocument()
    expect((await screen.findAllByText(text)).length).toBeGreaterThan(0)
    expect(screen.queryByText(/Waiting for a newer image/)).not.toBeInTheDocument()
  })

  it.each([
    ["scanned", { unconfirmed: false, effect: { now: 199, after: 13, added: 2 } }, [/^199 now, 13 in 1\.27$/, /^2 of them are not in the image/, /^Clears \d+ vulnerabilit/]],
    ["not scanned", { unconfirmed: true }, [/^Newer image, effect not checked$/, /^May clear \d+ vulnerabilit/]],
    ["failed", { unconfirmed: true, effect_error: "its download is larger than 2 GB" }, [/could not be scanned: its download is larger/]],
  ] as const)("says what a newer image fixes (%s)", async (_, extra, texts) => {
    const qc = seededClient()
    const patch = buildTestPatch([IMAGE], FINDINGS)
    patch.fixes = [{ ...patch.fixes.find((f) => f.kind === "image")!, to: "1.27", ...extra }]
    qc.setQueryData(["patch", 0, ""], patch)
    renderWithProviders(<PatchPage />, { queryClient: qc, initialEntries: ["/"] })
    for (const text of texts) expect((await screen.findAllByText(text)).length).toBeGreaterThan(0)
  })

  it("says that the newer image still has the vulnerabilities", async () => {
    const qc = seededClient()
    const patch = buildTestPatch([IMAGE], FINDINGS)
    patch.summary.waiting = 1
    patch.blocks = [{
      id: "image:1", reason: "image", newer_tag: "1.27", name: "web:1.0", detail: "1.0", host_ids: [HOST.id], packages: ["openssl"],
      count: 1, kev: 0, vuln_count: 1, counts: { ...zeroCounts(), high: 1 }, by_host: {},
    }]
    qc.setQueryData(["patch", 0, ""], patch)
    renderWithProviders(<PatchPage />, { queryClient: qc, initialEntries: ["/?view=wait"] })
    expect((await screen.findAllByText(/scanned the newer image \(1\.27\)/)).length).toBeGreaterThan(0)
  })

  it("shows retryable error instead of empty list when PatchPage advisory fetch fails", async () => {
    const qc = createTestQueryClient()
    qc.setQueryData(["hosts"], [HOST])
    qc.setQueryData(["images"], [IMAGE])
    qc.setQueryData(["system"], SYSTEM)
    qc.setQueryData(["patch", 0, ""], buildTestPatch([IMAGE], FINDINGS))
    vi.stubGlobal(
      "fetch",
      vi.fn().mockImplementation(async (input: RequestInfo | URL) => {
        const u = new URL(String(input), "http://localhost")
        if (u.pathname === "/api/v1/system") {
          return new Response(JSON.stringify(SYSTEM), { status: 200 })
        }
        if (u.pathname === "/api/v1/patch/advisories") {
          return new Response(JSON.stringify({ error: "advisory lookup failed" }), { status: 500 })
        }
        return new Response(JSON.stringify({ items: [], total: 0, page: 1, size: 500 }), { status: 200 })
      }),
    )

    renderWithProviders(
      <Routes>
        <Route path="/" element={<PatchPage />} />
      </Routes>,
      { queryClient: qc, initialEntries: ["/"] },
    )

    expect(await screen.findByText(/The vulnerabilities could not be loaded/i)).toBeInTheDocument()
    expect(screen.getByRole("button", { name: "Try again" })).toBeInTheDocument()
  })

  it("redirects past-end FindingsPage page back to last page and loads bulk target scopes", async () => {
    const user = userEvent.setup()
    const qc = createTestQueryClient()
    qc.setQueryData(["hosts"], [HOST])
    qc.setQueryData(["images"], [IMAGE])
    qc.setQueryData(["system"], SYSTEM)
    qc.setQueryData(["findings-facets", "active"], buildTestFacets(FINDINGS, "active"))
    qc.setQueryData(["findings-facets", "all"], buildTestFacets(FINDINGS, "all"))
    qc.setQueryData(["patch", 0, ""], buildTestPatch([IMAGE], FINDINGS))

    const scopeCalls: string[] = []
    vi.stubGlobal(
      "fetch",
      vi.fn().mockImplementation(async (input: RequestInfo | URL) => {
        const u = new URL(String(input), "http://localhost")
        if (u.pathname === "/api/v1/system") {
          return new Response(JSON.stringify(SYSTEM), { status: 200 })
        }
        if (u.pathname === "/api/v1/vulnerabilities") {
          const page = Number(u.searchParams.get("page") || "1")
          return new Response(
            JSON.stringify({ items: page === 1 ? [VULNS[0]] : [], total: 1, page, size: 100 }),
            { status: 200 },
          )
        }
        if (u.pathname === "/api/v1/vulnerabilities/scopes") {
          scopeCalls.push(u.search)
          return new Response(
            JSON.stringify({
              hosts: [{ id: 1, name: "web-01", group: "prod" }],
              targets: [{ id: 20, name: "nginx:1.25", host_name: "web-01" }],
            }),
            { status: 200 },
          )
        }
        if (u.pathname === "/api/v1/findings/facets") {
          return new Response(JSON.stringify(buildTestFacets(FINDINGS, u.searchParams.get("status") || "active")), { status: 200 })
        }
        return new Response(JSON.stringify({ items: [], total: 0, page: 1, size: 500 }), { status: 200 })
      }),
    )

    renderWithProviders(
      <Routes>
        <Route path="/findings/:id?" element={<FindingsPage />} />
      </Routes>,
      { queryClient: qc, initialEntries: ["/findings?page=5"] },
    )

    // Past-end page 5 redirects back and displays page 1's vulnerability.
    expect(await screen.findByText(/Remote code execution in OpenSSL/)).toBeInTheDocument()

    // Pick row and open bulk DecisionForm -> loads /vulnerabilities/scopes and offers container target scope.
    await user.click(screen.getByRole("checkbox", { name: "Pick CVE-2026-0001" }))
    await user.click(screen.getByRole("button", { name: "Decide on these" }))
    const scopeTrigger = await screen.findByRole("combobox", { name: "Applies to" })
    expect(scopeCalls.length).toBe(1)
    scopeTrigger.focus()
    await user.keyboard("{ArrowDown}")
    expect(await screen.findByRole("option", { name: "Only nginx:1.25 on web-01" })).toBeInTheDocument()
  })

  it.each([["docker", true], ["vm", false]] as const)("says how to show an unknown system and address on a %s host: %s", async (kind, hint) => {
    const { qc } = seedClientWith([{ ...HOST, kind, os: "", ip: "", eol: undefined }], [IMAGE], FINDINGS, VULNS)
    renderWithProviders(
      <Routes>
        <Route path="/hosts/:id" element={<HostPage />} />
      </Routes>,
      { queryClient: qc, initialEntries: [`/hosts/${HOST.id}`] },
    )
    expect((await screen.findAllByText(/^Not known/)).length).toBeGreaterThanOrEqual(2)
    expect(screen.queryAllByText("LABWARDEN_IP").length > 0).toBe(hint)
    expect(screen.queryAllByText('INFO: "1"').length > 0).toBe(hint)
  })

  it("does not save a host note that is too long on HostPage", async () => {
    const user = userEvent.setup()
    renderWithProviders(<Routes><Route path="/hosts/:id" element={<HostPage />} /></Routes>, { queryClient: seededClient(), initialEntries: ["/hosts/1"] })
    await user.click((await screen.findAllByRole("button", { name: "Edit" }))[0]) // the side panel and its small-screen copy
    const notes = screen.getByRole("textbox", { name: "Notes" })
    await user.clear(notes)
    await user.paste("😀".repeat(2001))
    expect(notes).toHaveAccessibleDescription(/2,001 characters/)
    expect(screen.getByRole("button", { name: "Save" })).toBeDisabled()
    await user.clear(notes)
    await user.paste("😀".repeat(2000))
    expect(notes).toHaveAccessibleDescription("")
    expect(screen.getByRole("button", { name: "Save" })).toBeEnabled()
  })

  it("loads host-scoped container counts on HostPage Containers tab via /images?host=1", async () => {
    const host2: HostRow = { ...HOST, id: 2, name: "web-02" }
    const fleetImg: ImageRow = {
      ...IMAGE,
      critical: 9,
      high: 4,
      total: 13,
      kev: 1,
      hosts: [
        { id: 1, name: "web-01", target_id: 20, containers: ["proxy"] },
        { id: 2, name: "web-02", target_id: 21, containers: ["edge"] },
      ],
    }
    const host1Img: ImageRow = {
      ...IMAGE,
      critical: 0,
      high: 1,
      total: 1,
      kev: 0,
      hosts: [{ id: 1, name: "web-01", target_id: 20, containers: ["proxy"] }],
    }
    const qc = createTestQueryClient()
    qc.setQueryData(["hosts"], [HOST, host2])
    qc.setQueryData(["images"], [fleetImg])
    qc.setQueryData(["system"], SYSTEM)
    qc.setQueryData(["patch", 1, ""], buildTestPatch([host1Img], FINDINGS, 1))
    const imageUrls: string[] = []
    vi.stubGlobal(
      "fetch",
      vi.fn().mockImplementation(async (input: RequestInfo | URL) => {
        const u = new URL(String(input), "http://localhost")
        if (u.pathname === "/api/v1/system") {
          return new Response(JSON.stringify(SYSTEM), { status: 200 })
        }
        if (u.pathname === "/api/v1/images") {
          imageUrls.push(u.search)
          const items = u.searchParams.get("host") === "1" ? [host1Img] : [fleetImg]
          return new Response(JSON.stringify({ items, total: items.length, page: 1, size: 500 }), { status: 200 })
        }
        return new Response(JSON.stringify({ items: [], total: 0, page: 1, size: 500 }), { status: 200 })
      }),
    )

    renderWithProviders(
      <Routes>
        <Route path="/hosts/:id" element={<HostPage />} />
      </Routes>,
      { queryClient: qc, initialEntries: ["/hosts/1?tab=images"] },
    )

    const row = (await screen.findByText("proxy")).closest("tr")!
    expect(imageUrls.some((s) => s.includes("host=1"))).toBe(true)
    // Displays host-1's counts (0 critical / 1 high), not fleet-wide 9 critical!
    expect(within(row).queryByText("9")).not.toBeInTheDocument()
    expect(within(row).getByText("1")).toBeInTheDocument()
  })

  it("names the scan target that narrows FindingsPage", async () => {
    const user = userEvent.setup()
    const r1 = renderWithProviders(<FindingsPage />, { queryClient: seededClient(), initialEntries: ["/findings?target_id=20"] })
    expect(await screen.findByText("nginx:1.25 on web-01")).toBeInTheDocument()
    await user.click(screen.getByRole("button", { name: /Remove.*nginx:1.25 on web-01|nginx:1.25 on web-01/ }))
    expect(screen.queryByText("nginx:1.25 on web-01")).not.toBeInTheDocument()
    r1.unmount()

    const r2 = renderWithProviders(<FindingsPage />, { queryClient: seededClient(), initialEntries: ["/findings?target_id=10"] })
    expect(await screen.findByText("The whole system on web-01")).toBeInTheDocument()
    r2.unmount()

    // Podman names Docker Hub in full, which would push the host out of the chip.
    const podman = FINDINGS.map((f) => (f.target_id === 20 ? { ...f, target_name: "docker.io/library/nginx:1.25 (alice)" } : f))
    const r3 = renderWithProviders(<FindingsPage />, { queryClient: seedClientWith([HOST], [IMAGE], podman, VULNS).qc, initialEntries: ["/findings?target_id=20"] })
    expect(await screen.findByText("nginx:1.25 (alice) on web-01")).toBeInTheDocument()
    r3.unmount()

    // Nothing was ever found there, so there is no name to show.
    renderWithProviders(<FindingsPage />, { queryClient: seededClient(), initialEntries: ["/findings?target_id=99"] })
    expect(await screen.findByText("Target #99")).toBeInTheDocument()
  })

  it("tells two builds of the same tag apart in ImagesPage", () => {
    const build = (digest: string, container: string): ImageRow => ({ ...IMAGE, name: "alpine", repository: "alpine", tag: "3.14", ref: "alpine:3.14", digest, hosts: [{ id: 1, name: "web-01", target_id: 20, containers: [container] }] })
    const { qc } = seedClientWith([HOST], [build("sha256:aaa", "web"), build("sha256:bbb", "alice/web"), IMAGE], FINDINGS, VULNS)
    renderWithProviders(<ImagesPage />, { queryClient: qc, initialEntries: ["/images"] })
    const lines = screen.getAllByRole("listitem").map((li) => li.textContent).filter((t) => /container on web-01/.test(t ?? ""))
    // First on the line: a phone cuts off its end.
    expect(lines.filter((t) => t!.includes("alice/web · 1 container on web-01"))).toHaveLength(1)
    expect(lines.filter((t) => /(^|[^/])web · 1 container on web-01/.test(t!))).toHaveLength(1)
    // One row for its tag needs no container name.
    expect(lines.find((t) => t!.includes("nginx"))).not.toContain("proxy")
  })

  it("names a container once when several hosts run it in ImagesPage", () => {
    const hosts = ["web-01", "web-02", "web-03"].map((name, n) => ({ id: n + 1, name, target_id: 20 + n, containers: ["web"] }))
    const build = (digest: string): ImageRow => ({ ...IMAGE, name: "alpine", repository: "alpine", tag: "3.14", ref: "alpine:3.14", digest, containers: 3, hosts })
    const { qc } = seedClientWith([HOST], [build("sha256:aaa"), build("sha256:bbb")], FINDINGS, VULNS)
    renderWithProviders(<ImagesPage />, { queryClient: qc, initialEntries: ["/images"] })
    expect(screen.getAllByRole("listitem").filter((li) => li.textContent!.includes("web · 3 containers on web-01, web-02, web-03"))).toHaveLength(2)
    expect(screen.queryByText(/web, web/)).not.toBeInTheDocument()
  })

  it("shortens a long list of containers in ImagesPage, so the hosts stay in view", () => {
    const build = (digest: string, containers: string[]): ImageRow => ({ ...IMAGE, name: "alpine", repository: "alpine", tag: "3.14", ref: "alpine:3.14", digest, containers: containers.length, hosts: [{ id: 1, name: "web-01", target_id: 20, containers }] })
    const { qc } = seedClientWith([HOST], [build("sha256:aaa", ["a", "b", "c", "d"]), build("sha256:bbb", ["x", "y", "z"])], FINDINGS, VULNS)
    renderWithProviders(<ImagesPage />, { queryClient: qc, initialEntries: ["/images"] })
    const lines = screen.getAllByRole("listitem").map((li) => li.textContent)
    expect(lines.filter((t) => t!.includes("a, b and 2 more · 4 containers on web-01"))).toHaveLength(1)
    expect(lines.filter((t) => t!.includes("x, y, z · 3 containers on web-01"))).toHaveLength(1)
  })

  it("looks up a target's name again when new data arrives", async () => {
    // The target has no finding yet, then gets its first.
    const qc = seededClient()
    const findings = { items: [] as FindingRow[] }
    vi.stubGlobal("fetch", vi.fn(async () => new Response(JSON.stringify(findings), { status: 200 })))
    const Name = () => { useDataSync(); return <p>name: {useQuery(targetNameQuery("20")).data}</p> }
    qc.setQueryDefaults(["system"], { staleTime: Infinity })
    qc.setQueryData(["system"], { ...SYSTEM, data_version: 1 })
    renderWithProviders(<Name />, { queryClient: qc })
    await vi.waitFor(() => expect(qc.getQueryData(["target-name", "20"])).toBe(""))
    findings.items = FINDINGS.filter((f) => f.target_id === 20)
    act(() => { qc.setQueryData(["system"], { ...SYSTEM, data_version: 2 }) })
    expect(await screen.findByText("name: nginx:1.25 on web-01")).toBeInTheDocument()
  })

  it("keeps when, where and level next to the message when the Log has no room for columns", () => {
    renderWithProviders(<EventList rows={[{ id: 1, ts: "2026-01-02T10:00:00Z", level: "error", source: "agent", host: "web-01", run_id: "", message: "scan failed" }]} />)
    const cell = within(screen.getByText("scan failed").closest("td")!)
    expect(cell.getByText("Error")).toBeInTheDocument()
    expect(cell.getByRole("link", { name: "web-01" })).toBeInTheDocument()
    expect(cell.getByText("Error").closest("p")).toHaveClass("md:hidden")
    expect(screen.getByRole("table")).toHaveClass("max-md:[&_.wide]:hidden")
  })

  it("opens Last 24 hours at its newest end, with the host names in view", async () => {
    const width = vi.spyOn(Element.prototype, "scrollWidth", "get").mockReturnValue(544)
    try {
      renderWithProviders(
        <Routes>
          <Route path="/activity/:view?" element={<ActivityPage />} />
        </Routes>,
        { queryClient: seededClient(), initialEntries: ["/activity"] },
      )
      const host = await within(screen.getByRole("region", { name: "Scans in the last 24 hours" })).findByRole("link", { name: "web-01" })
      expect(host).toHaveClass("sticky", "w-32")
      expect(host.closest(".overflow-x-auto")!.scrollLeft).toBe(544)
      // A mark that is scrolled into view must stop next to the names, not behind them.
      expect(host.closest(".overflow-x-auto")).toHaveClass("scroll-pl-32")
    } finally {
      width.mockRestore()
    }
  })

  it("scrolls a mark that gets the keyboard focus out from under the host names", async () => {
    const scan: ScanRow = { ...HOST, id: 900, host_id: HOST.id, host_name: HOST.name, target_id: 10, target_name: "/", target_type: "directory", source: "server", grype_version: "", db_built: "", scanned_at: "", received_at: new Date(Date.now() - 3_600_000).toISOString(), duration_ms: 1, new: 6, fixed: 2 }
    const queryClient = seededClient()
    answer("/api/v1/scans", { items: [scan], total: 1, page: 1, size: 200 })
    const scroll = vi.spyOn(Element.prototype, "scrollIntoView")
    const user = userEvent.setup()
    try {
      renderWithProviders(<Routes><Route path="/activity/:view?" element={<ActivityPage />} /></Routes>, { queryClient, initialEntries: ["/activity"] })
      const chart = screen.getByRole("region", { name: "Scans in the last 24 hours" })
      const mark = await within(chart).findByRole("button", { name: /6 new, 2 closed/ })
      within(chart).getByRole("link", { name: "web-01" }).focus()
      await user.tab()
      expect(mark).toHaveFocus()
      expect(scroll.mock.contexts).toContain(mark)
      expect(scroll).toHaveBeenCalledWith({ block: "nearest", inline: "nearest" })
    } finally {
      scroll.mockRestore()
    }
  })

  it("shows the column that sorts Findings by file at every width", async () => {
    const row: LocationRow = { ...HOST, location: "/usr/lib/libssl.so", host_id: 1, host_name: "web-01", target_id: 10, target_name: "/", packages: "openssl", vulns: 2, kev: 0, max_risk: 4.2, first_seen: HOST.last_seen }
    // Columns with "wider" are hidden below 1536 px, those with "wide" on phones.
    const hidden = async (sort: string) => {
      const queryClient = seededClient()
      answer("/api/v1/findings/by-location", { items: [row], total: 1, page: 1, size: 100 })
      const r = renderWithProviders(<FindingsPage />, { queryClient, initialEntries: [`/findings?view=locations&sort=${sort}`] })
      await screen.findByRole("link", { name: "web-01" })
      const at = (rows: string) => [...document.querySelectorAll(`${rows} > tr > *`)].flatMap((c, i) => c.matches(".wide, .wider") ? [i] : [])
      const names = [...document.querySelectorAll("thead th.wide, thead th.wider")].map((th) => th.textContent!)
      expect(at("tbody")).toEqual(at("thead"))
      r.unmount()
      return names.flatMap((n) => n.match(/Packages|Vulnerabilities|Places|risk|Newest/) ?? []) // not the severities
    }
    expect(await hidden("severity")).toEqual(["Packages", "Vulnerabilities", "Places", "risk", "Newest"])
    expect(await hidden("vulns")).toEqual(["Packages", "Places", "risk", "Newest"])
    expect(await hidden("places")).toEqual(["Packages", "Vulnerabilities", "risk", "Newest"])
    expect(await hidden("risk")).toEqual(["Packages", "Vulnerabilities", "Places", "Newest"])
    expect(await hidden("seen")).toEqual(["Packages", "Vulnerabilities", "Places", "risk"])
  })
})
