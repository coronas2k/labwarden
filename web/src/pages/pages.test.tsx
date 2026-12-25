import { afterEach, describe, expect, it, vi } from "vitest"
import { screen, within } from "@testing-library/react"
import userEvent from "@testing-library/user-event"
import { Route, Routes } from "react-router"
import { readScanner } from "@/components/scanner"
import { Shell } from "@/components/shell"
import { build, countSeverity, imageKey, type Model } from "@/lib/model"
import { useStore } from "@/lib/store"
import type { FindingRow, HostRow, ImageRow, PatchHostCell, PatchResponse, SystemInfo, VulnRow } from "@/lib/api"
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
    targets: 1,
    instances: 1,
    fixable: true,
    first_seen: "2026-01-01T00:00:00Z",
    status: "open",
  } as VulnRow,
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
    targets: 1,
    instances: 1,
    fixable: true,
    first_seen: "2026-01-01T00:00:00Z",
    status: "open",
  } as VulnRow,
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
  } as FindingRow,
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
  } as FindingRow,
]

const SYSTEM = {
  version: "0.6.0",
  agent_version: "0.6.0",
  auth_enabled: true,
  install_sha256: "deadbeef",
  scanner: { available: true, grype_version: "0.90.0", db_built: new Date().toISOString() },
  queue: { queued: 0, running: 0, failed_24h: 0, rematching: 0, next_db_update: "", image_checks: 0 },
} as unknown as SystemInfo

function patchFromModel(m: Model, hostId = 0): PatchResponse {
  const byHostSummary: Record<number, number> = {}
  const fixableByHost: Record<number, number> = {}
  const waitingByHost: Record<number, number> = {}
  const kevTotals: Record<string, number> = {}
  for (const f of m.active) {
    byHostSummary[f.host.id] = (byHostSummary[f.host.id] ?? 0) + 1
    if (f.fixId) fixableByHost[f.host.id] = (fixableByHost[f.host.id] ?? 0) + 1
    if (f.stuck) waitingByHost[f.host.id] = (waitingByHost[f.host.id] ?? 0) + 1
    if (f.adv.kev) kevTotals[f.adv.id] = (kevTotals[f.adv.id] ?? 0) + 1
  }
  const cells = (fs: typeof m.active) => {
    const out: Record<number, PatchHostCell> = {}
    for (const [hid, list] of Map.groupBy(fs, (x) => x.host.id)) {
      const c = countSeverity(list)
      out[hid] = { count: list.length, critical: c.critical, kev: list.some((x) => x.adv.kev), counts: c }
    }
    return out
  }
  const kevClears = (fs: typeof m.active) => {
    const out: Record<string, number> = {}
    for (const f of fs) if (f.adv.kev) out[f.adv.id] = (out[f.adv.id] ?? 0) + 1
    return out
  }
  const fixes = m.fixes
    .filter((fx) => !hostId || fx.hosts.some((h) => h.id === hostId))
    .map((fx) => ({
      id: fx.id,
      kind: fx.kind,
      name: fx.name,
      type: fx.type,
      from: fx.from,
      to: fx.to,
      stay: fx.stay,
      unconfirmed: Boolean(fx.image),
      image_key: fx.image ? imageKey(fx.image) : undefined,
      host_ids: fx.hosts.map((h) => h.id),
      packages: fx.packages,
      count: fx.findings.length,
      stay_count: fx.stayFindings.length,
      kev: fx.kev,
      vuln_count: new Set(fx.findings.map((f) => f.adv.id)).size,
      stay_vuln_count: new Set(fx.stayFindings.map((f) => f.adv.id)).size,
      counts: fx.counts,
      stay_counts: countSeverity(fx.stayFindings),
      by_host: cells(fx.findings),
      stay_by_host: fx.stay ? cells(fx.stayFindings) : undefined,
      kev_clears: kevClears(fx.findings),
      stay_kev_clears: fx.stay ? kevClears(fx.stayFindings) : undefined,
      items: fx.items.map((it) => {
        const fs = fx.findings.filter((f) => f.host.id === it.host.id && f.row.target_name === it.target)
        return {
          host_id: it.host.id,
          target_id: fs[0]?.row.target_id ?? 0,
          target: it.target,
          count: fs.length,
          pieces: it.pieces,
        }
      }),
    }))
  const blocks = m.blocks
    .filter((bl) => !hostId || bl.hosts.some((h) => h.id === hostId))
    .map((bl) => ({
      id: bl.id,
      reason: bl.reason,
      name: bl.name,
      detail: bl.detail,
      host_ids: bl.hosts.map((h) => h.id),
      packages: bl.packages,
      count: bl.findings.length,
      kev: bl.kev,
      vuln_count: new Set(bl.findings.map((f) => f.adv.id)).size,
      counts: bl.counts,
      by_host: cells(bl.findings),
      eol: bl.eol,
    }))
  return {
    data_version: 1,
    summary: {
      active: m.active.length,
      fixable: m.active.filter((f) => f.fixId).length,
      waiting: m.active.filter((f) => f.stuck).length,
      kev: Object.keys(kevTotals).length,
      fresh_7d: 0,
      by_host: byHostSummary,
      fixable_by_host: fixableByHost,
      waiting_by_host: waitingByHost,
    },
    kev_totals: kevTotals,
    fixes,
    blocks,
    ...(hostId ? { waiting_vulns: [] } : {}),
  }
}

function seedClientWith(hosts: HostRow[], images: ImageRow[], findings: FindingRow[], vulns: VulnRow[]) {
  const qc = createTestQueryClient()
  qc.setQueryDefaults(["model"], { gcTime: Infinity })
  const model = build(hosts, images, findings, vulns, new Map(), false)
  qc.setQueryData(["model"], model)
  qc.setQueryData(["hosts"], hosts)
  qc.setQueryData(["images"], images)
  qc.setQueryData(["patch", 0, ""], patchFromModel(model))
  for (const h of hosts) qc.setQueryData(["patch", h.id, ""], patchFromModel(model, h.id))
  qc.setQueryData(["system"], SYSTEM)
  qc.setQueryData(["me"], { authenticated: true, auth_enabled: true })
  return { qc, model }
}

function seededClient() {
  return seedClientWith([HOST], [IMAGE], FINDINGS, VULNS).qc
}

function stubApi() {
  vi.stubGlobal(
    "fetch",
    vi.fn().mockImplementation(async (url: string) => {
      if (url.startsWith("/api/v1/packages")) {
        return new Response(
          JSON.stringify({
            items: [{ name: "libssl3", version: "3.0.11-1~deb12u2", pkg_type: "deb", purl: "pkg:deb/debian/libssl3@3.0.11-1~deb12u2", hosts: 1, vulns: 1, total: 1, fixable: 1, kev: 1, targets: [{ host_id: 1, host_name: "web-01", target_id: 10, target_name: "/" }], critical: 1, high: 0, medium: 0, low: 0, negligible: 0, unknown: 0 }],
            total: 1,
            page: 1,
            size: 50,
            index_status: { total: 1, indexed: 1, pending: 0, failed: 0 },
          }),
          { status: 200 },
        )
      }
      if (url.startsWith("/api/v1/patch/advisories")) return new Response(JSON.stringify({ advisories: [], remaining: [] }), { status: 200 })
      if (url.startsWith("/api/v1/eol")) return new Response(JSON.stringify({ hosts: [], targets: [] }), { status: 200 })
      if (url.startsWith("/api/v1/trends")) return new Response("[]", { status: 200 })
      if (url.startsWith("/api/v1/triage")) return new Response(JSON.stringify({ items: [], total: 0, page: 1, size: 50 }), { status: 200 })
      if (url.startsWith("/api/v1/scans")) return new Response(JSON.stringify({ items: [], total: 0, page: 1, size: 50 }), { status: 200 })
      if (url.startsWith("/api/v1/events")) return new Response(JSON.stringify({ items: [], total: 0, page: 1, size: 50 }), { status: 200 })
      if (url.startsWith("/api/v1/targets")) return new Response(JSON.stringify({ items: [], total: 0, page: 1, size: 50 }), { status: 200 })
      return new Response(JSON.stringify(SYSTEM), { status: 200 })
    }),
  )
}

describe("Main console pages and Shell", () => {
  afterEach(() => {
    vi.unstubAllGlobals()
    useStore.setState({ commandOpen: false, plan: [], stay: [] })
  })

  it("renders PatchPage with Shell navigation and displays open fixes", async () => {
    stubApi()
    const user = userEvent.setup()
    const qc = seededClient()
    qc.setQueryData(["me"], { authenticated: true, auth_enabled: true })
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
    stubApi()
    const user = userEvent.setup()

    const r1 = renderWithProviders(<FindingsPage />, { queryClient: seededClient(), initialEntries: ["/findings"] })
    expect(screen.getByRole("heading", { name: "Findings" })).toBeInTheDocument()
    expect(screen.getByText(/CVE-2026-0001/)).toBeInTheDocument()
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
    stubApi()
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
    stubApi()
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
    const qc = createTestQueryClient()
    qc.setQueryData(["model"], build([HOST, host2], [IMAGE], [FINDINGS[0], finding2], VULNS, new Map(), false))
    qc.setQueryData(["system"], SYSTEM)
    qc.setQueryData(["me"], { authenticated: true, auth_enabled: true })

    renderWithProviders(
      <Routes>
        <Route path="/findings/:id?" element={<FindingsPage />} />
      </Routes>,
      { queryClient: qc, initialEntries: ["/findings"] },
    )

    // Both vulnerabilities shown initially
    expect(screen.getByText("Remote code execution in OpenSSL")).toBeInTheDocument()
    expect(screen.getByText("Denial of service in nginx")).toBeInTheDocument()

    // Smart queue: Known exploited narrows to CVE-2026-0001 only
    const queues = screen.getByRole("list", { name: "Queues" })
    await user.click(within(queues).getByRole("button", { name: /Known exploited/ }))
    expect(screen.getByText("Remote code execution in OpenSSL")).toBeInTheDocument()
    expect(screen.queryByText("Denial of service in nginx")).not.toBeInTheDocument()

    // Back to Needs action
    await user.click(within(queues).getByRole("button", { name: /Needs action/ }))
    expect(screen.getByText("Denial of service in nginx")).toBeInTheDocument()

    // Multi-select Ecosystem: check Debian and Ubuntu, then add Alpine
    await user.click(screen.getByRole("checkbox", { name: "Filter ecosystem Debian and Ubuntu" }))
    expect(screen.getByText("Remote code execution in OpenSSL")).toBeInTheDocument()
    expect(screen.queryByText("Denial of service in nginx")).not.toBeInTheDocument()

    await user.click(screen.getByRole("checkbox", { name: "Filter ecosystem Alpine" }))
    expect(screen.getByText("Remote code execution in OpenSSL")).toBeInTheDocument()
    expect(screen.getByText("Denial of service in nginx")).toBeInTheDocument()

    // Export CSV link carries comma-separated pkg_type=deb,apk
    const csvLink = screen.getByRole("link", { name: "Export as CSV" })
    expect(csvLink.getAttribute("href")).toContain("pkg_type=deb%2Capk")

    // Multi-select Group: filter to edge only
    await user.click(screen.getByRole("checkbox", { name: "Filter group edge" }))
    expect(screen.queryByText("Remote code execution in OpenSSL")).not.toBeInTheDocument()
    expect(screen.getByText("Denial of service in nginx")).toBeInTheDocument()
  })

  it("filters ImagesPage with left rail smart queues and multi-select state/registry facets", async () => {
    stubApi()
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
    renderWithProviders(<PackagesPage />, { queryClient: seededClient(), initialEntries: ["/packages"] })
    expect((await screen.findAllByText("libssl3")).length).toBeGreaterThanOrEqual(1)

    await user.click(screen.getByRole("checkbox", { name: "Filter ecosystem Debian and Ubuntu" }))
    await user.click(screen.getByRole("checkbox", { name: "Filter ecosystem Alpine" }))
    await vi.waitFor(() => expect(requested.some((u) => u.includes("pkg_type=deb%2Capk"))).toBe(true))

    const queues = screen.getByRole("list", { name: "Queues" })
    await user.click(within(queues).getByRole("button", { name: "With findings" }))
    await vi.waitFor(() => expect(requested.some((u) => u.includes("vulnerable=true"))).toBe(true))
  })

  it("filters HostsPage with left rail smart queues and multi-select health and kind facets", async () => {
    stubApi()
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
      { queryClient: seededClient(), initialEntries: ["/activity/logs"] },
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
    stubApi()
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
    stubApi()
    const quietHost: HostRow = { ...HOST, id: 2, name: "db-01", group: "empty-grp" }
    const otherQuietHost: HostRow = { ...HOST, id: 3, name: "db-02", group: "hidden-empty-grp" }
    const qc = createTestQueryClient()
    qc.setQueryData(["model"], build([HOST, quietHost, otherQuietHost], [IMAGE], FINDINGS, VULNS, new Map(), false))
    qc.setQueryData(["system"], SYSTEM)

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
    stubApi()
    const user = userEvent.setup()
    const imgA: ImageRow = { ...IMAGE, name: "app", repository: "app", tag: "1.0", ref: "app:1.0", hosts: [{ id: 1, name: "web-01", target_id: 2, containers: ["app-a"] }] }
    const imgB: ImageRow = { ...IMAGE, name: "app", repository: "app", tag: "latest", ref: "app:latest", hosts: [{ id: 1, name: "web-01", target_id: 2, containers: ["app-b"] }] }
    const sharedFinding: FindingRow = { ...FINDINGS[0], id: 901, target_id: 2, target_name: "app:1.0" }
    const { qc, model } = seedClientWith([HOST], [imgA, imgB], [sharedFinding], [VULNS[0]])
    expect(model.fixes).toHaveLength(2)
    useStore.setState({ plan: model.fixes.map((f) => f.id), stay: [] })

    renderWithProviders(<PatchPage />, { queryClient: qc, initialEntries: ["/"] })
    await user.click(screen.getByRole("tab", { name: "2 ticked" }))
    expect(await screen.findByText(/Plus up to 1 finding in updated images/i)).toBeInTheDocument()
  })

  it("filters FindingsPage by decision status from the rail and preserves literal commas in group names", async () => {
    stubApi()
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
    const qc = createTestQueryClient()
    qc.setQueryData(["model"], build([HOST, commaHost], [IMAGE], [...FINDINGS, ignoredFinding, commaFinding], extraVulns, new Map(), false))
    qc.setQueryData(["system"], SYSTEM)

    renderWithProviders(
      <Routes>
        <Route path="/findings/:id?" element={<FindingsPage />} />
      </Routes>,
      { queryClient: qc, initialEntries: ["/findings"] },
    )

    const rail = screen.getByRole("complementary", { name: "Filters" })
    // Default Active hides ignored CVE-2026-8888
    expect(screen.queryByText(/CVE-2026-8888/)).not.toBeInTheDocument()

    // Select a group containing a comma
    await user.click(within(rail).getByRole("checkbox", { name: /Filter group prod,east/i }))
    expect(screen.getByText(/CVE-2026-7777/)).toBeInTheDocument()
    expect(screen.queryByText(/CVE-2026-0001/)).not.toBeInTheDocument()
    const exportLink = screen.getByRole("link", { name: "Export as CSV" })
    expect(exportLink.getAttribute("href")).toContain("group=prod%2Ceast")

    // Switch Status to Ignored from the rail
    const statusTrigger = within(rail).getByRole("combobox", { name: "Status" })
    statusTrigger.focus()
    await user.keyboard("{ArrowDown}")
    await user.click(await screen.findByRole("option", { name: "Ignored" }))
    expect(await screen.findByText(/CVE-2026-8888/)).toBeInTheDocument()
    expect(screen.queryByText(/CVE-2026-7777/)).not.toBeInTheDocument()
    expect(exportLink.getAttribute("href")).toContain("status=ignored")
    expect(exportLink.getAttribute("href")).toContain("group=prod%2Ceast")
  })

  it("filters FindingsPage by First seen (30d/90d) and granular Fix state facets", async () => {
    stubApi()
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
    const qc = createTestQueryClient()
    qc.setQueryData(["model"], build([HOST], [IMAGE], [recentWontFix, oldNotFixed], extraVulns, new Map(), false))
    qc.setQueryData(["system"], SYSTEM)

    renderWithProviders(
      <Routes>
        <Route path="/findings/:id?" element={<FindingsPage />} />
      </Routes>,
      { queryClient: qc, initialEntries: ["/findings"] },
    )

    const rail = screen.getByRole("complementary", { name: "Filters" })
    expect(screen.getByText(/CVE-2026-4101/)).toBeInTheDocument()
    expect(screen.getByText(/CVE-2026-4102/)).toBeInTheDocument()

    // First seen: New in 30 days narrows to the 15-day-old finding
    const firstSeenTrigger = within(rail).getByRole("combobox", { name: "First seen" })
    firstSeenTrigger.focus()
    await user.keyboard("{ArrowDown}")
    await user.click(await screen.findByRole("option", { name: "New in 30 days" }))
    expect(screen.getByText(/CVE-2026-4101/)).toBeInTheDocument()
    expect(screen.queryByText(/CVE-2026-4102/)).not.toBeInTheDocument()
    const exportLink = screen.getByRole("link", { name: "Export as CSV" })
    expect(exportLink.getAttribute("href")).toContain("new_days=30")

    // Switch back to Any time, then select Won't fix in Fix state facet
    firstSeenTrigger.focus()
    await user.keyboard("{ArrowDown}")
    await user.click(await screen.findByRole("option", { name: "Any time" }))
    await user.click(within(rail).getByRole("checkbox", { name: /Filter fix state Will not be fixed/i }))
    expect(screen.getByText(/CVE-2026-4101/)).toBeInTheDocument()
    expect(screen.queryByText(/CVE-2026-4102/)).not.toBeInTheDocument()
    expect(exportLink.getAttribute("href")).toContain("fix=wont-fix")
  })

  it("keeps Fix state choices visible when matching findings exist only under Ignored status", async () => {
    stubApi()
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
    const qc = createTestQueryClient()
    qc.setQueryData(["model"], build([HOST], [IMAGE], [FINDINGS[0], ignoredWontFix], extraVulns, new Map(), false))
    qc.setQueryData(["system"], SYSTEM)

    renderWithProviders(
      <Routes>
        <Route path="/findings/:id?" element={<FindingsPage />} />
      </Routes>,
      { queryClient: qc, initialEntries: ["/findings"] },
    )

    const rail = screen.getByRole("complementary", { name: "Filters" })
    expect(within(rail).queryByRole("checkbox", { name: /Filter fix state Will not be fixed/i })).not.toBeInTheDocument()

    const statusTrigger = within(rail).getByRole("combobox", { name: "Status" })
    statusTrigger.focus()
    await user.keyboard("{ArrowDown}")
    await user.click(await screen.findByRole("option", { name: "Ignored" }))

    const wontFixBox = await within(rail).findByRole("checkbox", { name: /Filter fix state Will not be fixed/i })
    await user.click(wontFixBox)
    expect(screen.getByText(/CVE-2026-4103/)).toBeInTheDocument()
  })

  it("keeps selected zero-count ecosystems visible and uncheckable across status switches", async () => {
    stubApi()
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
    const qc = createTestQueryClient()
    qc.setQueryData(["model"], build([HOST], [IMAGE], [activeNpm, ignoredDeb], extraVulns, new Map(), false))
    qc.setQueryData(["system"], SYSTEM)

    renderWithProviders(
      <Routes>
        <Route path="/findings/:id?" element={<FindingsPage />} />
      </Routes>,
      { queryClient: qc, initialEntries: ["/findings"] },
    )

    const rail = screen.getByRole("complementary", { name: "Filters" })
    await user.click(within(rail).getByRole("checkbox", { name: /Filter ecosystem npm/i }))
    expect(screen.getByText(/CVE-2026-4104/)).toBeInTheDocument()

    const statusTrigger = within(rail).getByRole("combobox", { name: "Status" })
    statusTrigger.focus()
    await user.keyboard("{ArrowDown}")
    await user.click(await screen.findByRole("option", { name: "Ignored" }))

    // Status chip matches rail label and selected npm ecosystem stays visible & checked so user can untick it
    expect(screen.getByText("Status: Ignored")).toBeInTheDocument()
    const npmBox = within(rail).getByRole("checkbox", { name: /Filter ecosystem npm/i })
    expect(npmBox).toBeChecked()
    await user.click(npmBox)
    expect(screen.getByText(/CVE-2026-4105/)).toBeInTheDocument()
  })

  it("highlights Fixes tab for legacy /hosts/:id?tab=findings and preserves Packages scope on findings links", async () => {
    stubApi()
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

  it("summarizes scanner status across ready, scanning, updating, and error states", () => {
    expect(readScanner(SYSTEM).level).toBe("ok")
    expect(readScanner({ ...SYSTEM, queue: { ...SYSTEM.queue, queued: 2, running: 1 } }).level).toBe("busy")
    expect(readScanner({ ...SYSTEM, scanner: { ...SYSTEM.scanner, db_error: "offline" } }).level).toBe("error")
  })
})
