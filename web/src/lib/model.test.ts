import { describe, expect, it, vi } from "vitest"
import {
  agentOutdated,
  build,
  distroName,
  fetchAll,
  imageKey,
  imageMajor,
  imageNewest,
  imageScanned,
  linesFor,
  osName,
  runbook,
  splitList,
  titleOf,
  type Chosen,
} from "@/lib/model"
import type { FindingRow, HostRow, ImageRow, VulnRow } from "@/lib/api"

const HOST: HostRow = {
  id: 1,
  name: "web-01",
  kind: "vm",
  group: "prod",
  ip: "10.0.0.10",
  os: "Debian GNU/Linux 12 (bookworm)",
  arch: "amd64",
  agent_version: "0.6.0",
  notes: "",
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
  fixable: 1,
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
    description: "Issue summary: Remote code execution in OpenSSL. Details follow.",
    aliases: '["GHSA-1111"]',
    packages: "openssl",
    hosts: 1,
    instances: 1,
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
    instances: 1,
    fixable: false,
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

describe("model helpers and build", () => {
  it("formats advisory titles, lists, distros, OS names, and image helpers", () => {
    expect(titleOf("Issue summary: Buffer overflow in foo. More text.", "CVE-1")).toBe("Buffer overflow in foo")
    expect(titleOf("", "CVE-1")).toBe("CVE-1")
    expect(splitList('["CVE-1","CVE-2"]')).toEqual(["CVE-1", "CVE-2"])
    expect(splitList("a, b")).toEqual(["a", "b"])
    expect(osName("Debian GNU/Linux 12 (bookworm)")).toBe("Debian 12")
    expect(distroName("alpine-linux")).toBe("Alpine")
    expect(imageKey(IMAGE)).toBe("nginx|1.25||sha256:abc")
    expect(imageNewest(IMAGE)).toBe("1.25.5")
    expect(imageMajor(IMAGE)).toBe("1.27.3")
    expect(imageScanned(IMAGE)).toBe(true)
  })

  it("compares agent versions including legacy 3.x numbering", () => {
    expect(agentOutdated("3.2.0", "0.6.0")).toBe(true)
    expect(agentOutdated("0.5.0", "0.6.0")).toBe(true)
    expect(agentOutdated("0.6.0", "0.6.0")).toBe(false)
    expect(agentOutdated("0.7.0", "0.6.0")).toBe(false)
  })

  it("builds fixes, coalesces apt commands, and marks outdated image updates", () => {
    const m = build([HOST], [IMAGE], FINDINGS, VULNS, new Map(), true)
    expect(m.partial).toBe(true)
    expect(m.fixes).toHaveLength(2)

    const osFix = m.fixes.find((f) => f.kind === "os")!
    expect(osFix.name).toBe("openssl")
    const imgFix = m.fixes.find((f) => f.kind === "image")!
    expect(imgFix.name).toBe("nginx")

    const chosenOs: Chosen = { ...osFix, staying: false, target: osFix.to, clears: osFix.findings, unconfirmed: false }
    const chosenImg: Chosen = { ...imgFix, staying: false, target: imgFix.to, clears: imgFix.findings, unconfirmed: true }
    expect(linesFor(chosenOs, osFix.items[0])).toEqual(["sudo apt-get install --only-upgrade libssl3"])
    expect(linesFor(chosenImg, imgFix.items[0])).toContain("docker compose pull")
    expect(runbook([chosenOs])[0].lines).toEqual(["sudo apt-get update", "sudo apt-get install --only-upgrade libssl3"])
  })

  it("keeps separate image patch tasks when two tags share one scanned target", () => {
    const imageB: ImageRow = {
      ...IMAGE,
      tag: "latest",
      ref: "nginx:latest",
      hosts: [{ id: 1, name: "web-01", target_id: 20, containers: ["edge-proxy"] }],
    }
    const m = build([HOST], [IMAGE, imageB], FINDINGS, VULNS, new Map())
    const imgFixes = m.fixes.filter((f) => f.kind === "image")
    expect(imgFixes).toHaveLength(2)
    expect(imgFixes.map((f) => f.from).sort()).toEqual(["1.25", "latest"])

    const latestFix = imgFixes.find((f) => f.from === "latest")!
    const chosenLatest: Chosen = { ...latestFix, staying: false, target: latestFix.to, clears: latestFix.findings, unconfirmed: true }
    expect(linesFor(chosenLatest, latestFix.items[0]).join("\n")).toContain("edge-proxy")
  })

  it("caps fetchAll at MAX_PAGES and sets truncated when total exceeds limit", async () => {
    const fetchMock = vi.fn().mockImplementation(async (url: string) => {
      const page = Number(new URL(url, "http://localhost").searchParams.get("page") ?? "1")
      return new Response(JSON.stringify({ items: [{ id: page }], total: 25000, page, size: 500 }), {
        status: 200,
        headers: { "Content-Type": "application/json" },
      })
    })
    vi.stubGlobal("fetch", fetchMock)
    try {
      const res = await fetchAll<{ id: number }>("/findings")
      expect(res.truncated).toBe(true)
      expect(res.items).toHaveLength(40)
      expect(fetchMock).toHaveBeenCalledTimes(40)
    } finally {
      vi.unstubAllGlobals()
    }
  })

  it("forwards AbortSignal in fetchAll and stops before subsequent batches when aborted", async () => {
    const ac = new AbortController()
    const fetchMock = vi.fn().mockImplementation(async (url: string, init?: RequestInit) => {
      const page = Number(new URL(url, "http://localhost").searchParams.get("page") ?? "1")
      expect(init?.signal).toBe(ac.signal)
      if (page === 1) ac.abort()
      return new Response(JSON.stringify({ items: [{ id: page }], total: 2000, page, size: 500 }), {
        status: 200,
        headers: { "Content-Type": "application/json" },
      })
    })
    vi.stubGlobal("fetch", fetchMock)
    try {
      await expect(fetchAll<{ id: number }>("/findings", {}, ac.signal)).rejects.toThrow()
      expect(fetchMock).toHaveBeenCalledTimes(1)
    } finally {
      vi.unstubAllGlobals()
    }
  })
})
