import { afterEach, describe, expect, it, vi } from "vitest"
import {
  agentOutdated,
  distroName,
  imageKey,
  imageMajor,
  imageNewest,
  imageScanName,
  imageScanned,
  osName,
  splitList,
  titleOf,
} from "@/lib/model"
import { hostsQuery, imagesQuery, patchRunbook, vulnLabel, type ChosenPatchFix } from "@/lib/queries"
import type { HostRow, ImageRow } from "@/lib/api"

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

describe("model helpers and runbook generation", () => {
  afterEach(() => {
    vi.unstubAllGlobals()
  })

  it("normalizes titles, lists, distro names, OS names, image helpers, and vuln labels", () => {
    expect(titleOf("Issue summary: Buffer overflow in foo. Extra details.", "CVE-1")).toBe("Buffer overflow in foo")
    expect(titleOf("", "CVE-1")).toBe("CVE-1")
    expect(splitList('["CVE-1", "CVE-2"]')).toEqual(["CVE-1", "CVE-2"])
    expect(splitList("a, b , c")).toEqual(["a", "b", "c"])
    expect(distroName("debian 12")).toBe("Debian 12")
    expect(distroName("rocky 9")).toBe("Rocky Linux 9")
    expect(osName("Debian GNU/Linux 12 (bookworm)")).toBe("Debian 12")
    expect(imageKey(IMAGE)).toBe("nginx|1.25||sha256:abc")
    expect(imageKey({ ...IMAGE, digest: "", pinned_digest: "sha256:pin" })).toBe("nginx|1.25|sha256:pin|sha256:def")
    expect(imageNewest(IMAGE)).toBe("1.25.5")
    expect(imageNewest({ ...IMAGE, newest_in_major: "" })).toBe("1.27.3")
    expect(imageMajor(IMAGE)).toBe("1.27.3")
    expect(imageMajor({ ...IMAGE, newest_tag: "1.25.5", newest_in_major: "1.25.5" })).toBe("")
    expect(imageScanned(IMAGE)).toBe(true)
    expect(imageScanName({ ref: "nginx:1.27", name: "nginx" })).toBe("nginx:1.27")
    expect(imageScanName({ ref: "sha256:0123456789abcdef", name: "x" })).toBe("0123456789ab")
    expect(imageScanned({ total: 0, target_id: 0, hosts: [{ id: 1, name: "web-01", containers: ["proxy"], target_id: 20 }] })).toBe(true)
    expect(imageScanned({ total: 0, target_id: 0, hosts: [{ id: 1, name: "web-01", containers: ["proxy"] }] })).toBe(false)
    expect(vulnLabel("CVE-2026-0001", '["GHSA-1111"]')).toBe("CVE-2026-0001")
    expect(vulnLabel("GHSA-1111-2222", '["CVE-2026-0002"]')).toBe("CVE-2026-0002")
    expect(vulnLabel("GHSA-1111-2222", "")).toBe("GHSA-1111-2222")
  })

  it("loads all pages in hostsQuery and imagesQuery when fleet exceeds 500 rows", async () => {
    const fetchMock = vi.fn().mockImplementation(async (raw: string) => {
      const u = new URL(raw, "http://localhost")
      const page = Number(u.searchParams.get("page") || "1")
      if (u.pathname === "/api/v1/hosts") {
        const items = page === 1 ? [HOST] : [{ ...HOST, id: 2, name: "web-02" }]
        return new Response(JSON.stringify({ items, total: 2, page, size: 500 }), { status: 200 })
      }
      if (u.pathname === "/api/v1/images") {
        const items = page === 1 ? [IMAGE] : [{ ...IMAGE, tag: "1.26", digest: "sha256:xyz" }]
        return new Response(JSON.stringify({ items, total: 2, page, size: 500 }), { status: 200 })
      }
      return new Response(JSON.stringify({ items: [], total: 0, page: 1, size: 500 }), { status: 200 })
    })
    vi.stubGlobal("fetch", fetchMock)

    const hosts = await hostsQuery.queryFn!({ queryKey: hostsQuery.queryKey, signal: new AbortController().signal, meta: undefined } as never)
    expect(hosts.map((h) => h.name)).toEqual(["web-01", "web-02"])

    const images = await imagesQuery.queryFn!({ queryKey: imagesQuery.queryKey, signal: new AbortController().signal, meta: undefined } as never)
    expect(images.map((i) => i.tag)).toEqual(["1.25", "1.26"])
  })

  it("detects outdated agent versions including legacy 3.x numbering", () => {
    expect(agentOutdated("3.0.1", "0.6.0")).toBe(true)
    expect(agentOutdated("0.5.0", "0.6.0")).toBe(true)
    expect(agentOutdated("0.6.0", "0.6.0")).toBe(false)
    expect(agentOutdated("0.7.0", "0.6.0")).toBe(false)
    expect(agentOutdated(undefined, "0.6.0")).toBe(false)
  })

  it("generates host-grouped upgrade runbooks combining apt commands and container compose updates", () => {
    const osFix: ChosenPatchFix = {
      id: "os:deb:openssl",
      kind: "os",
      name: "openssl",
      type: "deb",
      from: "3.0.11-1~deb12u2",
      to: "3.0.17-1~deb12u2",
      unconfirmed: false,
      host_ids: [1],
      packages: ["libssl3"],
      count: 1,
      stay_count: 1,
      kev: 1,
      vuln_count: 1,
      stay_vuln_count: 1,
      counts: { critical: 1, high: 0, medium: 0, low: 0, negligible: 0, unknown: 0 },
      stay_counts: { critical: 1, high: 0, medium: 0, low: 0, negligible: 0, unknown: 0 },
      by_host: { 1: { count: 1, critical: 1, kev: true, counts: { critical: 1, high: 0, medium: 0, low: 0, negligible: 0, unknown: 0 } } },
      items: [{ host_id: 1, target_id: 10, target: "/", count: 1, pieces: [{ name: "libssl3", installed: "3.0.11-1~deb12u2", to: "3.0.17-1~deb12u2", path: "" }] }],
      staying: false,
      target: "3.0.17-1~deb12u2",
      activeCount: 1,
      activeVulnCount: 1,
      activeCounts: { critical: 1, high: 0, medium: 0, low: 0, negligible: 0, unknown: 0 },
      activeByHost: { 1: { count: 1, critical: 1, kev: true, counts: { critical: 1, high: 0, medium: 0, low: 0, negligible: 0, unknown: 0 } } },
      activeKEVClears: { "CVE-2026-0001": 1 },
    }
    const imgFix: ChosenPatchFix = {
      id: `image:${imageKey(IMAGE)}`,
      kind: "image",
      name: "nginx",
      type: "image",
      from: "1.25",
      to: "1.27.3",
      unconfirmed: true,
      image_key: imageKey(IMAGE),
      host_ids: [1],
      packages: ["nginx"],
      count: 1,
      stay_count: 1,
      kev: 0,
      vuln_count: 1,
      stay_vuln_count: 1,
      counts: { critical: 0, high: 1, medium: 0, low: 0, negligible: 0, unknown: 0 },
      stay_counts: { critical: 0, high: 1, medium: 0, low: 0, negligible: 0, unknown: 0 },
      by_host: { 1: { count: 1, critical: 0, kev: false, counts: { critical: 0, high: 1, medium: 0, low: 0, negligible: 0, unknown: 0 } } },
      items: [{ host_id: 1, target_id: 20, target: "nginx:1.25", count: 1, pieces: [{ name: "nginx", installed: "1.25", to: "1.27.3", path: "" }] }],
      staying: false,
      target: "1.27.3",
      activeCount: 1,
      activeVulnCount: 1,
      activeCounts: { critical: 0, high: 1, medium: 0, low: 0, negligible: 0, unknown: 0 },
      activeByHost: { 1: { count: 1, critical: 0, kev: false, counts: { critical: 0, high: 1, medium: 0, low: 0, negligible: 0, unknown: 0 } } },
      activeKEVClears: {},
    }

    const plan = patchRunbook([osFix, imgFix], new Map([[1, HOST]]), new Map([[imageKey(IMAGE), IMAGE]]))
    expect(plan).toHaveLength(1)
    expect(plan[0].host.name).toBe("web-01")
    expect(plan[0].lines).toContain("sudo apt-get update")
    expect(plan[0].lines.some((l) => l.includes("sudo apt-get install --only-upgrade libssl3"))).toBe(true)
    expect(plan[0].lines).toContain("docker compose pull")

    // A held package is upgraded by name all the same, so the plan says so first.
    const held = { ...osFix, items: osFix.items.map((i) => ({ ...i, pieces: i.pieces.map((p) => ({ ...p, held: true })) })) }
    const heldLines = patchRunbook([held], new Map([[1, HOST]]), new Map())[0].lines
    const at = heldLines.findIndex((l) => l.includes("On hold on this host") && l.endsWith("libssl3"))
    expect(at).toBeGreaterThanOrEqual(0)
    expect(heldLines[at + 1]).toContain("--only-upgrade libssl3")
    expect(plan[0].lines.join("\n")).not.toContain("On hold")

    // Rebuilt under the same tag: pull alone does nothing for a pinned image.
    const rebuilt = { ...IMAGE, newest_tag: "", newest_in_major: "", drift: true, upstream_digest: "sha256:new" }
    const lines = (image: typeof IMAGE) => patchRunbook([{ ...imgFix, image_key: imageKey(image), to: "Newer build" }], new Map([[1, HOST]]), new Map([[imageKey(image), image]]))[0].lines.join("\n")
    expect(lines({ ...rebuilt, pinned_digest: "sha256:old" })).toContain("set image: nginx:1.25@sha256:new")
    expect(lines(rebuilt)).not.toContain("@sha256")
  })
})
