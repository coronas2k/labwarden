import { useEffect, useMemo, useRef } from "react"
import { queryOptions, useQuery, useQueryClient, useSuspenseQuery } from "@tanstack/react-query"
import { api, type EOLInfo, type FindingRow, type HostRow, type ImageRow, type List, type SystemInfo, type TriageStatus, type VulnRow } from "@/lib/api"
import { absolute, command, libraryLine, remark } from "@/lib/shell"
import { clears, compareVersions, isOsPackage, resolveUpgrade } from "@/lib/version"
import { useStore } from "@/lib/store"

export type Severity = "critical" | "high" | "medium" | "low" | "negligible" | "unknown"
export const SEVERITIES: Severity[] = ["critical", "high", "medium", "low", "negligible", "unknown"]
export type Counts = Record<Severity, number>
export const DAY = 86_400_000

export interface Advisory {
  /** The scanner's id; links and decisions use it. */
  id: string
  /** The CVE where one is known: the name people search for. */
  label: string
  title: string
  severity: Severity
  cvss: number
  epss: number
  epssPct: number
  risk: number
  kev: boolean
  aliases: string[]
}
export interface Finding {
  id: number
  adv: Advisory
  host: HostRow
  row: FindingRow
  image?: ImageRow
  firstSeen: number
  status: TriageStatus
  fixId: string | null
  /** Why there is nothing to install; set when fixId is null. */
  stuck: Stuck | null
}
export type Stuck = "eol" | "image" | "waiting" | "wontfix" | "unknown"

export interface Vuln {
  adv: Advisory
  findings: Finding[]
  hosts: HostRow[]
  packages: string[]
  fixable: boolean
  firstSeen: number
  status: TriageStatus
  /** Findings that still count: open or acknowledged. */
  open: number
}

export interface Piece {
  name: string
  installed: string
  to: string
  stay?: string
  path: string
  findings: Finding[]
}
/** One job on one machine or image. */
export interface Item {
  key: string
  host: HostRow
  target: string
  pieces: Piece[]
}
export type FixKind = "os" | "app" | "binary" | "image" | "rebuild"
/** One row of work. Every finding belongs to at most one fix, so effects add up. */
export interface Fix {
  id: string
  kind: FixKind
  name: string
  type: string
  items: Item[]
  hosts: HostRow[]
  packages: string[]
  from: string
  to: string
  stay?: string
  image?: ImageRow
  /** Everything the full upgrade clears. */
  findings: Finding[]
  /** What the upgrade within the installed major clears. */
  stayFindings: Finding[]
  kev: number
  counts: Counts
}
/** Findings nobody can install a fix for yet, by what they wait on. */
export interface Block {
  id: string
  reason: Stuck
  name: string
  detail: string
  hosts: HostRow[]
  packages: string[]
  findings: Finding[]
  kev: number
  counts: Counts
  eol?: EOLInfo
}
export interface Model {
  loadedAt: number
  hosts: HostRow[]
  hostByName: Map<string, HostRow>
  groups: string[]
  images: ImageRow[]
  findings: Finding[]
  active: Finding[]
  byHost: Map<number, Finding[]>
  vulns: Vuln[]
  vulnById: Map<string, Vuln>
  fixes: Fix[]
  fixById: Map<string, Fix>
  blocks: Block[]
  partial: boolean
}

export const zero = (): Counts => ({ critical: 0, high: 0, medium: 0, low: 0, negligible: 0, unknown: 0 })
export function countSeverity(items: { adv: Advisory }[]): Counts {
  const c = zero()
  for (const f of items) c[f.adv.severity]++
  return c
}
export const sevRank = (s: Severity) => SEVERITIES.length - SEVERITIES.indexOf(s)
export const isActive = (s: TriageStatus) => s === "open" || s === "acknowledged"
const kevs = (fs: Finding[]) => new Set(fs.filter((f) => f.adv.kev).map((f) => f.adv.id)).size
const uniq = <T,>(a: T[]) => [...new Set(a)]

// Distribution texts are paragraphs. A title is their first sentence.
export function titleOf(description: string, fallback: string) {
  const text = description.replace(/^Issue summary:\s*/i, "").replace(/\s+/g, " ").trim()
  if (!text) return fallback
  const first = /^.{12,}?[.!?](?=\s|$)/.exec(text)?.[0].replace(/\.$/, "") ?? text
  return first.length <= 130 ? first : `${first.slice(0, 127).replace(/\s+\S*$/, "")}…`
}

/** Lists arrive as JSON arrays or comma-separated text. */
export function splitList(s: string): string[] {
  if (!s) return []
  try {
    const j: unknown = JSON.parse(s)
    if (Array.isArray(j)) return j.filter((x): x is string => typeof x === "string")
  } catch {
    /* not JSON */
  }
  return s.split(",").map((x) => x.trim()).filter(Boolean)
}

const PAGE_SIZE = 500
const MAX_PAGES = 40
const CONCURRENCY = 2

export async function fetchAll<T>(path: string, params: Record<string, string> = {}, signal?: AbortSignal): Promise<{ items: T[]; truncated: boolean }> {
  const first = await api.get<List<T>>(path, { ...params, page: 1, size: PAGE_SIZE }, signal)
  const totalPages = Math.max(1, Math.ceil(first.total / PAGE_SIZE))
  const pages = Math.min(totalPages, MAX_PAGES)
  const items = [...first.items]
  for (let start = 2; start <= pages; start += CONCURRENCY) {
    if (signal?.aborted) throw signal.reason ?? new DOMException("Aborted", "AbortError")
    const batch = Array.from({ length: Math.min(CONCURRENCY, pages - start + 1) }, (_, i) =>
      api.get<List<T>>(path, { ...params, page: start + i, size: PAGE_SIZE }, signal),
    )
    for (const r of await Promise.all(batch)) items.push(...r.items)
  }
  return { items, truncated: totalPages > MAX_PAGES }
}

export async function everything<T>(path: string, params: Record<string, string> = {}, signal?: AbortSignal): Promise<T[]> {
  return (await fetchAll<T>(path, params, signal)).items
}

const sourceName = (f: FindingRow) => {
  // "upstream=glibc", or "upstream=util-linux%402.38.1-5" when versions differ.
  const upstream = /[?&]upstream=([^&]+)/.exec(f.purl)?.[1]
  return upstream ? upstream.replace(/(?:%40|@).*/, "") : f.pkg_name
}
const base = (path: string) => path.split("/").filter(Boolean).at(-1) ?? path
export const imageKey = (i: ImageRow) => `${i.repository}|${i.tag}|${i.pinned_digest}|${i.digest || i.image_id}`
export const imageNewest = (i: ImageRow) => i.newest_in_major || i.newest_tag
/** A newer major version, when the suggested update stays below it. */
export const imageMajor = (i: ImageRow) => (i.newest_in_major && i.newest_tag !== i.newest_in_major ? i.newest_tag : "")
/** No scan is linked to it yet, so "0 findings" would be a guess. */
export const imageScanned = (i: ImageRow) => i.total > 0 || i.hosts.some((h) => h.target_id)

export function build(hosts: HostRow[], images: ImageRow[], rows: FindingRow[], vulnRows: VulnRow[], ended: Map<number, EOLInfo>, partial = false): Model {
  const hostById = new Map(hosts.map((h) => [h.id, h]))
  const imagesByTarget = new Map<number, ImageRow[]>()
  for (const i of images)
    for (const h of i.hosts)
      if (h.target_id) {
        const list = imagesByTarget.get(h.target_id) ?? []
        if (!list.includes(i)) list.push(i)
        imagesByTarget.set(h.target_id, list)
      }
  const advById = new Map(
    vulnRows.map((v): [string, Advisory] => {
      const cve = /CVE-\d{4}-\d+/.exec(v.aliases)?.[0]
      return [v.id, { id: v.id, label: v.id.startsWith("CVE-") ? v.id : (cve ?? v.id), title: titleOf(v.description, v.id), severity: v.severity.toLowerCase() as Severity, cvss: v.cvss, epss: v.epss, epssPct: v.epss_pct, risk: v.risk, kev: v.kev, aliases: splitList(v.aliases).filter((a) => a !== v.id) }]
    }),
  )
  const findings = rows.flatMap((row): Finding[] => {
    const host = hostById.get(row.host_id)
    if (!host) return []
    const adv = advById.get(row.vuln_id) ?? { id: row.vuln_id, label: row.vuln_id, title: row.vuln_id, severity: row.severity.toLowerCase() as Severity, cvss: row.cvss, epss: row.epss, epssPct: 0, risk: row.risk, kev: row.kev, aliases: [] }
    const linked = imagesByTarget.get(row.target_id) ?? []
    const actionable = linked.filter((i) => i.status === "outdated" || i.status === "local")
    const image = actionable[0] ?? linked[0]
    const fixed = row.fix_state === "fixed" && row.fix_versions !== ""
    let fixId: string | null = null
    let stuck: Stuck | null = null
    if (fixed && (linked.length > 0 || host.kind === "central")) {
      // Packages inside an image change only with the image.
      if (actionable.length > 0) fixId = `image:${imageKey(actionable[0])}`
      else stuck = "image"
    } else if (fixed) {
      if (isOsPackage(row.pkg_type)) fixId = `os:${row.pkg_type}:${sourceName(row)}`
      else if (row.pkg_type === "go-module") fixId = `binary:${row.location}`
      else fixId = `app:${row.pkg_type}:${row.pkg_name}`
    } else if (ended.has(row.target_id) && isOsPackage(row.pkg_type)) stuck = "eol"
    else stuck = row.fix_state === "wont-fix" ? "wontfix" : row.fix_state === "not-fixed" ? "waiting" : "unknown"
    return [{ id: row.id, adv, host, row, image, firstSeen: Date.parse(row.first_seen), status: row.status, fixId, stuck }]
  })
  const active = findings.filter((f) => isActive(f.status))

  const vulns = [...Map.groupBy(findings, (f) => f.adv.id).values()]
    .map((fs): Vuln => {
      const act = fs.filter((f) => isActive(f.status))
      return {
        adv: fs[0].adv,
        findings: fs,
        hosts: uniq(fs.map((f) => f.host)),
        packages: uniq(fs.map((f) => f.row.pkg_name)),
        fixable: act.some((f) => f.fixId),
        firstSeen: Math.min(...fs.map((f) => f.firstSeen)),
        status: (act[0] ?? fs[0]).status,
        open: act.length,
      }
    })
    .sort((a, b) => Number(b.adv.kev) - Number(a.adv.kev) || sevRank(b.adv.severity) - sevRank(a.adv.severity) || b.adv.epss - a.adv.epss)

  const fixGroups = new Map<string, { fs: Finding[]; image?: ImageRow }>()
  for (const f of active) {
    if (!f.fixId) continue
    const linked = (imagesByTarget.get(f.row.target_id) ?? []).filter((i) => i.status === "outdated" || i.status === "local")
    if (linked.length > 0) {
      for (const img of linked) {
        const id = `image:${imageKey(img)}`
        const g = fixGroups.get(id) ?? { fs: [], image: img }
        g.fs.push(f)
        fixGroups.set(id, g)
      }
    } else {
      const g = fixGroups.get(f.fixId) ?? { fs: [] }
      g.fs.push(f)
      fixGroups.set(f.fixId, g)
    }
  }
  const fixes = [...fixGroups].map(([id, { fs, image }]) => toFix(id, fs, image))
  fixes.sort((a, b) => b.kev - a.kev || b.counts.critical - a.counts.critical || b.findings.length - a.findings.length || a.name.localeCompare(b.name))

  const blocks = [...Map.groupBy(active.filter((f) => f.stuck), (f) => (f.stuck === "eol" ? `eol:${f.row.target_id}` : f.stuck === "image" ? `image:${f.row.target_id}` : `${f.stuck}:${sourceName(f.row)}`))].map(([id, fs]): Block => {
    const f = fs[0]
    const eol = f.stuck === "eol" ? ended.get(f.row.target_id) : undefined
    const whole = f.stuck === "eol" || f.stuck === "image"
    return {
      id,
      reason: f.stuck!,
      name: whole ? (f.row.target_name === "/" ? f.host.name : f.row.target_name) : sourceName(f.row),
      detail: eol ? `${distroName(eol.product)} ${eol.cycle}` : uniq(fs.map((x) => x.row.pkg_version)).join(", "),
      hosts: uniq(fs.map((x) => x.host)),
      packages: uniq(fs.map((x) => x.row.pkg_name)),
      findings: fs,
      kev: kevs(fs),
      counts: countSeverity(fs),
      eol,
    }
  })
  blocks.sort((a, b) => b.kev - a.kev || b.counts.critical - a.counts.critical || b.counts.high - a.counts.high || b.findings.length - a.findings.length)

  return {
    loadedAt: Date.now(),
    hosts,
    hostByName: new Map(hosts.map((h) => [h.name, h])),
    groups: uniq(hosts.map((h) => h.group)).sort(),
    images,
    findings,
    active,
    byHost: Map.groupBy(active, (f) => f.host.id),
    vulns,
    vulnById: new Map(vulns.map((v) => [v.adv.id, v])),
    fixes,
    fixById: new Map(fixes.map((f) => [f.id, f])),
    blocks,
    partial,
  }
}

function toFix(id: string, fs: Finding[], explicitImage?: ImageRow): Fix {
  const { row } = fs[0]
  const image = explicitImage ?? fs[0].image
  const kind: FixKind = image ? (image.status === "local" ? "rebuild" : "image") : id.startsWith("os:") ? "os" : id.startsWith("binary:") ? "binary" : "app"
  const items = [...Map.groupBy(fs, (f) => f.row.target_id).values()].map((of): Item => ({
    key: `${of[0].row.target_id}`,
    host: of[0].host,
    target: of[0].row.target_name,
    pieces: [...Map.groupBy(of, (f) => `${f.row.pkg_name}\n${f.row.pkg_version}\n${f.row.location}`).values()].map((p): Piece => {
      const r = p[0].row
      const up = resolveUpgrade(r.pkg_version, p.map((f) => f.row.fix_versions), r.pkg_type)
      return { name: r.pkg_name, installed: r.pkg_version, to: up?.full ?? r.fix_versions, stay: up?.stay, path: r.location, findings: p }
    }),
  }))
  const pieces = items.flatMap((i) => i.pieces)
  const several = (vs: string[]) => { const u = uniq(vs); return u.length === 1 ? u[0] : `${u.length} versions` }
  const stayable = kind === "app" && pieces.every((p) => p.stay)
  const stay = stayable ? several(pieces.map((p) => p.stay!)) : undefined
  return {
    id,
    kind,
    name: image ? image.name : kind === "os" ? sourceName(row) : kind === "binary" ? base(row.location) : row.pkg_name,
    type: image ? "image" : row.pkg_type,
    items,
    hosts: uniq(fs.map((f) => f.host)),
    packages: uniq(fs.map((f) => f.row.pkg_name)),
    from: image ? image.tag || "untagged" : kind === "binary" ? `${uniq(pieces.map((p) => p.name)).length} Go modules` : several(pieces.map((p) => p.installed.replace(/^\d+:/, ""))),
    to: image ? (kind === "rebuild" ? "Rebuild" : imageNewest(image) || "Newer build") : kind === "binary" ? "A newer build" : several(pieces.map((p) => p.to.replace(/^\d+:/, ""))),
    stay,
    image,
    findings: fs,
    stayFindings: stayable ? pieces.flatMap((p) => p.findings.filter((f) => clears(p.stay!, f.row.fix_versions, f.row.pkg_type))) : [],
    kev: kevs(fs),
    counts: countSeverity(fs),
  }
}

export const modelQuery = queryOptions({
  queryKey: ["model"],
  queryFn: async ({ signal }) => {
    const [hosts, images, eol] = await Promise.all([
      fetchAll<HostRow>("/hosts", { sort: "name", order: "asc" }, signal),
      fetchAll<ImageRow>("/images", {}, signal),
      api.get<EolOverview>("/eol", undefined, signal),
    ])
    // Fetch heavy lists sequentially so one tab never saturates SQLite's reader pool.
    const findings = await fetchAll<FindingRow>("/findings", { status: "all" }, signal)
    const vulns = await fetchAll<VulnRow>("/vulnerabilities", { status: "all" }, signal)
    const ended = new Map(eol.targets.filter((t) => t.eol.state === "eol").map((t) => [t.id, t.eol]))
    const partial = hosts.truncated || images.truncated || findings.truncated || vulns.truncated
    return build(hosts.items, images.items, findings.items, vulns.items, ended, partial)
  },
  staleTime: Infinity,
  refetchOnWindowFocus: false,
})
export interface EolOverview {
  hosts: { id: number; name: string; os: string; eol: EOLInfo }[]
  targets: { id: number; name: string; distro: string; host_id: number; host_name: string; eol: EOLInfo }[]
}
/** Suspends until loaded; the shell shows the skeleton. */
export const useModel = (): Model => useSuspenseQuery(modelQuery).data
export const systemQuery = queryOptions({ queryKey: ["system"], queryFn: ({ signal }) => api.get<SystemInfo>("/system", undefined, signal), refetchInterval: (q) => { const s = q.state.data?.queue; return s && s.queued + s.running + s.image_checks > 0 ? 5_000 : 30_000 } })
export const useSystem = () => useQuery(systemQuery)

/** Refresh server-backed dashboard caches only when data_version advances. */
export function useDataSync() {
  const qc = useQueryClient()
  const system = useSystem()
  const version = system.data?.data_version
  const seen = useRef<number | undefined>(undefined)
  useEffect(() => {
    if (version === undefined) return
    if (seen.current === undefined) {
      seen.current = version
      return
    }
    if (version === seen.current) return
    seen.current = version
    for (const key of [["hosts"], ["images"], ["patch"], ["patch-advisories"], ["eol"], ["model"]] as const) {
      if (qc.isFetching({ queryKey: key }) === 0) void qc.invalidateQueries({ queryKey: key })
    }
  }, [version, system.dataUpdatedAt, qc])
}

/** A fix with the reader's choice applied: the full upgrade, or the same major. */
export interface Chosen extends Fix {
  staying: boolean
  target: string
  clears: Finding[]
  /** Replacement image has not been scanned yet, so cleared findings are unconfirmed. */
  unconfirmed: boolean
}
export function useChosen(): Chosen[] {
  const { fixes } = useModel()
  const stay = useStore((s) => s.stay)
  return useMemo(() => fixes.map((f) => { const staying = Boolean(f.stay) && stay.includes(f.id); return { ...f, staying, target: staying ? f.stay! : f.to, clears: staying ? f.stayFindings : f.findings, unconfirmed: Boolean(f.image) } }), [fixes, stay])
}

const DISTRO: Record<string, string> = { "alpine-linux": "Alpine", debian: "Debian", ubuntu: "Ubuntu", rhel: "RHEL", "rocky-linux": "Rocky Linux", almalinux: "AlmaLinux", fedora: "Fedora", sles: "SLES", "amazon-linux": "Amazon Linux", "oracle-linux": "Oracle Linux" }
export const distroName = (product: string) => DISTRO[product] ?? product
/** "Debian GNU/Linux 12 (bookworm)" to "Debian 12". */
export const osName = (os: string) => os.replace(" GNU/Linux", "").replace(/ Linux(?= v?\d)/, "").replace(/\s*\(.*\)/, "") || "Unknown system"

// The lines a job needs on its machine.
export function linesFor(fix: Chosen, item: Item): string[] {
  const version = (p: Piece) => (fix.staying && p.stay ? p.stay : p.to)
  if (fix.image) {
    const i = fix.image
    const containers = uniq(i.hosts.filter((h) => h.id === item.host.id).flatMap((h) => h.containers)).join(", ")
    const ref = imageNewest(i) ? `${i.name}:${imageNewest(i)}` : ""
    if (fix.kind === "rebuild") return [remark(`Rebuild ${i.name}:${i.tag} on a current base image, then recreate its containers.`)]
    return [ref ? remark(`In the Compose file set image: ${ref}`) : remark(`${i.name}:${i.tag} has a newer build under the same tag.`), remark(`Then, in the Compose folder of ${containers || i.name}:`), "docker compose pull", "docker compose up -d"]
  }
  const names = uniq(item.pieces.map((p) => p.name))
  switch (fix.type) {
    case "deb":
      return [command(names, `sudo apt-get install --only-upgrade ${names.join(" ")}`)]
    case "apk":
      return [command(names, `sudo apk upgrade ${names.join(" ")}`)]
    case "rpm":
      return [command(names, `sudo dnf upgrade ${names.join(" ")}`)]
    case "python":
    case "npm":
      return item.pieces.map((p) => libraryLine(fix.type, p.name, version(p), p.path))
    case "go-module":
      return [remark(`Update ${absolute(item.pieces[0].path)}. A newer release of it brings the fixed Go modules.`)]
    default:
      return item.pieces.map((p) => remark(`Replace ${absolute(p.path)} (${p.installed}) with version ${version(p)}, then restart what uses it.`))
  }
}
export function runbook(fixes: Chosen[]): { host: HostRow; lines: string[] }[] {
  const by = new Map<number, { host: HostRow; apt: string[]; rest: string[] }>()
  for (const f of fixes)
    for (const i of f.items) {
      const e = by.get(i.host.id) ?? { host: i.host, apt: [], rest: [] }
      for (const l of linesFor(f, i)) (l.startsWith("sudo apt-get install --only-upgrade ") ? e.apt : e.rest).push(l)
      by.set(i.host.id, e)
    }
  const head = "sudo apt-get install --only-upgrade "
  return [...by.values()].map(({ host, apt, rest }) => ({ host, lines: [...(apt.length ? ["sudo apt-get update", head + apt.map((l) => l.slice(head.length)).join(" ")] : []), ...uniq(rest)] }))
}

export const sortVersions = (vs: string[], type: string) => [...vs].sort((a, b) => compareVersions(b, a, type))

// Agents up to v0.3.0 numbered themselves 3.x; later ones carry the release.
export function agentOutdated(host: string | undefined, current: string | undefined): boolean {
  const parse = (v?: string) => /^v?(\d+)\.(\d+)\.(\d+)/.exec(v?.trim() ?? "")?.slice(1).map(Number)
  const [h, c] = [parse(host), parse(current)]
  if (!h || !c) return false
  if (h[0] >= 3 && c[0] < 3) return true
  const i = h.findIndex((n, k) => n !== c[k])
  return i >= 0 && h[i] < c[i]
}
