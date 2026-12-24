import { useEffect, useMemo, useRef, useState } from "react"
import { Link, useNavigate, useParams, useSearchParams } from "react-router"
import { keepPreviousData, useQuery } from "@tanstack/react-query"
import { Download, ShieldCheck, X } from "lucide-react"
import { ClosedFindingDetail, DecisionForm, FindingDetail, FIX_STATE, RemoveRule, ruleScope } from "@/components/finding"
import { csvList, ECO, Empty, Exploited, FilterTrigger, GroupPick, Inspector, Narrowed, Nothing, Notice, Paged, Pager, Pick, Rail, RailFacet, RailQueues, RailReset, Search, SEV, SevBars, SevCells, SevHeads, SevTag, SideSheet, SortHead, When, Workspace } from "@/components/parts"
import { Button } from "@/components/ui/button"
import { Checkbox } from "@/components/ui/checkbox"
import { useFilters, useMedia, usePaged, useSettled, type Filters } from "@/hooks"
import { cn } from "@/lib/utils"
import { qs, type FindingRow, type TriageRule } from "@/lib/api"
import { absolute } from "@/lib/shell"
import { countSeverity, DAY, everything, isActive, sevRank, useModel, type Finding, type Severity, type Vuln } from "@/lib/model"
import { date, epss, num, plural } from "@/lib/format"
import { TRIAGE } from "@/lib/store"

const NO_FIX = "not-fixed,wont-fix,unknown"
// The names the server uses, so the CSV export takes the same filters.
const KEYS = ["q", "status", "severity", "fix", "kev", "new_days", "host_id", "target_id", "pkg_type", "pkg_name", "pkg_version", "group", "location"]
const SIZE = 100
const DEFAULTS = { status: "active", sort: "severity" }

const hostSummary = (hosts: string[]) => (hosts.length <= 2 ? hosts.join(" and ") : `${num(hosts.length)} hosts`)
const vulnCount = (fs: Finding[]) => new Set(fs.map((x) => x.adv.id)).size

export function FindingsPage() {
  const view = useSearchParams()[0].get("view") ?? ""
  return view === "exceptions" ? <Exceptions /> : view === "hosts" ? <ByHost /> : view === "locations" ? <ByLocation /> : view === "places" ? <Places /> : <List />
}

/** The filters every view shares, applied to single findings as the server does. */
function useNarrowed(f: Filters) {
  const { findings } = useModel()
  const key = KEYS.map((k) => (k === "group" ? f.getAll("group").join("\x1f") : f.get(k))).join("\0")
  // Full descriptions stay on the server, so it does the text search; host
  // and image names are matched here on top.
  const text = useSettled(f.get("q").trim())
  const hits = useQuery({ queryKey: ["search", text], queryFn: async ({ signal }) => new Set((await everything<FindingRow>("/findings", { q: text, status: "all" }, signal)).map((x) => x.id)), enabled: text !== "", placeholderData: keepPreviousData }).data
  return useMemo(() => {
    const [q, status, severity, fix, kev, days, host, target, type, name, version, group, location] = key.split("\0")
    const words = q.trim().toLowerCase()
    const since = days ? Date.now() - Number(days) * DAY : 0
    const sevs = csvList(severity)
    const fixes = csvList(fix)
    const types = csvList(type)
    const grps = group ? group.split("\x1f") : []
    return findings.filter((x) =>
      (status === "all" || (status === "active" ? isActive(x.status) : x.status === status)) &&
      (!sevs.length || sevs.includes(x.adv.severity)) &&
      (!fixes.length || fixes.includes(x.row.fix_state)) &&
      (!kev || x.adv.kev) &&
      x.firstSeen >= since &&
      (!host || x.host.id === Number(host)) &&
      (!target || x.row.target_id === Number(target)) &&
      (!types.length || types.includes(x.row.pkg_type)) &&
      (!name || x.row.pkg_name === name) &&
      (!version || x.row.pkg_version === version) &&
      (!grps.length || grps.includes(x.host.group)) &&
      (!location || x.row.location === location) &&
      (!words || hits?.has(x.id) || `${x.adv.id}\n${x.adv.label}\n${x.adv.title}\n${x.row.pkg_name}\n${x.host.name}\n${x.row.target_name}`.toLowerCase().includes(words)))
  }, [findings, key, hits])
}

const STATUS_OPTIONS: [string, string][] = [
  ["active", "Active"],
  ["all", "Every status"],
  ["open", "Open only"],
  ["acknowledged", "Acknowledged"],
  ["ignored", "Ignored"],
  ["false_positive", "False positive"],
]
const STATUS_LABEL: Record<string, string> = Object.fromEntries(STATUS_OPTIONS)
const FIRST_SEEN_OPTIONS: [string, string][] = [
  ["any", "Any time"],
  ["7", "New in 7 days"],
  ["30", "New in 30 days"],
  ["90", "New in 90 days"],
]
const FIX_STATES = ["fixed", "not-fixed", "wont-fix", "unknown"] as const

/** Left filter rail: smart queues on top, multi-select facet checkboxes below. */
function FindingsRail({ f, on, onClose }: { f: Filters; on: string; onClose?: () => void }) {
  const { findings, groups } = useModel()
  const navigate = useNavigate()
  const [sp] = useSearchParams()
  const rules = usePaged<TriageRule>("/triage", { size: 1 })

  const grps = f.getAll("group")
  const groupKey = grps.join("\x1f")
  const ecoKey = f.get("pkg_type")
  const status = f.get("status")
  const isExceptions = on === "exceptions"
  const facetStatus = isExceptions ? "active" : status
  const stats = useMemo(() => {
    const active = findings.filter((x) => isActive(x.status))
    const scoped = facetStatus === "all" ? findings : facetStatus === "active" ? active : findings.filter((x) => x.status === facetStatus)
    const weekAgo = Date.now() - 7 * DAY
    const sevCounts = new Map<Severity, Set<string>>()
    const fixCounts = new Map<string, Set<string>>()
    const ecoCounts = new Map<string, Set<string>>()
    const grpCounts = new Map<string, Set<string>>()
    const needs = new Set<string>()
    const kev = new Set<string>()
    const fresh = new Set<string>()
    const fixable = new Set<string>()
    const noFix = new Set<string>()

    for (const x of active) {
      const id = x.adv.id
      needs.add(id)
      if (x.adv.kev) kev.add(id)
      if (x.firstSeen >= weekAgo) fresh.add(id)
      if (x.row.fix_state === "fixed") fixable.add(id)
      else noFix.add(id)
    }
    for (const x of scoped) {
      const id = x.adv.id
      const s = sevCounts.get(x.adv.severity) ?? new Set<string>()
      s.add(id)
      sevCounts.set(x.adv.severity, s)

      const fx = fixCounts.get(x.row.fix_state) ?? new Set<string>()
      fx.add(id)
      fixCounts.set(x.row.fix_state, fx)

      const e = ecoCounts.get(x.row.pkg_type) ?? new Set<string>()
      e.add(id)
      ecoCounts.set(x.row.pkg_type, e)

      if (x.host.group) {
        const g = grpCounts.get(x.host.group) ?? new Set<string>()
        g.add(id)
        grpCounts.set(x.host.group, g)
      }
    }
    const selectedGrps = groupKey ? groupKey.split("\x1f") : []
    const selectedEcos = csvList(ecoKey)
    const allGroups = [...new Set([...groups, ...selectedGrps])]
    const allEcos = [...new Set([...ecoCounts.keys(), ...selectedEcos])]
    const ecos = allEcos.map((eco) => [eco, ecoCounts.get(eco)?.size ?? 0] as const).sort((a, b) => b[1] - a[1])
    const grps = allGroups.map((g) => [g, grpCounts.get(g)?.size ?? 0] as const).filter(([g, n]) => n > 0 || selectedGrps.includes(g))
    return { needs: needs.size, kev: kev.size, fresh: fresh.size, fixable: fixable.size, noFix: noFix.size, sevCounts, fixCounts, ecos, grps }
  }, [findings, groups, groupKey, ecoKey, facetStatus])

  const sevs = csvList(f.get("severity"))
  const fixesSel = csvList(f.get("fix"))
  const ecos = csvList(ecoKey)
  const newDays = f.get("new_days")

  const goQueue = (patch: Record<string, string>) => {
    const next = new URLSearchParams(sp)
    if (isExceptions) next.delete("view")
    for (const k of ["kev", "new_days", "fix", "status", "page"]) next.delete(k)
    for (const [k, v] of Object.entries(patch)) if (v) next.set(k, v)
    navigate({ pathname: "/findings", search: next.toString() }, { replace: true })
    onClose?.()
  }

  const toggleFacet = (key: "severity" | "fix" | "pkg_type" | "group", val: string) => {
    if (isExceptions) {
      const next = new URLSearchParams()
      next.append(key, val)
      navigate({ pathname: "/findings", search: next.toString() }, { replace: true })
    } else if (key === "group") {
      f.toggleAll("group", val)
    } else {
      f.toggle(key, val)
    }
  }

  const setSingle = (key: "status" | "new_days", val: string, idle: string) => {
    if (isExceptions) {
      const next = new URLSearchParams()
      if (val && val !== idle) next.set(key, val)
      navigate({ pathname: "/findings", search: next.toString() }, { replace: true })
    } else {
      f.set({ [key]: val === idle ? "" : val })
    }
    onClose?.()
  }

  const activeQueue = !isExceptions && status === "active"
  const queues: { id: string; label: React.ReactNode; count: number | undefined; active: boolean; onClick: () => void }[] = [
    { id: "needs", label: "Needs action", count: stats.needs, active: activeQueue && !f.get("kev") && !newDays && !f.get("fix"), onClick: () => goQueue({}) },
    { id: "kev", label: <span className="inline-flex items-center gap-1.5">Known exploited <Exploited label={null} /></span>, count: stats.kev, active: activeQueue && f.get("kev") === "true" && !newDays && !f.get("fix"), onClick: () => goQueue({ kev: "true" }) },
    { id: "week", label: "New this week", count: stats.fresh, active: activeQueue && newDays === "7" && !f.get("kev") && !f.get("fix"), onClick: () => goQueue({ new_days: "7" }) },
    { id: "fix", label: "Fix available", count: stats.fixable, active: activeQueue && f.get("fix") === "fixed" && !f.get("kev") && !newDays, onClick: () => goQueue({ fix: "fixed" }) },
    { id: "nofix", label: "No fix yet", count: stats.noFix, active: activeQueue && f.get("fix") === NO_FIX && !f.get("kev") && !newDays, onClick: () => goQueue({ fix: NO_FIX }) },
    { id: "decisions", label: "Decisions", count: rules.data?.total, active: isExceptions, onClick: () => { navigate("/findings?view=exceptions", { replace: true }); onClose?.() } },
  ]

  const severities: Severity[] = ["critical", "high", "medium", "low", "negligible", ...(stats.sevCounts.get("unknown")?.size || sevs.includes("unknown") ? (["unknown"] as const) : [])]
  const fixStates = FIX_STATES.filter((k) => (stats.fixCounts.get(k)?.size ?? 0) > 0 || fixesSel.includes(k))
  const hasAny = !isExceptions && f.any(KEYS)

  return (
    <Rail>
      <RailQueues items={queues} />
      <div className="space-y-3 px-2">
        <div>
          <p className="mb-1.5 text-xs font-semibold text-foreground">Status</p>
          <Pick label="Status" value={isExceptions ? "active" : status} idle="active" onChange={(v) => setSingle("status", v, "active")} options={STATUS_OPTIONS} className="w-full bg-background" />
        </div>
        <div>
          <p className="mb-1.5 text-xs font-semibold text-foreground">First seen</p>
          <Pick label="First seen" value={isExceptions || !newDays ? "any" : newDays} idle="any" onChange={(v) => setSingle("new_days", v, "any")} options={FIRST_SEEN_OPTIONS} className="w-full bg-background" />
        </div>
      </div>
      <RailFacet
        title="Severity"
        items={severities.map((s) => ({ value: s, label: SEV[s], count: stats.sevCounts.get(s)?.size ?? 0, checked: !isExceptions && sevs.includes(s) }))}
        onToggle={(s) => toggleFacet("severity", s)}
      />
      {fixStates.length > 0 && (
        <RailFacet
          title="Fix state"
          items={fixStates.map((k) => ({ value: k, label: FIX_STATE[k], count: stats.fixCounts.get(k)?.size ?? 0, checked: !isExceptions && fixesSel.includes(k) }))}
          onToggle={(k) => toggleFacet("fix", k)}
        />
      )}
      <RailFacet
        title="Ecosystem"
        items={stats.ecos.map(([eco, n]) => ({ value: eco, label: ECO[eco] ?? eco, count: n, checked: !isExceptions && ecos.includes(eco) }))}
        onToggle={(eco) => toggleFacet("pkg_type", eco)}
      />
      <RailFacet
        title="Group"
        items={stats.grps.map(([g, n]) => ({ value: g, label: g, count: n, checked: !isExceptions && grps.includes(g) }))}
        onToggle={(g) => toggleFacet("group", g)}
      />
      {hasAny && <RailReset onClick={() => { f.clear(KEYS); onClose?.() }} />}
    </Rail>
  )
}

const GROUPING_OPTIONS: [string, string][] = [
  ["none", "No grouping"],
  ["places", "Every place"],
  ["hosts", "By host"],
  ["locations", "By file"],
]

const SORT_OPTIONS: [string, string][] = [
  ["severity", "Priority"],
  ["epss", "Exploit chance"],
  ["cvss", "CVSS"],
  ["risk", "Risk"],
  ["hosts", "Hosts"],
  ["places", "Places"],
  ["seen", "First seen"],
  ["package", "Package"],
  ["id", "ID"],
]

/** Compact single-row toolbar for Findings views. */
function FindingsToolbar({ f, on, onOpenFilters, sortOptions = SORT_OPTIONS }: { f: Filters; on: string; onOpenFilters: () => void; sortOptions?: [string, string][] }) {
  const { hosts, findings, partial } = useModel()
  const navigate = useNavigate()
  const [sp] = useSearchParams()
  const activeCount =
    ["severity", "fix", "pkg_type"].reduce((n, k) => n + csvList(sp.get(k) ?? "").length, 0) +
    f.getAll("group").length +
    ["kev", "new_days"].filter((k) => sp.get(k)).length +
    (f.get("status") !== "active" ? 1 : 0)
  const hostObj = f.get("host_id") ? hosts.find((h) => h.id === Number(f.get("host_id"))) : undefined
  const target = f.get("target_id") ? findings.find((x) => x.row.target_id === Number(f.get("target_id"))) : undefined
  const csv = `/api/v1/vulnerabilities/export.csv${qs(Object.fromEntries(KEYS.map((k) => [k, k === "group" ? f.getAll("group") : k === "severity" ? f.get(k).split(",").filter(Boolean).map((s) => s[0].toUpperCase() + s.slice(1)).join(",") : k === "kev" && f.get(k) ? "true" : f.get(k)])))}`
  const hasNarrowed = Boolean(hostObj || target || f.get("pkg_name") || f.get("location") || f.get("status") !== "active" || partial)

  const changeView = (v: string) => {
    const next = new URLSearchParams([...sp].filter(([k]) => KEYS.includes(k)))
    if (v !== "none") next.set("view", v)
    navigate({ pathname: "/findings", search: next.toString() }, { replace: true })
  }

  return (
    <div className="shrink-0 border-b bg-background">
      <h1 className="sr-only">Findings</h1>
      <div className="flex flex-wrap items-center gap-2 px-4 py-2.5">
        <FilterTrigger count={activeCount} onClick={onOpenFilters} />
        <Search id="finding-search" icon value={f.get("q")} onChange={(q) => f.set({ q })} label="CVE, package, host or words" className="min-w-44 flex-1 sm:w-auto" />
        <Pick label="Grouping" value={on || "none"} onChange={changeView} options={GROUPING_OPTIONS} className="w-[8.75rem]" />
        <Pick label="Sort by" value={sortOptions.some(([k]) => k === f.get("sort")) ? f.get("sort") : sortOptions[0][0]} onChange={(sort) => f.set({ sort, order: "" })} options={sortOptions} className="w-[8.5rem]" />
        <Button asChild variant="outline" size="icon" title="Export as CSV">
          <a href={csv} download aria-label="Export as CSV">
            <Download />
          </a>
        </Button>
      </div>
      {hasNarrowed && (
        <div className="flex flex-wrap items-center gap-2 border-t px-4 py-2">
          {hostObj && <Narrowed onClear={() => f.set({ host_id: "" })}>Host: {hostObj.name}</Narrowed>}
          {f.get("pkg_name") && <Narrowed onClear={() => f.set({ pkg_name: "", pkg_version: "" })}>{f.get("pkg_name")} {f.get("pkg_version")}</Narrowed>}
          {target && <Narrowed onClear={() => f.set({ target_id: "" })}>{target.row.target_name === "/" ? target.host.name : target.row.target_name}</Narrowed>}
          {f.get("location") && <Narrowed onClear={() => f.set({ location: "" })}>{absolute(f.get("location"))}</Narrowed>}
          {f.get("status") !== "active" && <Narrowed onClear={() => f.set({ status: "" })}>Status: {STATUS_LABEL[f.get("status")] ?? f.get("status")}</Narrowed>}
          {partial && <div className="w-full"><Notice title="Showing the first 20,000 findings">Client-side counts are capped at 20,000 rows. Use filters or Export CSV for complete results.</Notice></div>}
        </div>
      )}
    </div>
  )
}

const pageOf = (f: Filters, n: number) => Math.min(f.page, Math.max(1, Math.ceil(n / SIZE)))
const cut = <T,>(rows: T[], page: number) => rows.slice((page - 1) * SIZE, page * SIZE)
const flip = (f: Filters, first = "desc") => ((f.get("order") || first) === "asc" ? -1 : 1)

interface Row { v: Vuln; fs: Finding[]; hosts: string[]; packages: string[]; seen: number; fixable: boolean }
const BY: Record<string, (a: Row, b: Row) => number> = {
  severity: (a, b) => Number(b.v.adv.kev) - Number(a.v.adv.kev) || sevRank(b.v.adv.severity) - sevRank(a.v.adv.severity) || b.v.adv.epss - a.v.adv.epss,
  id: (a, b) => b.v.adv.label.localeCompare(a.v.adv.label, "en", { numeric: true }),
  package: (a, b) => a.packages[0].localeCompare(b.packages[0]),
  cvss: (a, b) => b.v.adv.cvss - a.v.adv.cvss,
  epss: (a, b) => b.v.adv.epss - a.v.adv.epss,
  risk: (a, b) => b.v.adv.risk - a.v.adv.risk,
  places: (a, b) => b.fs.length - a.fs.length,
  hosts: (a, b) => b.hosts.length - a.hosts.length,
  seen: (a, b) => b.seen - a.seen,
}

function List() {
  const { id } = useParams()
  const { vulns, vulnById } = useModel()
  const navigate = useNavigate()
  const [sp] = useSearchParams()
  const f = useFilters(DEFAULTS)
  const found = useNarrowed(f)
  const [picked, setPicked] = useState<string[]>([])
  const [bulk, setBulk] = useState(false)
  const [filtersOpen, setFiltersOpen] = useState(false)
  const wide = useMedia("(min-width: 1024px)")
  const [by, order] = [f.get("sort"), f.get("order")]

  const items = useMemo(() => {
    const rows = [...Map.groupBy(found, (x) => x.adv.id)].map(([vid, fs]): Row => ({ v: vulnById.get(vid)!, fs, hosts: [...new Set(fs.map((x) => x.host.name))], packages: [...new Set(fs.map((x) => x.row.pkg_name))], seen: Math.min(...fs.map((x) => x.firstSeen)), fixable: fs.some((x) => x.fixId) }))
    const compare = BY[by] ?? BY.severity
    const dir = order === "asc" ? -1 : 1
    return rows.sort((a, b) => dir * compare(a, b) || BY.severity(a, b))
  }, [found, vulnById, by, order])
  const page = pageOf(f, items.length)
  const rows = cut(items, page)

  const selected = id ? (vulnById.get(id) ?? vulns.find((v) => v.adv.label === id || v.adv.aliases.includes(id))) : wide ? rows[0]?.v : undefined
  // Navigation renders as a transition, so held-down keys outrun `id`; the
  // cursor is what the keyboard moves.
  const cursor = useRef(selected?.adv.id)
  useEffect(() => { cursor.current = selected?.adv.id }, [selected])
  const open = (vid?: string, at = page) => {
    cursor.current = vid
    const search = new URLSearchParams(sp)
    if (at > 1) search.set("page", String(at))
    else search.delete("page")
    navigate({ pathname: vid ? `/findings/${encodeURIComponent(vid)}` : "/findings", search: search.toString() }, { replace: Boolean(id) })
  }
  const pick = (vid: string) => setPicked((p) => (p.includes(vid) ? p.filter((x) => x !== vid) : [...p, vid]))

  // J and K move, X picks, / searches. Never while typing.
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if (e.metaKey || e.ctrlKey || e.altKey || (e.target as HTMLElement).closest("input, textarea, [role=dialog], [role=combobox], [role=listbox], [role=radiogroup], [role=menu]")) return
      if (e.key === "/") { e.preventDefault(); return document.getElementById("finding-search")?.focus() }
      if (e.key === "x" && cursor.current) return pick(cursor.current)
      const step = e.key === "j" ? 1 : e.key === "k" ? -1 : 0
      if (!step) return
      const at = items.findIndex((r) => r.v.adv.id === cursor.current) + step
      const next = items[at]?.v
      if (!next) return
      open(next.adv.id, Math.floor(at / SIZE) + 1)
      requestAnimationFrame(() => document.getElementById(`row-${next.adv.id}`)?.scrollIntoView({ block: "nearest" }))
    }
    window.addEventListener("keydown", onKey)
    return () => window.removeEventListener("keydown", onKey)
  })

  const pickedVulns = picked.flatMap((x) => vulnById.get(x) ?? [])
  const endBulk = () => { setBulk(false); setPicked([]) }
  const names = pickedVulns.map((v) => v.adv.label)
  const bulkForm = (
    <Inspector key="bulk" className="bg-background" title={`Decide on ${pickedVulns.length} at once`} note={names.length > 6 ? `${names.slice(0, 6).join(", ")} and ${names.length - 6} more` : names.join(", ")}>
      <div className="mt-5"><DecisionForm vulns={pickedVulns} onDone={endBulk} /></div>
    </Inspector>
  )

  return (
    <Workspace
      label="Details"
      rail={<FindingsRail f={f} on="" />}
      panelClass="lg:block border-l bg-background w-[26.5rem] xl:w-[28.5rem] 2xl:w-[30rem] wall:w-[34%]"
      panel={bulk && pickedVulns.length ? bulkForm : selected ? <FindingDetail key={selected.adv.id} vuln={selected} /> : id ? <ClosedFindingDetail key={id} id={id} /> : <Nothing>Pick a vulnerability to see its details.</Nothing>}
      head={<FindingsToolbar f={f} on="" onOpenFilters={() => setFiltersOpen(true)} />}
    >
      {!vulns.length ? (
        <Empty icon={<ShieldCheck />} title="No findings">The last scan of every host came back clean.</Empty>
      ) : rows.length ? (
        <>
          <div className="sticky top-0 z-10 flex items-center gap-3 border-b bg-background px-4 py-2 text-xs text-muted-foreground">
            <Checkbox
              aria-label="Pick this page"
              checked={rows.every((r) => picked.includes(r.v.adv.id)) ? true : rows.some((r) => picked.includes(r.v.adv.id)) ? "indeterminate" : false}
              onCheckedChange={(c) => {
                const pageIds = new Set(rows.map((r) => r.v.adv.id))
                setPicked(c === true ? [...new Set([...picked, ...pageIds])] : picked.filter((x) => !pageIds.has(x)))
              }}
            />
            <span className="min-w-0 flex-1">{plural(items.length, "vulnerability", "vulnerabilities")}</span>
            <span className="w-24 shrink-0 text-right max-sm:hidden">Exploit chance</span>
            <span className="w-12 shrink-0 text-right">CVSS</span>
          </div>
          <div className="divide-y">
            {rows.map(({ v, fs, hosts, packages, fixable }) => {
              const isSelected = wide && selected?.adv.id === v.adv.id
              return (
                <div
                  key={v.adv.id}
                  id={`row-${v.adv.id}`}
                  data-on={isSelected}
                  onClick={() => open(v.adv.id)}
                  className={cn(
                    "flex cursor-pointer items-center gap-3 border-l-2 border-l-transparent px-4 py-2.5 transition-colors hover:bg-hover",
                    isSelected && "border-l-primary bg-chosen hover:bg-chosen",
                  )}
                >
                  <div onClick={(e) => e.stopPropagation()} className="flex shrink-0 items-center">
                    <Checkbox checked={picked.includes(v.adv.id)} onCheckedChange={() => pick(v.adv.id)} aria-label={`Pick ${v.adv.label}`} />
                  </div>
                  <SevBars s={v.adv.severity} className="shrink-0" />
                  <div className="min-w-0 flex-1">
                    <button
                      type="button"
                      aria-current={selected?.adv.id === v.adv.id || undefined}
                      onClick={(e) => { e.stopPropagation(); open(v.adv.id) }}
                      className="block max-w-full truncate rounded text-left font-medium text-foreground outline-none focus-visible:ring-2 focus-visible:ring-ring/50"
                      title={v.adv.title}
                    >
                      {v.adv.title}
                      {v.adv.kev && <Exploited className="ml-1.5" />}
                    </button>
                    <p className="truncate text-xs text-muted-foreground">
                      {v.adv.label} in {packages[0]}{packages.length > 1 ? ` +${packages.length - 1}` : ""}, {hostSummary(hosts)}
                      {v.open > 0 && !fixable && " · no fix yet"}
                      {fs[0].status !== "open" && ` · ${TRIAGE[fs[0].status].label.toLowerCase()}`}
                    </p>
                  </div>
                  <span
                    className={cn("w-24 shrink-0 text-right text-xs max-sm:hidden", v.adv.epss >= 0.5 ? "font-semibold text-foreground" : "text-muted-foreground")}
                    title={v.adv.epssPct ? `Higher than ${Math.min(99, Math.floor(v.adv.epssPct * 100))}% of all known vulnerabilities` : undefined}
                  >
                    {epss(v.adv.epss)}
                  </span>
                  <span className={cn("w-12 shrink-0 text-right text-xs", v.adv.cvss >= 9 ? "font-semibold text-foreground" : "text-muted-foreground")}>
                    {v.adv.cvss ? v.adv.cvss.toFixed(1) : "—"}
                  </span>
                </div>
              )
            })}
          </div>
        </>
      ) : (
        <Nothing onReset={() => f.clear(KEYS)}>No vulnerability matches.</Nothing>
      )}
      {picked.length > 0 && !bulk && (
        <div className="sticky bottom-14 z-20 mx-auto mb-4 flex w-fit animate-in items-center gap-2 rounded bg-primary py-1.5 pr-1.5 pl-4 text-primary-foreground shadow-float duration-200 fade-in slide-in-from-bottom-3 max-lg:fixed max-lg:inset-x-0 max-lg:mb-0">
          <span className="mr-2 font-medium">{picked.length} picked</span>
          <Button variant="secondary" onClick={() => setBulk(true)}>Decide on these</Button>
          <Button variant="ghost" size="icon" className="hover:bg-white/12 hover:text-current dark:hover:bg-black/10" aria-label="Unpick all" onClick={endBulk}><X /></Button>
        </div>
      )}
      <Pager total={items.length} page={page} size={SIZE} onPage={(p) => f.set({ page: String(p) })} />
      <SideSheet side="left" open={filtersOpen} onOpenChange={setFiltersOpen} title="Filters">
        <div className="h-full overflow-y-auto pt-2"><FindingsRail f={f} on="" onClose={() => setFiltersOpen(false)} /></div>
      </SideSheet>
      <SideSheet open={!wide && Boolean(id)} onOpenChange={(o) => !o && open()} title={selected?.adv.label ?? id ?? "Details"}>
        {selected ? <FindingDetail key={selected.adv.id} vuln={selected} /> : id ? <ClosedFindingDetail key={id} id={id} /> : null}
      </SideSheet>
      <SideSheet open={!wide && bulk && pickedVulns.length > 0} onOpenChange={setBulk} title="Decide on several">{bulkForm}</SideSheet>
    </Workspace>
  )
}

const PLACE_BY: Record<string, (a: Finding, b: Finding) => number> = {
  severity: (a, b) => Number(b.adv.kev) - Number(a.adv.kev) || sevRank(b.adv.severity) - sevRank(a.adv.severity) || b.adv.epss - a.adv.epss,
  id: (a, b) => b.adv.label.localeCompare(a.adv.label, "en", { numeric: true }),
  package: (a, b) => a.row.pkg_name.localeCompare(b.row.pkg_name),
  epss: (a, b) => b.adv.epss - a.adv.epss,
  cvss: (a, b) => b.adv.cvss - a.adv.cvss,
  host: (a, b) => a.host.name.localeCompare(b.host.name) || a.row.target_name.localeCompare(b.row.target_name),
  seen: (a, b) => b.firstSeen - a.firstSeen,
}
const PLACE_SORTS: [string, string][] = [["severity", "Priority"], ["epss", "Exploit chance"], ["cvss", "CVSS"], ["host", "Host"], ["package", "Package"], ["seen", "First seen"], ["id", "ID"]]

/** One row per installed package and vulnerability. */
function Places() {
  const f = useFilters(DEFAULTS)
  const found = useNarrowed(f)
  const [filtersOpen, setFiltersOpen] = useState(false)
  const compare = PLACE_BY[f.get("sort")] ?? PLACE_BY.severity
  const all = [...found].sort((a, b) => flip(f) * compare(a, b) || PLACE_BY.severity(a, b))
  const page = pageOf(f, all.length)
  return (
    <Workspace
      rail={<FindingsRail f={f} on="places" />}
      head={<FindingsToolbar f={f} on="places" sortOptions={PLACE_SORTS} onOpenFilters={() => setFiltersOpen(true)} />}
    >
      {!all.length ? <Nothing onReset={() => f.clear(KEYS)}>Nothing matches.</Nothing> : (
        <div className="max-lg:overflow-x-auto"><table className="tbl max-md:[&_.wide]:hidden">
          <thead><tr><SortHead {...f.sort("id")}>Vulnerability</SortHead><SortHead {...f.sort("severity")}>Severity</SortHead><SortHead {...f.sort("package", "asc")}>Package</SortHead><th className="wide">Fixed in</th><SortHead className="wide n" {...f.sort("epss")}>Exploit chance</SortHead><SortHead className="wide" {...f.sort("host", "asc")}>Host</SortHead><th className="hidden desk:table-cell">File</th><SortHead className="wide" {...f.sort("seen")}>First seen</SortHead><th className="wide">Status</th></tr></thead>
          <tbody>{cut(all, page).map((x) => (
            <tr key={x.id}>
              <td className="whitespace-nowrap"><Link to={`/findings/${encodeURIComponent(x.adv.id)}?status=all`} title={x.adv.title} className="font-medium text-primary hover:underline">{x.adv.label}</Link>{x.adv.kev && <Exploited className="ml-1.5" />}</td>
              <td><SevTag s={x.adv.severity} /></td>
              <td className="[overflow-wrap:anywhere]">{x.row.pkg_name}<span className="block text-xs text-muted-foreground">{x.row.pkg_version}, {x.row.pkg_type}</span></td>
              <td className="wide text-muted-foreground"><span className="line-clamp-2 max-w-56 [overflow-wrap:anywhere]" title={x.row.fix_versions}>{x.row.fix_versions || FIX_STATE[x.row.fix_state]}</span></td>
              <td className="wide n">{epss(x.adv.epss)}</td>
              <td className="wide"><Link to={`/hosts/${x.host.id}`} className="font-medium text-primary hover:underline">{x.host.name}</Link>{x.row.target_name !== "/" && <span className="block text-xs text-muted-foreground [overflow-wrap:anywhere]">{x.row.target_name}</span>}</td>
              <td className="hidden max-w-72 text-muted-foreground [overflow-wrap:anywhere] desk:table-cell">{x.row.location && absolute(x.row.location)}</td>
              <td className="wide whitespace-nowrap text-muted-foreground"><When t={x.firstSeen} /></td>
              <td className="wide whitespace-nowrap text-muted-foreground">{TRIAGE[x.status].label}</td>
            </tr>
          ))}</tbody>
        </table></div>
      )}
      <Pager total={all.length} page={page} size={SIZE} onPage={(p) => f.set({ page: String(p) })} />
      <SideSheet side="left" open={filtersOpen} onOpenChange={setFiltersOpen} title="Filters">
        <div className="h-full overflow-y-auto pt-2"><FindingsRail f={f} on="places" onClose={() => setFiltersOpen(false)} /></div>
      </SideSheet>
    </Workspace>
  )
}

const maxRisk = (fs: Finding[]) => Math.max(...fs.map((x) => x.adv.risk))
const newest = (fs: Finding[]) => Math.max(...fs.map((x) => x.firstSeen))
const GROUP_BY: Record<string, (a: Finding[], b: Finding[]) => number> = {
  severity: (a, b) => { const [x, y] = [countSeverity(a), countSeverity(b)]; return (["critical", "high", "medium"] as Severity[]).reduce((d, s) => d || y[s] - x[s], 0) || b.length - a.length },
  name: (a, b) => a[0].host.name.localeCompare(b[0].host.name) || a[0].row.location.localeCompare(b[0].row.location),
  file: (a, b) => a[0].row.location.localeCompare(b[0].row.location),
  vulns: (a, b) => vulnCount(b) - vulnCount(a),
  places: (a, b) => b.length - a.length,
  risk: (a, b) => maxRisk(b) - maxRisk(a),
  seen: (a, b) => newest(b) - newest(a),
}
const HOST_SORTS: [string, string][] = [["severity", "Priority"], ["vulns", "Vulnerabilities"], ["places", "Places"], ["risk", "Risk"], ["seen", "Newest"], ["name", "Host"]]
const FILE_SORTS: [string, string][] = [["severity", "Priority"], ["vulns", "Vulnerabilities"], ["places", "Places"], ["risk", "Risk"], ["seen", "Newest"], ["file", "File"]]

const arrange = (f: Filters, groups: Finding[][]) => { const c = GROUP_BY[f.get("sort")] ?? GROUP_BY.severity; return groups.sort((a, b) => flip(f) * c(a, b) || GROUP_BY.severity(a, b)) }
/** Keep the other filters when going from a group to its findings. */
const useDrill = () => { const [sp] = useSearchParams(); return (patch: Record<string, string | number>) => { const n = new URLSearchParams([...sp].filter(([k]) => KEYS.includes(k))); for (const [k, v] of Object.entries(patch)) n.set(k, String(v)); return `/findings?${n}` } }

function ByHost() {
  const f = useFilters(DEFAULTS)
  const found = useNarrowed(f)
  const drill = useDrill()
  const [filtersOpen, setFiltersOpen] = useState(false)
  const rows = arrange(f, [...Map.groupBy(found, (x) => x.host.id).values()])
  return (
    <Workspace
      rail={<FindingsRail f={f} on="hosts" />}
      head={<FindingsToolbar f={f} on="hosts" sortOptions={HOST_SORTS} onOpenFilters={() => setFiltersOpen(true)} />}
    >
      {!rows.length ? <Nothing onReset={() => f.clear(KEYS)}>No host matches.</Nothing> : (
        <div className="max-lg:overflow-x-auto"><table className="tbl max-md:[&_.wide]:hidden">
          <thead><tr><SortHead {...f.sort("name", "asc")}>Host</SortHead><th className="wide">Group</th><SevHeads /><SortHead className="n" {...f.sort("vulns")}>Vulnerabilities</SortHead><SortHead className="n wide" {...f.sort("places")}>Places</SortHead><th className="n wide">Fixable</th><th className="n wide">Exploited</th><SortHead className="n wide" {...f.sort("risk")}>Highest risk</SortHead><SortHead className="n wide" {...f.sort("seen")}>Newest</SortHead><th><span className="sr-only">Open</span></th></tr></thead>
          <tbody>{rows.map((fs) => { const h = fs[0].host; const kev = vulnCount(fs.filter((x) => x.adv.kev)); return (
            <tr key={h.id}>
              <td><span className="flex items-center gap-1.5"><Link to={drill({ host_id: h.id })} className="font-medium text-primary hover:underline">{h.name}</Link>{kev > 0 && <Exploited />}</span></td>
              <td className="wide text-muted-foreground">{h.group}</td><SevCells c={countSeverity(fs)} /><td className="n">{num(vulnCount(fs))}</td><td className="n wide">{num(fs.length)}</td><td className="n wide">{num(fs.filter((x) => x.fixId).length)}</td><td className="n wide">{kev || <span className="text-muted-foreground/50">0</span>}</td><td className="n wide">{maxRisk(fs).toFixed(1)}</td><td className="n wide whitespace-nowrap text-muted-foreground"><When t={newest(fs)} /></td>
              <td className="n"><Button asChild variant="ghost" size="sm"><Link to={`/hosts/${h.id}`}>Host page</Link></Button></td>
            </tr>
          ) })}</tbody>
        </table></div>
      )}
      <SideSheet side="left" open={filtersOpen} onOpenChange={setFiltersOpen} title="Filters">
        <div className="h-full overflow-y-auto pt-2"><FindingsRail f={f} on="hosts" onClose={() => setFiltersOpen(false)} /></div>
      </SideSheet>
    </Workspace>
  )
}

function ByLocation() {
  const f = useFilters(DEFAULTS)
  const found = useNarrowed(f)
  const drill = useDrill()
  const [filtersOpen, setFiltersOpen] = useState(false)
  const rows = arrange(f, [...Map.groupBy(found, (x) => `${x.row.target_id}\n${x.row.location}`).values()])
  const page = pageOf(f, rows.length)
  return (
    <Workspace
      rail={<FindingsRail f={f} on="locations" />}
      head={<FindingsToolbar f={f} on="locations" sortOptions={FILE_SORTS} onOpenFilters={() => setFiltersOpen(true)} />}
    >
      {!rows.length ? <Nothing onReset={() => f.clear(KEYS)}>No file matches.</Nothing> : (
        <div className="max-lg:overflow-x-auto"><table className="tbl max-md:[&_.wide]:hidden">
          <thead><tr><SortHead {...f.sort("file", "asc")}>File</SortHead><SortHead {...f.sort("name", "asc")}>Host</SortHead><th className="wide">Packages</th><SevHeads /><SortHead className="n wide" {...f.sort("vulns")}>Vulnerabilities</SortHead><SortHead className="n wide" {...f.sort("places")}>Places</SortHead><SortHead className="n wide" {...f.sort("risk")}>Highest risk</SortHead><SortHead className="n wide" {...f.sort("seen")}>Newest</SortHead></tr></thead>
          <tbody>{cut(rows, page).map((fs) => {
            const { row, host } = fs[0]
            const pkgs = [...new Set(fs.map((x) => x.row.pkg_name))]
            return (
              <tr key={`${row.target_id}${row.location}`}>
                <td className="[overflow-wrap:anywhere]">{row.location ? <Link className="font-medium text-primary hover:underline" to={drill({ target_id: row.target_id, location: row.location })}>{absolute(row.location)}</Link> : <span className="text-muted-foreground">No path reported</span>}{fs.some((x) => x.adv.kev) && <Exploited className="ml-1.5" />}</td>
                <td><Link to={`/hosts/${host.id}`} className="font-medium text-primary hover:underline">{host.name}</Link>{row.target_name !== "/" && <span className="block text-xs text-muted-foreground [overflow-wrap:anywhere]">{row.target_name}</span>}</td>
                <td className="wide text-muted-foreground"><span className="block max-w-60 truncate" title={pkgs.join(", ")}>{pkgs.length > 3 ? `${pkgs.slice(0, 2).join(", ")} and ${pkgs.length - 2} more` : pkgs.join(", ")}</span></td>
                <SevCells c={countSeverity(fs)} /><td className="n wide">{num(vulnCount(fs))}</td><td className="n wide">{num(fs.length)}</td><td className="n wide">{maxRisk(fs).toFixed(1)}</td><td className="n wide whitespace-nowrap text-muted-foreground"><When t={newest(fs)} /></td>
              </tr>
            )
          })}</tbody>
        </table></div>
      )}
      <Pager total={rows.length} page={page} size={SIZE} onPage={(p) => f.set({ page: String(p) })} />
      <SideSheet side="left" open={filtersOpen} onOpenChange={setFiltersOpen} title="Filters">
        <div className="h-full overflow-y-auto pt-2"><FindingsRail f={f} on="locations" onClose={() => setFiltersOpen(false)} /></div>
      </SideSheet>
    </Workspace>
  )
}

const EX = ["q", "scope", "status", "expired", "group", "host_id"]
function Exceptions() {
  const f = useFilters({ sort: "updated" })
  const { vulnById, hosts } = useModel()
  const [filtersOpen, setFiltersOpen] = useState(false)
  const size = 50
  const query = usePaged<TriageRule>("/triage", { q: f.get("q"), scope: f.get("scope"), status: f.get("status"), expired: f.get("expired"), group: f.get("group"), host_id: f.get("host_id"), page: f.page, size, sort: f.get("sort"), order: f.get("order") || "desc" })
  const pick = (k: string, any: string, options: [string, string][], label: string) => <Pick label={label} value={f.get(k) || "any"} idle="any" onChange={(v) => f.set({ [k]: v === "any" ? "" : v })} options={[["any", any], ...options]} />
  return (
    <Workspace
      rail={<FindingsRail f={f} on="exceptions" />}
      head={
        <div className="shrink-0 border-b bg-background px-4 py-2.5">
          <h1 className="sr-only">Findings</h1>
          <div className="flex flex-wrap items-center gap-2">
            <FilterTrigger count={0} onClick={() => setFiltersOpen(true)} />
            <Search icon value={f.get("q")} onChange={(q) => f.set({ q })} label="CVE, reason or host" className="min-w-44 flex-1 sm:w-auto" />
            {pick("status", "Any decision", (["acknowledged", "ignored", "false_positive", "open"] as const).map((s) => [s, TRIAGE[s].label]), "Decision")}
            {pick("scope", "Any scope", [["global", "Everywhere"], ["group", "One group"], ["host", "One host"], ["target", "One image"]], "Scope")}
            {pick("expired", "Any end date", [["false", "In force"], ["soon", "Ends within 7 days"], ["true", "Ended"]], "End date")}
            <GroupPick value={f.get("group")} onChange={(group) => f.set({ group })} />
            {hosts.length > 1 && pick("host_id", "Any host", hosts.map((h) => [String(h.id), h.name]), "Host")}
            {f.any(EX) && <Button variant="ghost" className="text-muted-foreground" onClick={() => f.clear(EX)}><X /> Clear</Button>}
          </div>
        </div>
      }
    >
      <Paged query={query} page={f.page} size={size} onPage={(p) => f.set({ page: String(p) })} empty={f.any(EX) ? <Nothing onReset={() => f.clear(EX)}>No decision matches.</Nothing> : <Empty icon={<ShieldCheck />} title="No decisions yet" action={<Button asChild variant="outline"><Link to="/findings">Go to vulnerabilities</Link></Button>}>Everything counts. When you acknowledge, accept a risk, or dismiss a false positive, the decision appears here with its reason and end date.</Empty>}>
        {(rows) => (
          <table className="tbl max-md:[&_.wide]:hidden">
            <thead><tr><SortHead {...f.sort("vuln_id", "asc")}>Vulnerability</SortHead><SortHead className="wide" {...f.sort("severity")}>Severity</SortHead><SortHead {...f.sort("status", "asc")}>Decision</SortHead><SortHead className="wide" {...f.sort("scope", "asc")}>Applies to</SortHead><th className="wide">Reason</th><SortHead {...f.sort("expiry", "asc")}>Ends</SortHead><SortHead className="wide" {...f.sort("updated")}>Changed</SortHead><th><span className="sr-only">Remove</span></th></tr></thead>
            <tbody>{rows.map((r) => {
              const adv = vulnById.get(r.vuln_id)?.adv
              const soon = r.expires_at && !r.expired && Date.parse(r.expires_at) - Date.now() < 7 * DAY
              return (
                <tr key={r.id} className={cn(r.expired && "text-muted-foreground")}>
                  <td className="py-2!"><Link to={`/findings/${encodeURIComponent(r.vuln_id)}?status=all`} className="line-clamp-1 font-medium text-primary [overflow-wrap:anywhere] hover:underline">{adv?.title ?? r.vuln_id}</Link><span className="text-xs text-muted-foreground">{adv?.label ?? r.vuln_id}{r.kev && <Exploited className="ml-1.5" />}</span></td>
                  <td className="wide"><SevTag s={r.severity.toLowerCase() as Severity} /></td>
                  <td className="whitespace-nowrap">{TRIAGE[r.status].label}</td>
                  <td className="wide">{ruleScope(r)}</td>
                  <td className="wide"><span className="line-clamp-2 max-w-96 [overflow-wrap:anywhere]" title={r.note}>{r.note || <span className="text-muted-foreground">None given</span>}</span></td>
                  <td className={cn("whitespace-nowrap", soon && "font-medium text-critical")}>{r.expires_at ? `${r.expired ? "Ended " : ""}${date(r.expires_at)}` : "No end date"}</td>
                  <td className="wide whitespace-nowrap text-muted-foreground"><When t={r.updated_at} /></td>
                  <td className="n"><RemoveRule rule={r} /></td>
                </tr>
              )
            })}</tbody>
          </table>
        )}
      </Paged>
      <SideSheet side="left" open={filtersOpen} onOpenChange={setFiltersOpen} title="Queues">
        <div className="h-full overflow-y-auto pt-2"><FindingsRail f={f} on="exceptions" onClose={() => setFiltersOpen(false)} /></div>
      </SideSheet>
    </Workspace>
  )
}
