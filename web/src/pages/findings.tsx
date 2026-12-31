import { useEffect, useMemo, useRef, useState } from "react"
import { Link, useNavigate, useParams, useSearchParams } from "react-router"
import { keepPreviousData, queryOptions, usePrefetchQuery, useQuery } from "@tanstack/react-query"
import { Download, ShieldCheck, X } from "lucide-react"
import { DecisionForm, FindingDetail, FIX_STATE, RemoveRule, ruleScope, type DecisionVuln } from "@/components/finding"
import { csvList, ECO, Empty, Exploited, Failed, FilterTrigger, GroupPick, Inspector, Narrowed, Nothing, Paged, Pager, Pick, Rail, RailFacet, RailQueues, RailReset, Rows, Search, SEV, SevBars, SevCells, SevHeads, SevTag, SideSheet, SortHead, When, Workspace } from "@/components/parts"
import { Button } from "@/components/ui/button"
import { Checkbox } from "@/components/ui/checkbox"
import { Skeleton } from "@/components/ui/skeleton"
import { useFilters, useMedia, usePaged, useSettled, type Filters } from "@/hooks"
import { cn } from "@/lib/utils"
import { api, qs, type FindingRow, type HostVulnRow, type List as PageList, type LocationRow, type TriageRule, type VulnRow } from "@/lib/api"
import { absolute } from "@/lib/shell"
import { DAY, splitList, titleOf, type Severity } from "@/lib/model"
import { findingsFacetsQuery, targetNameQuery, useHosts, vulnLabel, vulnScopesQuery } from "@/lib/queries"
import { date, epss, num, plural } from "@/lib/format"
import { TRIAGE } from "@/lib/store"

const NO_FIX = "not-fixed,wont-fix,unknown"
// The names the server uses, so the CSV export takes the same filters.
const KEYS = ["q", "status", "severity", "fix", "kev", "new_days", "host_id", "target_id", "pkg_type", "pkg_name", "pkg_version", "group", "location"]
const SIZE = 100
const DEFAULTS = { status: "active", sort: "severity" }

const hostSummary = (hosts: string[], count: number) => (hosts.length && hosts.length <= 2 ? hosts.join(" and ") : `${num(count)} ${count === 1 ? "host" : "hosts"}`)
const capSeverity = (csv: string) =>
  csv
    .split(",")
    .filter(Boolean)
    .map((s) => s[0].toUpperCase() + s.slice(1).toLowerCase())
    .join(",")

export function FindingsPage() {
  const view = useSearchParams()[0].get("view") ?? ""
  return view === "exceptions" ? <Exceptions /> : view === "hosts" ? <ByHost /> : view === "locations" ? <ByLocation /> : view === "places" ? <Places /> : <List />
}

function useFindingsParams(f: Filters, extra: Record<string, string | number | undefined> = {}) {
  const settledQ = useSettled(f.get("q").trim(), 200)
  const groups = f.getAll("group")
  const groupKey = groups.join("\x1f")
  const status = f.get("status")
  const severity = capSeverity(f.get("severity"))
  const fix = f.get("fix")
  const kev = f.get("kev") ? "true" : ""
  const newDays = f.get("new_days")
  const hostId = f.get("host_id")
  const targetId = f.get("target_id")
  const pkgType = f.get("pkg_type")
  const pkgName = f.get("pkg_name")
  const pkgVersion = f.get("pkg_version")
  const location = f.get("location")
  const sort = f.get("sort")
  const order = f.get("order") || "desc"
  const page = f.page
  const extraKey = JSON.stringify(extra)

  return useMemo(() => {
    const parsedExtra = JSON.parse(extraKey) as Record<string, string | number | undefined>
    return {
      q: settledQ || undefined,
      status: status || "active",
      severity: severity || undefined,
      fix: fix || undefined,
      kev: kev || undefined,
      new_days: newDays || undefined,
      host_id: hostId || undefined,
      target_id: targetId || undefined,
      pkg_type: pkgType || undefined,
      pkg_name: pkgName || undefined,
      pkg_version: pkgVersion || undefined,
      group: groupKey ? groupKey.split("\x1f") : undefined,
      location: location || undefined,
      sort: sort || undefined,
      order,
      page,
      ...parsedExtra,
    }
  }, [settledQ, status, severity, fix, kev, newDays, hostId, targetId, pkgType, pkgName, pkgVersion, groupKey, location, sort, order, page, extraKey])
}

/** Like usePaged: call it before the hooks that suspend. */
function useFindingsList<T>(path: string, f: Filters, extra: Record<string, string | number | undefined> = {}) {
  const params = useFindingsParams(f, extra)
  const options = queryOptions({
    queryKey: ["findings", path, params] as const,
    queryFn: ({ signal }) => api.get<PageList<T>>(path, params, signal),
    placeholderData: keepPreviousData,
  })
  usePrefetchQuery(options)
  return useQuery(options)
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
  const navigate = useNavigate()
  const [sp] = useSearchParams()
  const status = f.get("status")
  const isExceptions = on === "exceptions"
  const facetsQuery = findingsFacetsQuery(isExceptions ? "active" : status)
  usePrefetchQuery(facetsQuery)
  const rules = usePaged<TriageRule>("/triage", { size: 1 }, { live: false })
  const { groups } = useHosts()
  const facets = useQuery(facetsQuery).data

  const grps = f.getAll("group")
  const groupKey = grps.join("\x1f")
  const ecoKey = f.get("pkg_type")

  const stats = useMemo(() => {
    const sevCounts = facets?.severity ?? {}
    const fixCounts = facets?.fix_state ?? {}
    const ecoMap = new Map((facets?.pkg_type ?? []).map((b) => [b.name, b.count]))
    const grpMap = new Map((facets?.group ?? []).map((b) => [b.name, b.count]))
    const selectedGrps = groupKey ? groupKey.split("\x1f") : []
    const selectedEcos = csvList(ecoKey)
    const allGroups = [...new Set([...groups, ...grpMap.keys(), ...selectedGrps])]
    const allEcos = [...new Set([...ecoMap.keys(), ...selectedEcos])]
    const ecos = allEcos.map((eco) => [eco, ecoMap.get(eco) ?? 0] as const).sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0]))
    const grpList = allGroups.map((g) => [g, grpMap.get(g) ?? 0] as const).filter(([g, n]) => n > 0 || selectedGrps.includes(g))
    return {
      needs: facets?.queues.needs,
      kev: facets?.queues.kev,
      fresh: facets?.queues.fresh_7d,
      fixable: facets?.queues.fixable,
      noFix: facets?.queues.no_fix,
      sevCounts,
      fixCounts,
      ecos,
      grps: grpList,
    }
  }, [facets, groups, groupKey, ecoKey])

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

  const severities: Severity[] = ["critical", "high", "medium", "low", "negligible", ...((stats.sevCounts.unknown ?? 0) > 0 || sevs.includes("unknown") ? (["unknown"] as const) : [])]
  const fixStates = FIX_STATES.filter((k) => (stats.fixCounts[k] ?? 0) > 0 || fixesSel.includes(k))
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
        items={severities.map((s) => ({ value: s, label: SEV[s], count: stats.sevCounts[s] ?? 0, checked: !isExceptions && sevs.includes(s) }))}
        onToggle={(s) => toggleFacet("severity", s)}
      />
      {fixStates.length > 0 && (
        <RailFacet
          title="Fix state"
          items={fixStates.map((k) => ({ value: k, label: FIX_STATE[k], count: stats.fixCounts[k] ?? 0, checked: !isExceptions && fixesSel.includes(k) }))}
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
  const { hostById } = useHosts()
  const navigate = useNavigate()
  const [sp] = useSearchParams()
  const activeCount =
    ["severity", "fix", "pkg_type"].reduce((n, k) => n + csvList(sp.get(k) ?? "").length, 0) +
    f.getAll("group").length +
    ["kev", "new_days"].filter((k) => sp.get(k)).length +
    (f.get("status") !== "active" ? 1 : 0)
  const hostObj = f.get("host_id") ? hostById.get(Number(f.get("host_id"))) : undefined
  const targetId = f.get("target_id")
  const targetName = useQuery(targetNameQuery(targetId)).data
  const csv = `/api/v1/vulnerabilities/export.csv${qs(Object.fromEntries(KEYS.map((k) => [k, k === "group" ? f.getAll("group") : k === "severity" ? capSeverity(f.get(k)) : k === "kev" && f.get(k) ? "true" : f.get(k)])))}`
  const hasNarrowed = Boolean(hostObj || targetId || f.get("pkg_name") || f.get("location") || f.get("status") !== "active")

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
          {targetId && <Narrowed onClear={() => f.set({ target_id: "" })}>{targetName || `Target #${targetId}`}</Narrowed>}
          {f.get("location") && <Narrowed onClear={() => f.set({ location: "" })}>{absolute(f.get("location"))}</Narrowed>}
          {f.get("status") !== "active" && <Narrowed onClear={() => f.set({ status: "" })}>Status: {STATUS_LABEL[f.get("status")] ?? f.get("status")}</Narrowed>}
        </div>
      )}
    </div>
  )
}

function ListSkeleton() {
  return (
    <div className="divide-y">
      {Array.from({ length: 10 }, (_, i) => (
        <div key={i} className="flex items-center gap-3 px-4 py-3">
          <Skeleton className="size-4 shrink-0" />
          <div className="flex-1 space-y-1.5">
            <Skeleton className="h-4 w-2/3" />
            <Skeleton className="h-3 w-1/3" />
          </div>
          <Skeleton className="h-3.5 w-12 shrink-0" />
        </div>
      ))}
    </div>
  )
}

function List() {
  const { id } = useParams()
  const navigate = useNavigate()
  const [sp] = useSearchParams()
  const f = useFilters(DEFAULTS)
  const query = useFindingsList<VulnRow>("/vulnerabilities", f, { size: SIZE })
  usePrefetchQuery(findingsFacetsQuery("all"))
  const { hosts: fleetHosts } = useHosts()
  const facets = useQuery(findingsFacetsQuery("all")).data
  const [picked, setPicked] = useState<Map<string, DecisionVuln>>(() => new Map())
  const [bulk, setBulk] = useState(false)
  const [filtersOpen, setFiltersOpen] = useState(false)
  const wide = useMedia("(min-width: 1024px)")

  const rows = query.data?.items ?? []
  const total = query.data?.total ?? 0
  const page = query.data?.page ?? f.page
  const pastEnd = Boolean(query.data && !rows.length && page > 1 && total > 0)
  const last = Math.max(1, Math.ceil(total / SIZE))
  useEffect(() => {
    if (pastEnd) f.set({ page: String(Math.min(page - 1, last)) })
  }, [pastEnd, page, last, f])

  const rowToDecision = (r: VulnRow): DecisionVuln => ({
    adv: { id: r.id, label: vulnLabel(r.id, r.aliases) },
    hosts: fleetHosts.filter((h) => splitList(r.host_names ?? "").includes(h.name)).map((h) => ({ id: h.id, name: h.name, group: h.group })),
  })

  const selectedRow = id
    ? rows.find((r) => r.id === id || vulnLabel(r.id, r.aliases) === id || splitList(r.aliases).includes(id))
    : wide
      ? rows[0]
      : undefined
  const selectedId = selectedRow?.id ?? id

  // Navigation renders as a transition, so held-down keys outrun `id`; the
  // cursor is what the keyboard moves.
  const cursor = useRef(selectedId)
  useEffect(() => { cursor.current = selectedId }, [selectedId])
  const open = (vid?: string, at = page) => {
    cursor.current = vid
    const search = new URLSearchParams(sp)
    if (at > 1) search.set("page", String(at))
    else search.delete("page")
    navigate({ pathname: vid ? `/findings/${encodeURIComponent(vid)}` : "/findings", search: search.toString() }, { replace: Boolean(id) })
  }
  const pick = (r: VulnRow) =>
    setPicked((prev) => {
      const next = new Map(prev)
      if (next.has(r.id)) next.delete(r.id)
      else next.set(r.id, rowToDecision(r))
      return next
    })

  // J and K move, X picks, / searches. Never while typing.
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if (e.metaKey || e.ctrlKey || e.altKey || (e.target as HTMLElement).closest("input, textarea, [role=dialog], [role=combobox], [role=listbox], [role=radiogroup], [role=menu]")) return
      if (e.key === "/") { e.preventDefault(); return document.getElementById("finding-search")?.focus() }
      if (e.key === "x" && cursor.current) {
        const cur = rows.find((r) => r.id === cursor.current)
        if (cur) return pick(cur)
      }
      const step = e.key === "j" ? 1 : e.key === "k" ? -1 : 0
      if (!step) return
      const at = rows.findIndex((r) => r.id === cursor.current) + step
      const next = rows[at]
      if (!next) return
      open(next.id, page)
      requestAnimationFrame(() => document.getElementById(`row-${next.id}`)?.scrollIntoView({ block: "nearest" }))
    }
    window.addEventListener("keydown", onKey)
    return () => window.removeEventListener("keydown", onKey)
  })

  const pickedVulns = useMemo(() => [...picked.values()], [picked])
  const pickedIds = useMemo(() => [...picked.keys()], [picked])
  const bulkScopes = useQuery({ ...vulnScopesQuery(pickedIds), enabled: bulk && pickedIds.length > 0 })
  const bulkVulns = useMemo(
    () =>
      pickedVulns.map((v, idx) =>
        idx === 0 && bulkScopes.data
          ? { ...v, hosts: bulkScopes.data.hosts, targets: bulkScopes.data.targets }
          : v,
      ),
    [pickedVulns, bulkScopes.data],
  )
  const endBulk = () => { setBulk(false); setPicked(new Map()) }
  const names = pickedVulns.map((v) => v.adv.label)
  const bulkForm = (
    <Inspector key="bulk" className="bg-background" title={`Decide on ${pickedVulns.length} at once`} note={names.length > 6 ? `${names.slice(0, 6).join(", ")} and ${names.length - 6} more` : names.join(", ")}>
      <div className="mt-5">
        {bulkScopes.isPending ? (
          <Rows rows={4} />
        ) : bulkScopes.error || !bulkScopes.data ? (
          <Failed what="Affected hosts and containers" error={bulkScopes.error ?? new Error("Could not load")} onRetry={() => void bulkScopes.refetch()} />
        ) : (
          <DecisionForm vulns={bulkVulns} onDone={endBulk} />
        )}
      </div>
    </Inspector>
  )

  const fleetClean = facets !== undefined && facets.total_vulns === 0 && !f.any(KEYS)

  return (
    <Workspace
      label="Details"
      rail={<FindingsRail f={f} on="" />}
      panelClass="lg:block border-l bg-background w-[26.5rem] xl:w-[28.5rem] 2xl:w-[30rem] wall:w-[34%]"
      panel={bulk && pickedVulns.length ? bulkForm : selectedId ? <FindingDetail key={selectedId} id={selectedId} preview={selectedRow} /> : <Nothing>Pick a vulnerability to see its details.</Nothing>}
      head={<FindingsToolbar f={f} on="" onOpenFilters={() => setFiltersOpen(true)} />}
    >
      {query.isPending || pastEnd ? (
        <ListSkeleton />
      ) : query.error ? (
        <Failed what="Findings" error={query.error} onRetry={() => void query.refetch()} />
      ) : fleetClean ? (
        <Empty icon={<ShieldCheck />} title="No findings">The last scan of every host came back clean.</Empty>
      ) : rows.length ? (
        <>
          <div className="sticky top-0 z-10 flex items-center gap-3 border-b bg-background px-4 py-2 text-xs text-muted-foreground">
            <Checkbox
              aria-label="Pick this page"
              checked={rows.every((r) => picked.has(r.id)) ? true : rows.some((r) => picked.has(r.id)) ? "indeterminate" : false}
              onCheckedChange={(c) => {
                setPicked((prev) => {
                  const next = new Map(prev)
                  if (c === true) for (const r of rows) next.set(r.id, rowToDecision(r))
                  else for (const r of rows) next.delete(r.id)
                  return next
                })
              }}
            />
            <span className="min-w-0 flex-1">{plural(total, "vulnerability", "vulnerabilities")}</span>
            <span className="w-24 shrink-0 text-right max-sm:hidden">Exploit chance</span>
            <span className="w-12 shrink-0 text-right">CVSS</span>
          </div>
          <div className={cn("divide-y", query.isPlaceholderData && "opacity-60 transition-opacity")}>
            {rows.map((r) => {
              const label = vulnLabel(r.id, r.aliases)
              const title = titleOf(r.description, r.id)
              const severity = r.severity.toLowerCase() as Severity
              const packages = splitList(r.packages)
              const hosts = splitList(r.host_names ?? "")
              const isSelected = wide && selectedId === r.id
              return (
                <div
                  key={r.id}
                  id={`row-${r.id}`}
                  data-on={isSelected}
                  onClick={() => open(r.id)}
                  className={cn(
                    "flex cursor-pointer items-center gap-3 border-l-2 border-l-transparent px-4 py-2.5 transition-colors hover:bg-hover",
                    isSelected && "border-l-primary bg-chosen hover:bg-chosen",
                  )}
                >
                  <div onClick={(e) => e.stopPropagation()} className="flex shrink-0 items-center">
                    <Checkbox checked={picked.has(r.id)} onCheckedChange={() => pick(r)} aria-label={`Pick ${label}`} />
                  </div>
                  <SevBars s={severity} className="shrink-0" />
                  <div className="min-w-0 flex-1">
                    <button
                      type="button"
                      aria-current={selectedId === r.id || undefined}
                      onClick={(e) => { e.stopPropagation(); open(r.id) }}
                      className="block max-w-full truncate rounded text-left font-medium text-foreground outline-none focus-visible:ring-2 focus-visible:ring-ring/50"
                      title={title}
                    >
                      {title}
                      {r.kev && <Exploited className="ml-1.5" />}
                    </button>
                    <p className="truncate text-xs text-muted-foreground">
                      {label}{packages.length > 0 ? ` in ${packages[0]}${packages.length > 1 ? ` +${packages.length - 1}` : ""}` : ""}, {hostSummary(hosts, r.hosts)}
                      {(r.open ?? 1) > 0 && !r.fixable && " · no fix yet"}
                      {r.status !== "open" && ` · ${TRIAGE[r.status].label.toLowerCase()}`}
                    </p>
                  </div>
                  <span
                    className={cn("w-24 shrink-0 text-right text-xs max-sm:hidden", r.epss >= 0.5 ? "font-semibold text-foreground" : "text-muted-foreground")}
                    title={r.epss_pct ? `Higher than ${Math.min(99, Math.floor(r.epss_pct * 100))}% of all known vulnerabilities` : undefined}
                  >
                    {epss(r.epss)}
                  </span>
                  <span className={cn("w-12 shrink-0 text-right text-xs", r.cvss >= 9 ? "font-semibold text-foreground" : "text-muted-foreground")}>
                    {r.cvss ? r.cvss.toFixed(1) : "—"}
                  </span>
                </div>
              )
            })}
          </div>
        </>
      ) : (
        <Nothing onReset={() => f.clear(KEYS)}>No vulnerability matches.</Nothing>
      )}
      {picked.size > 0 && !bulk && (
        <div className="sticky bottom-14 z-20 mx-auto mb-4 flex w-fit animate-in items-center gap-2 rounded bg-primary py-1.5 pr-1.5 pl-4 text-primary-foreground shadow-float duration-200 fade-in slide-in-from-bottom-3 max-lg:fixed max-lg:inset-x-0 max-lg:mb-0">
          <span className="mr-2 font-medium">{picked.size} picked</span>
          <Button variant="secondary" onClick={() => setBulk(true)}>Decide on these</Button>
          <Button variant="ghost" size="icon" className="hover:bg-white/12 hover:text-current dark:hover:bg-black/10" aria-label="Unpick all" onClick={endBulk}><X /></Button>
        </div>
      )}
      <Pager total={total} page={page} size={SIZE} onPage={(p) => f.set({ page: String(p) })} />
      <SideSheet side="left" open={filtersOpen} onOpenChange={setFiltersOpen} title="Filters">
        <div className="h-full overflow-y-auto pt-2"><FindingsRail f={f} on="" onClose={() => setFiltersOpen(false)} /></div>
      </SideSheet>
      <SideSheet open={!wide && Boolean(id)} onOpenChange={(o) => !o && open()} title={selectedRow ? vulnLabel(selectedRow.id, selectedRow.aliases) : (id ?? "Details")}>
        {selectedId ? <FindingDetail key={selectedId} id={selectedId} preview={selectedRow} /> : null}
      </SideSheet>
      <SideSheet open={!wide && bulk && pickedVulns.length > 0} onOpenChange={setBulk} title="Decide on several">{bulkForm}</SideSheet>
    </Workspace>
  )
}

const PLACE_SORTS: [string, string][] = [["severity", "Priority"], ["epss", "Exploit chance"], ["cvss", "CVSS"], ["host", "Host"], ["package", "Package"], ["seen", "First seen"], ["id", "ID"]]

/** One row per installed package and vulnerability. */
function Places() {
  const f = useFilters(DEFAULTS)
  const [filtersOpen, setFiltersOpen] = useState(false)
  const query = useFindingsList<FindingRow>("/findings", f, { size: SIZE })
  return (
    <Workspace
      rail={<FindingsRail f={f} on="places" />}
      head={<FindingsToolbar f={f} on="places" sortOptions={PLACE_SORTS} onOpenFilters={() => setFiltersOpen(true)} />}
    >
      <Paged query={query} page={f.page} size={SIZE} onPage={(p) => f.set({ page: String(p) })} empty={<Nothing onReset={() => f.clear(KEYS)}>Nothing matches.</Nothing>}>
        {(rows) => (
          <div className="max-lg:overflow-x-auto"><table className="tbl max-md:[&_.wide]:hidden">
            <thead><tr><SortHead {...f.sort("id")}>Vulnerability</SortHead><SortHead {...f.sort("severity")}>Severity</SortHead><SortHead {...f.sort("package", "asc")}>Package</SortHead><th className="wide">Fixed in</th><SortHead className="wide n" {...f.sort("epss")}>Exploit chance</SortHead><SortHead className="wide" {...f.sort("host", "asc")}>Host</SortHead><th className="hidden desk:table-cell">File</th><SortHead className="wide" {...f.sort("seen")}>First seen</SortHead><th className="wide">Status</th></tr></thead>
            <tbody>{rows.map((x) => {
              const label = vulnLabel(x.vuln_id, x.aliases)
              const title = titleOf(x.description ?? "", x.vuln_id)
              return (
                <tr key={x.id}>
                  <td className="whitespace-nowrap"><Link to={`/findings/${encodeURIComponent(x.vuln_id)}?status=all`} title={title} className="font-medium text-primary hover:underline">{label}</Link>{x.kev && <Exploited className="ml-1.5" />}</td>
                  <td><SevTag s={x.severity.toLowerCase() as Severity} /></td>
                  <td className="[overflow-wrap:anywhere]">{x.pkg_name}<span className="block text-xs text-muted-foreground">{x.pkg_version}, {x.pkg_type}</span></td>
                  <td className="wide text-muted-foreground"><span className="line-clamp-2 max-w-56 [overflow-wrap:anywhere]" title={x.fix_versions}>{x.fix_versions || FIX_STATE[x.fix_state]}</span></td>
                  <td className="wide n">{epss(x.epss)}</td>
                  <td className="wide"><Link to={`/hosts/${x.host_id}`} className="font-medium text-primary hover:underline">{x.host_name}</Link>{x.target_name !== "/" && <span className="block text-xs text-muted-foreground [overflow-wrap:anywhere]">{x.target_name}</span>}</td>
                  <td className="hidden max-w-72 text-muted-foreground [overflow-wrap:anywhere] desk:table-cell">{x.location && absolute(x.location)}</td>
                  <td className="wide whitespace-nowrap text-muted-foreground"><When t={x.first_seen} /></td>
                  <td className="wide whitespace-nowrap text-muted-foreground">{TRIAGE[x.status].label}</td>
                </tr>
              )
            })}</tbody>
          </table></div>
        )}
      </Paged>
      <SideSheet side="left" open={filtersOpen} onOpenChange={setFiltersOpen} title="Filters">
        <div className="h-full overflow-y-auto pt-2"><FindingsRail f={f} on="places" onClose={() => setFiltersOpen(false)} /></div>
      </SideSheet>
    </Workspace>
  )
}

const HOST_SORTS: [string, string][] = [["severity", "Priority"], ["vulns", "Vulnerabilities"], ["places", "Places"], ["risk", "Risk"], ["seen", "Newest"], ["name", "Host"]]
const FILE_SORTS: [string, string][] = [["severity", "Priority"], ["vulns", "Vulnerabilities"], ["places", "Places"], ["risk", "Risk"], ["seen", "Newest"], ["file", "File"]]

/** Keep the other filters when going from a group to its findings. */
const useDrill = () => { const [sp] = useSearchParams(); return (patch: Record<string, string | number>) => { const n = new URLSearchParams([...sp].filter(([k]) => KEYS.includes(k))); for (const [k, v] of Object.entries(patch)) n.set(k, String(v)); return `/findings?${n}` } }

function ByHost() {
  const f = useFilters(DEFAULTS)
  const drill = useDrill()
  const [filtersOpen, setFiltersOpen] = useState(false)
  const query = useFindingsList<HostVulnRow>("/findings/by-host", f, { size: SIZE })
  return (
    <Workspace
      rail={<FindingsRail f={f} on="hosts" />}
      head={<FindingsToolbar f={f} on="hosts" sortOptions={HOST_SORTS} onOpenFilters={() => setFiltersOpen(true)} />}
    >
      <Paged query={query} page={f.page} size={SIZE} onPage={(p) => f.set({ page: String(p) })} empty={<Nothing onReset={() => f.clear(KEYS)}>No host matches.</Nothing>}>
        {(rows) => (
          <div className="max-lg:overflow-x-auto"><table className="tbl max-md:[&_.wide]:hidden">
            <thead><tr><SortHead {...f.sort("name", "asc")}>Host</SortHead><th className="wide">Group</th><SevHeads /><SortHead className="n" {...f.sort("vulns")}>Vulnerabilities</SortHead><SortHead className="n wide" {...f.sort("places")}>Places</SortHead><th className="n wide">Fixable</th><th className="n wide">Exploited</th><SortHead className="n wide" {...f.sort("risk")}>Highest risk</SortHead><SortHead className="n wide" {...f.sort("seen")}>Newest</SortHead><th><span className="sr-only">Open</span></th></tr></thead>
            <tbody>{rows.map((r) => (
              <tr key={r.host_id}>
                <td><span className="flex items-center gap-1.5"><Link to={drill({ host_id: r.host_id })} className="font-medium text-primary hover:underline">{r.host_name}</Link>{r.kev > 0 && <Exploited />}</span></td>
                <td className="wide text-muted-foreground">{r.group}</td><SevCells c={r} /><td className="n">{num(r.vulns)}</td><td className="n wide">{num(r.total)}</td><td className="n wide">{num(r.fixable)}</td><td className="n wide">{r.kev || <span className="text-muted-foreground/50">0</span>}</td><td className="n wide">{r.max_risk.toFixed(1)}</td><td className="n wide whitespace-nowrap text-muted-foreground"><When t={r.last_seen || r.first_seen} /></td>
                <td className="n"><Button asChild variant="ghost" size="sm"><Link to={`/hosts/${r.host_id}`}>Host page</Link></Button></td>
              </tr>
            ))}</tbody>
          </table></div>
        )}
      </Paged>
      <SideSheet side="left" open={filtersOpen} onOpenChange={setFiltersOpen} title="Filters">
        <div className="h-full overflow-y-auto pt-2"><FindingsRail f={f} on="hosts" onClose={() => setFiltersOpen(false)} /></div>
      </SideSheet>
    </Workspace>
  )
}

function ByLocation() {
  const f = useFilters(DEFAULTS)
  const drill = useDrill()
  const [filtersOpen, setFiltersOpen] = useState(false)
  // Narrow screens hide these, unless the list is sorted by them.
  const [vulns, places, risk, seen] = [["vulns", "wide"], ["places", "wide"], ["risk", "wider"], ["seen", "wider"]].map(([k, hide]) => !f.sort(k).on && hide)
  const query = useFindingsList<LocationRow>("/findings/by-location", f, { size: SIZE })
  return (
    <Workspace
      rail={<FindingsRail f={f} on="locations" />}
      head={<FindingsToolbar f={f} on="locations" sortOptions={FILE_SORTS} onOpenFilters={() => setFiltersOpen(true)} />}
    >
      <Paged query={query} page={f.page} size={SIZE} onPage={(p) => f.set({ page: String(p) })} empty={<Nothing onReset={() => f.clear(KEYS)}>No file matches.</Nothing>}>
        {(rows) => (
          <div className="max-lg:overflow-x-auto"><table className="tbl max-md:[&_.wide]:hidden max-2xl:[&_.wider]:hidden">
            <thead><tr><SortHead {...f.sort("file", "asc")}>File</SortHead><SortHead {...f.sort("name", "asc")}>Host</SortHead><th className="wider">Packages</th><SevHeads /><SortHead className={cn("n", vulns)} {...f.sort("vulns")}>Vulnerabilities</SortHead><SortHead className={cn("n", places)} {...f.sort("places")}>Places</SortHead><SortHead className={cn("n", risk)} {...f.sort("risk")}>Highest risk</SortHead><SortHead className={cn("n", seen)} {...f.sort("seen")}>Newest</SortHead></tr></thead>
            <tbody>{rows.map((r) => {
              const pkgs = splitList(r.packages)
              return (
                <tr key={`${r.target_id}:${r.location}`}>
                  <td className="min-w-56 [overflow-wrap:anywhere]">{r.location ? <Link className="font-medium text-primary hover:underline" to={drill({ target_id: r.target_id, location: r.location })}>{absolute(r.location)}</Link> : <span className="text-muted-foreground">No path reported</span>}{r.kev > 0 && <Exploited className="ml-1.5" />}</td>
                  <td className="lg:min-w-36"><Link to={`/hosts/${r.host_id}`} className="font-medium text-primary hover:underline">{r.host_name}</Link>{r.target_name !== "/" && <span className="block text-xs text-muted-foreground [overflow-wrap:anywhere]">{r.target_name}</span>}</td>
                  <td className="wider text-muted-foreground"><span className="block max-w-60 truncate" title={pkgs.join(", ")}>{pkgs.length > 3 ? `${pkgs.slice(0, 2).join(", ")} and ${pkgs.length - 2} more` : pkgs.join(", ")}</span></td>
                  <SevCells c={r} /><td className={cn("n", vulns)}>{num(r.vulns)}</td><td className={cn("n", places)}>{num(r.total)}</td><td className={cn("n", risk)}>{r.max_risk.toFixed(1)}</td><td className={cn("n whitespace-nowrap text-muted-foreground", seen)}><When t={r.last_seen || r.first_seen} /></td>
                </tr>
              )
            })}</tbody>
          </table></div>
        )}
      </Paged>
      <SideSheet side="left" open={filtersOpen} onOpenChange={setFiltersOpen} title="Filters">
        <div className="h-full overflow-y-auto pt-2"><FindingsRail f={f} on="locations" onClose={() => setFiltersOpen(false)} /></div>
      </SideSheet>
    </Workspace>
  )
}

const EX = ["q", "scope", "status", "expired", "group", "host_id"]
function Exceptions() {
  const f = useFilters({ sort: "updated" })
  const [filtersOpen, setFiltersOpen] = useState(false)
  const size = 50
  const query = usePaged<TriageRule>("/triage", { q: f.get("q"), scope: f.get("scope"), status: f.get("status"), expired: f.get("expired"), group: f.get("group"), host_id: f.get("host_id"), page: f.page, size, sort: f.get("sort"), order: f.get("order") || "desc" }, { live: false })
  const { hosts } = useHosts()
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
              const title = titleOf(r.description ?? "", r.vuln_id)
              const label = vulnLabel(r.vuln_id, r.aliases)
              const soon = r.expires_at && !r.expired && Date.parse(r.expires_at) - Date.now() < 7 * DAY
              return (
                <tr key={r.id} className={cn(r.expired && "text-muted-foreground")}>
                  <td className="py-2!"><Link to={`/findings/${encodeURIComponent(r.vuln_id)}?status=all`} className="line-clamp-1 font-medium text-primary [overflow-wrap:anywhere] hover:underline">{title}</Link><span className="text-xs text-muted-foreground">{label}{r.kev && <Exploited className="ml-1.5" />}</span></td>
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
