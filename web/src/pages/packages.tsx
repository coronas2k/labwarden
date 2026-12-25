import { useState } from "react"
import { Link } from "react-router"
import { useQuery } from "@tanstack/react-query"
import { PackageSearch } from "lucide-react"
import {
  CopyButton,
  csvList,
  ECO,
  Empty,
  Exploited,
  Facts,
  FilterTrigger,
  Inspector,
  Narrowed,
  Nothing,
  Paged,
  Pick,
  Rail,
  RailFacet,
  RailQueues,
  RailReset,
  Search,
  Section,
  SevBars,
  sevText,
  SideSheet,
  Workspace,
} from "@/components/parts"
import { Button } from "@/components/ui/button"
import { useFilters, useMedia, usePaged } from "@/hooks"
import { cn } from "@/lib/utils"
import { api, qs, type PackageInventoryRow, type PackageList } from "@/lib/api"
import { absolute } from "@/lib/shell"
import type { Severity } from "@/lib/model"
import { useHosts } from "@/lib/queries"
import { num, plural } from "@/lib/format"

const KEYS = ["q", "name", "version", "type", "group", "host_id", "target_id", "vulnerable"]
const FACET_KEYS = ["version", "type", "group", "host_id", "vulnerable"]
const SIZE = 50
const SORT_OPTIONS: [string, string][] = [
  ["name", "Name"],
  ["vulns", "Most findings"],
  ["hosts", "Most hosts"],
  ["type", "Ecosystem"],
  ["version", "Version"],
]
const keyOf = (p: PackageInventoryRow) => `${p.pkg_type}|${p.name}|${p.version}|${p.purl}`
const counts = (p: PackageInventoryRow) => ({ critical: p.critical, high: p.high, medium: p.medium, low: p.low, negligible: p.negligible, unknown: p.unknown })
const topSeverity = (p: PackageInventoryRow): Severity | null => {
  if (p.critical > 0) return "critical"
  if (p.high > 0) return "high"
  if (p.medium > 0) return "medium"
  if (p.low > 0) return "low"
  if (p.negligible > 0) return "negligible"
  if (p.unknown > 0) return "unknown"
  return null
}

export function PackagesPage() {
  const f = useFilters({ sort: "name" })
  const [name, setName] = useState("")
  const [sheet, setSheet] = useState(false)
  const [filtersOpen, setFiltersOpen] = useState(false)
  const desktop = useMedia("(min-width: 1024px)")
  const types = useQuery({ queryKey: ["ecosystems"], queryFn: () => api.get<string[]>("/packages/ecosystems") })
  const sort = f.get("sort")
  const order = f.get("order") || (sort === "name" || sort === "type" ? "asc" : "desc")
  const groupsSel = f.getAll("group")
  const q = usePaged<PackageInventoryRow>(
    "/packages",
    {
      q: f.get("q"),
      name: f.get("name"),
      target_id: f.get("target_id"),
      sort,
      order,
      version: f.get("version"),
      pkg_type: f.get("type"),
      group: groupsSel,
      host_id: f.get("host_id"),
      vulnerable: f.get("vulnerable") ? "true" : "",
      page: f.page,
      size: SIZE,
    },
    { live: (data) => ((data as PackageList | undefined)?.index_status?.pending ? 5_000 : 60_000) },
  )
  const { hosts, groups } = useHosts()
  const typesSel = csvList(f.get("type"))
  const hostsSel = csvList(f.get("host_id"))
  const vulnerable = Boolean(f.get("vulnerable"))
  const version = f.get("version")
  const filterCount = FACET_KEYS.reduce((n, k) => n + (k === "group" ? groupsSel.length : csvList(f.get(k)).length), 0)

  const index = (q.data as PackageList | undefined)?.index_status
  const rows = q.data?.items ?? []
  const sel = rows.find((p) => keyOf(p) === name) ?? rows[0]
  const detail = sel ? <Detail key={keyOf(sel)} p={sel} scope={{ group: groupsSel, host_id: hostsSel.length === 1 ? hostsSel[0] : "", target_id: f.get("target_id") }} /> : <Nothing>Nothing to show.</Nothing>
  const show = (p: PackageInventoryRow) => { setName(keyOf(p)); if (!desktop) setSheet(true) }

  const ecoList = [...new Set([...(Array.isArray(types.data) ? types.data : []), ...typesSel])].sort((a, b) => (ECO[a] ?? a).localeCompare(ECO[b] ?? b))

  const buildRail = (close?: () => void) => {
    const versionId = close ? "pkg-version-sheet" : "pkg-version"
    return (
    <Rail>
      <RailQueues
        items={[
          { id: "all", label: "All packages", active: !vulnerable, onClick: () => { f.set({ vulnerable: "" }); close?.() } },
          { id: "vuln", label: "With findings", active: vulnerable, onClick: () => { f.set({ vulnerable: "1" }); close?.() } },
        ]}
      />
      <div className="px-2">
        <label htmlFor={versionId} className="mb-1.5 block text-xs font-semibold text-foreground">Exact version</label>
        <Search
          id={versionId}
          value={version}
          onChange={(v) => f.set({ version: v })}
          label="e.g. 3.0.13-1"
          className="w-full sm:w-full [&_input]:bg-background [&_input]:text-xs"
        />
      </div>
      {ecoList.length > 0 && (
        <RailFacet
          title="Ecosystem"
          items={ecoList.map((t) => ({ value: t, label: ECO[t] ?? t, checked: typesSel.includes(t) }))}
          onToggle={(t) => f.toggle("type", t)}
        />
      )}
      {groups.length > 0 && (
        <RailFacet
          title="Group"
          items={groups.map((g) => ({ value: g, label: g, checked: groupsSel.includes(g) }))}
          onToggle={(g) => f.toggleAll("group", g)}
        />
      )}
      {(hosts.length > 1 || hostsSel.length > 0) && (
        <RailFacet
          title="Host"
          items={hosts.map((h) => ({ value: String(h.id), label: h.name, checked: hostsSel.includes(String(h.id)) }))}
          onToggle={(id) => f.toggle("host_id", id)}
        />
      )}
      {f.any(KEYS) && <RailReset onClick={() => { f.clear(KEYS); close?.() }} />}
    </Rail>
    )
  }

  const hasContext = Boolean(f.get("name") || f.get("target_id") || (index && (index.pending > 0 || index.failed > 0)))

  return (
    <Workspace
      rail={buildRail()}
      railLabel="Package filters"
      label="Where it runs"
      panel={detail}
      panelClass="border-l lg:block lg:w-[25rem] xl:w-[27rem] 2xl:w-[28.5rem] wall:w-[32%]"
      head={
        <div className="shrink-0 border-b bg-background px-4 py-2.5 lg:px-5">
          <h1 className="sr-only">Packages</h1>
          <div className="flex flex-wrap items-center gap-2">
            <FilterTrigger count={filterCount} onClick={() => setFiltersOpen(true)} />
            <Search icon value={f.get("q")} onChange={(v) => f.set({ q: v })} label="Name, version, PURL or host" className="min-w-44 flex-1" />
            <Pick label="Sort" value={sort} idle="name" onChange={(v) => f.set({ sort: v, order: "" })} options={SORT_OPTIONS} />
          </div>
          {hasContext && (
            <div className="mt-2 flex flex-wrap items-center gap-2 text-xs text-muted-foreground">
              {f.get("name") && <Narrowed onClear={() => f.set({ name: "" })}>{f.get("name")}</Narrowed>}
              {f.get("target_id") && <Narrowed onClear={() => f.set({ target_id: "" })}>One package list</Narrowed>}
              {index && index.pending > 0 && <span>{plural(index.pending, "list")} still being read.</span>}
              {index && index.failed > 0 && (
                <span>
                  <Link className="link font-medium text-critical" to="/activity/logs?level=error,warn">{plural(index.failed, "list")}</Link> could not be read.
                </span>
              )}
            </div>
          )}
        </div>
      }
    >
      <Paged
        query={q}
        page={f.page}
        size={SIZE}
        onPage={(p) => f.set({ page: String(p) })}
        empty={f.any(KEYS) ? <Nothing onReset={() => f.clear(KEYS)}>No host runs a package like that.</Nothing> : <Empty icon={<PackageSearch />} title="No package lists yet">They arrive with the first report of each host.</Empty>}
      >
        {(items) => (
          <div>
            <div className="flex items-center justify-between gap-3 border-b bg-background px-4 py-2 text-xs text-muted-foreground lg:px-5">
              <span>{q.data ? plural(q.data.total, "package") : "Packages"}</span>
              <div className="flex shrink-0 items-center gap-4">
                <span className="w-12 text-right max-sm:hidden">Hosts</span>
                <span className="w-14 text-right">Critical</span>
                <span className="w-12 text-right">Open</span>
              </div>
            </div>
            <ul className="divide-y">
              {items.map((p) => {
                const on = Boolean(desktop && sel && keyOf(sel) === keyOf(p))
                const topSev = topSeverity(p)
                const hostNames = [...new Set(p.targets.map((t) => t.host_name))]
                const hostNote = hostNames.length <= 2 ? hostNames.join(" and ") : `${num(hostNames.length)} hosts`
                return (
                  <li
                    key={keyOf(p)}
                    data-on={on}
                    onClick={() => show(p)}
                    className={cn(
                      "flex cursor-pointer items-center gap-3 border-l-2 border-l-transparent px-4 py-2.5 transition-colors hover:bg-hover lg:px-5",
                      on && "border-l-primary bg-chosen hover:bg-chosen",
                    )}
                  >
                    <div className="flex w-4 shrink-0 items-center justify-center">
                      {topSev ? <SevBars s={topSev} /> : <span className="size-1.5 rounded-full bg-border" aria-hidden="true" />}
                    </div>
                    <div className="min-w-0 flex-1">
                      <div className="flex items-center gap-1.5">
                        <button
                          type="button"
                          aria-current={on || undefined}
                          onClick={(e) => { e.stopPropagation(); show(p) }}
                          className="truncate rounded text-left font-medium text-foreground outline-none focus-visible:ring-2 focus-visible:ring-ring/50"
                        >
                          {p.name}
                        </button>
                        <span className="truncate font-mono text-xs text-muted-foreground">{p.version}</span>
                        {p.kev > 0 && <Exploited />}
                      </div>
                      <p className="mt-0.5 truncate text-xs text-muted-foreground">
                        {ECO[p.pkg_type] ?? p.pkg_type} · {hostNote}
                        {p.targets.length > hostNames.length && ` · ${plural(p.targets.length, "place")}`}
                      </p>
                    </div>
                    <div className="flex shrink-0 items-center gap-4 tabular-nums">
                      <span className="w-12 text-right text-xs text-muted-foreground max-sm:hidden" title={plural(p.targets.length, "place")}>{num(p.hosts)}</span>
                      <span className={cn("w-14 text-right text-xs", p.critical > 0 ? "font-semibold text-critical" : "text-muted-foreground")}>{p.critical > 0 ? num(p.critical) : "—"}</span>
                      <span className={cn("w-12 text-right font-medium", p.total > 0 ? "text-foreground" : "text-muted-foreground")}>{p.total > 0 ? num(p.total) : "—"}</span>
                    </div>
                  </li>
                )
              })}
            </ul>
          </div>
        )}
      </Paged>
      <SideSheet side="left" open={filtersOpen} onOpenChange={setFiltersOpen} title="Package filters">
        <div className="h-full overflow-y-auto pt-10">{buildRail(() => setFiltersOpen(false))}</div>
      </SideSheet>
      <SideSheet open={sheet && !desktop} onOpenChange={setSheet} title="Selected package">{detail}</SideSheet>
    </Workspace>
  )
}

function Detail({ p, scope }: { p: PackageInventoryRow; scope: { group: string[]; host_id: string; target_id: string } }) {
  const findingsTo = `/findings${qs({ pkg_name: p.name, pkg_version: p.version, pkg_type: p.pkg_type, group: scope.group, host_id: scope.host_id, target_id: scope.target_id })}`
  return (
    <Inspector title={<span className="[overflow-wrap:anywhere]">{p.name}</span>} note={p.version} actions={p.vulns > 0 ? <Button asChild variant="outline"><Link to={findingsTo}>See its findings</Link></Button> : undefined}>
      <Facts className="mt-3" rows={[["Type", ECO[p.pkg_type] ?? p.pkg_type], ["Findings", p.total ? `${num(p.total)}: ${sevText(counts(p))}` : "None"]]} />
      <Section title={`In ${plural(p.targets.length, "place")}`}>
        <ul className="-mx-2">{p.targets.map((t) => <li key={t.id + t.location}><Link to={`/hosts/${t.host_id}`} className="block rounded px-2 py-1.5 transition-colors outline-none hover:bg-hover focus-visible:ring-2 focus-visible:ring-ring/50"><span className="font-medium">{t.host_name}</span>{t.name !== "/" && <span className="text-muted-foreground [overflow-wrap:anywhere]"> in {t.name}</span>}{t.location && <span className="block text-xs text-muted-foreground [overflow-wrap:anywhere]">{absolute(t.location)}</span>}</Link></li>)}</ul>
      </Section>
      {p.purl && <Section title="Package URL" end={<CopyButton text={p.purl} label="Copy" variant="outline" size="sm" />}><p className="font-mono text-xs [overflow-wrap:anywhere]">{p.purl}</p></Section>}
    </Inspector>
  )
}
