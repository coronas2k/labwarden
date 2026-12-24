import { useMemo, useState } from "react"
import { Link, useNavigate } from "react-router"
import { useQuery } from "@tanstack/react-query"
import { ChevronRight, CloudCog, Container, Server, Unplug } from "lucide-react"
import {
  csvList,
  Empty,
  Exploited,
  FilterTrigger,
  HEALTH,
  Health,
  Inspector,
  KIND,
  Nothing,
  Pick,
  Rail,
  RailFacet,
  RailQueues,
  RailReset,
  Search,
  SevBars,
  SideSheet,
  When,
  Workspace,
} from "@/components/parts"
import { Button } from "@/components/ui/button"
import { useFilters, useMedia } from "@/hooks"
import { cn } from "@/lib/utils"
import { api, type EOLInfo, type HostRow, type HostStatus } from "@/lib/api"
import { agentOutdated, countSeverity, distroName, osName, useModel, useSystem, type EolOverview, type Severity } from "@/lib/model"
import { date, num, plural, span } from "@/lib/format"
import { useSheet } from "@/lib/useSheet"

const ended = (h: HostRow) => h.eol?.state === "eol" || (h.eol_targets ?? 0) > 0
const ending = (h: HostRow) => h.eol?.state === "approaching" || (h.eol_approaching_targets ?? 0) > 0

const BY: Record<string, (a: HostRow, b: HostRow) => number> = {
  score: (a, b) => b.score - a.score,
  name: (a, b) => a.name.localeCompare(b.name),
  total: (a, b) => b.total - a.total,
  targets: (a, b) => b.targets - a.targets,
  seen: (a, b) => b.last_seen.localeCompare(a.last_seen),
  health: (a, b) => Number(b.status !== "ok") - Number(a.status !== "ok"),
}

const SORT_OPTIONS: [string, string][] = [
  ["score", "Priority"],
  ["name", "Name"],
  ["total", "Most findings"],
  ["seen", "Last report"],
  ["health", "Health"],
]

const GROUP_OPTIONS: [string, string][] = [
  ["group", "Grouped by group"],
  ["kind", "Grouped by kind"],
  ["none", "Not grouped"],
]

const HEALTH_KEYS: HostStatus[] = ["ok", "stale", "failing"]
const KEYS = ["q", "group", "kind", "status", "eol", "agent"]
const FACET_KEYS = ["group", "kind", "status", "eol", "agent"]
const month = (d: string) => date(d, { month: "short", year: "numeric" })

const topSeverity = (c: ReturnType<typeof countSeverity>): Severity | null => {
  if (c.critical > 0) return "critical"
  if (c.high > 0) return "high"
  if (c.medium > 0) return "medium"
  if (c.low > 0) return "low"
  if (c.negligible > 0) return "negligible"
  if (c.unknown > 0) return "unknown"
  return null
}

const KindIcon = ({ kind }: { kind: string }) => {
  const Icon = kind === "docker" ? Container : kind === "central" ? CloudCog : Server
  return <Icon className="size-3.5 shrink-0 text-muted-foreground" aria-hidden="true" />
}

const sameSet = (a: string[], b: string[]) => a.length === b.length && b.every((x) => a.includes(x))

export const EolText = ({ eol }: { eol?: EOLInfo }) =>
  !eol?.eol_from ? (
    <span className="text-muted-foreground">Not known</span>
  ) : eol.state === "eol" ? (
    <span className="font-medium text-critical">Ended {month(eol.eol_from)}</span>
  ) : (
    <span className={eol.state === "approaching" ? "font-medium text-foreground" : "text-muted-foreground"}>{month(eol.eol_from)}</span>
  )

export function HostsPage() {
  const { hosts, byHost } = useModel()
  const addHost = useSheet("add-host")
  const system = useSystem()
  const navigate = useNavigate()
  const f = useFilters({ by: "group", sort: "score" })
  const [filtersOpen, setFiltersOpen] = useState(false)
  const desktop = useMedia("(min-width: 1024px)")
  const serverAgent = system.data?.agent_version

  const [q, kind, health, eolRaw, agent, by, sortKey, sortOrder] = ["q", "kind", "status", "eol", "agent", "by", "sort", "order"].map(f.get)
  const groupsSel = f.getAll("group")
  const groupKey = groupsSel.join("\x1f")
  const kindsSel = csvList(kind)
  const healthSel = csvList(health)
  const eolSel = eolRaw === "any" ? ["eol", "approaching"] : csvList(eolRaw)
  const outdatedOnly = agent === "outdated"

  const stats = useMemo(() => {
    const healthCounts = new Map<HostStatus, number>()
    const kindCounts = new Map<string, number>()
    const groupCounts = new Map<string, number>()
    let eolEnded = 0
    let eolSoon = 0
    let eolAny = 0
    let outdated = 0
    let attention = 0
    for (const h of hosts) {
      healthCounts.set(h.status, (healthCounts.get(h.status) ?? 0) + 1)
      if (h.status !== "ok") attention++
      kindCounts.set(h.kind, (kindCounts.get(h.kind) ?? 0) + 1)
      if (h.group) groupCounts.set(h.group, (groupCounts.get(h.group) ?? 0) + 1)
      const isEnded = ended(h)
      const isEnding = ending(h)
      if (isEnded) eolEnded++
      if (isEnding) eolSoon++
      if (isEnded || isEnding) eolAny++
      if (agentOutdated(h.agent_version, serverAgent)) outdated++
    }
    return {
      healthCounts,
      kinds: [...kindCounts.entries()].sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0])),
      groups: [...groupCounts.entries()].sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0])),
      eolEnded,
      eolSoon,
      eolAny,
      outdated,
      attention,
    }
  }, [hosts, serverAgent])

  const shown = useMemo(() => {
    const words = q.trim().toLowerCase()
    const gSel = groupKey ? groupKey.split("\x1f") : []
    const kSel = csvList(kind)
    const hSel = csvList(health)
    const eSel = eolRaw === "any" ? ["eol", "approaching"] : csvList(eolRaw)
    const compare = BY[sortKey] ?? BY.score
    const dir = sortOrder === "asc" && sortKey !== "name" ? -1 : sortOrder === "desc" && sortKey === "name" ? -1 : 1
    return hosts
      .filter((h) =>
        (!words || `${h.name} ${h.ip} ${h.os} ${h.group} ${h.notes}`.toLowerCase().includes(words)) &&
        (!gSel.length || gSel.includes(h.group)) &&
        (!kSel.length || kSel.includes(h.kind)) &&
        (!hSel.length || hSel.includes(h.status)) &&
        (!eSel.length || (eSel.includes("eol") && ended(h)) || (eSel.includes("approaching") && ending(h))) &&
        (!outdatedOnly || agentOutdated(h.agent_version, serverAgent)))
      .sort((a, b) => dir * compare(a, b) || a.name.localeCompare(b.name))
  }, [hosts, q, groupKey, kind, health, eolRaw, outdatedOnly, serverAgent, sortKey, sortOrder])

  if (!hosts.length) {
    return (
      <Workspace bodyClass="grid place-items-center">
        <h1 className="sr-only">Hosts</h1>
        <Empty icon={<Unplug />} title="No host reports yet" action={<Button onClick={addHost.show}>Add host</Button>}>
          Install the agent on a machine or Docker host. It shows up here with its first report.
        </Empty>
      </Workspace>
    )
  }

  const sections: [string, HostRow[]][] = by === "none"
    ? [["", shown]]
    : [...Map.groupBy(shown, (h) => (by === "kind" ? (KIND[h.kind] ?? h.kind) : h.group))].sort(([a], [b]) => a.localeCompare(b))

  const quiet = hosts.filter((h) => h.status !== "ok")
  const filterCount = FACET_KEYS.reduce((n, k) => {
    if (k === "group") return n + groupsSel.length
    const val = f.get(k)
    if (k === "eol" && val === "any") return n + 2
    return n + csvList(val).length
  }, 0)

  const setQueue = (patch: Record<string, string>, close?: () => void) => {
    f.set({ status: "", eol: "", agent: "", ...patch })
    close?.()
  }

  const buildRail = (close?: () => void) => {
    const queues = [
      { id: "all", label: "All hosts", count: hosts.length, active: !healthSel.length && !eolSel.length && !outdatedOnly, onClick: () => setQueue({}, close) },
      { id: "attention", label: "Need attention", count: stats.attention, active: sameSet(healthSel, ["stale", "failing"]) && !eolSel.length && !outdatedOnly, onClick: () => setQueue({ status: "stale,failing" }, close) },
      { id: "eol", label: "Support ending", count: stats.eolAny, active: sameSet(eolSel, ["eol", "approaching"]) && !healthSel.length && !outdatedOnly, onClick: () => setQueue({ eol: "eol,approaching" }, close) },
      ...(stats.outdated > 0 || outdatedOnly ? [{ id: "outdated", label: "Agent update", count: stats.outdated, active: outdatedOnly && !healthSel.length && !eolSel.length, onClick: () => setQueue({ agent: "outdated" }, close) }] : []),
    ]
    return (
      <Rail>
        <RailQueues items={queues} label="Host queues" />
        <RailFacet
          title="Health"
          items={HEALTH_KEYS.map((s) => ({
            value: s,
            label: HEALTH[s],
            count: stats.healthCounts.get(s) ?? 0,
            checked: healthSel.includes(s),
          }))}
          onToggle={(s) => f.toggle("status", s)}
        />
        <RailFacet
          title="System support"
          items={[
            { value: "eol", label: "Support ended", count: stats.eolEnded, checked: eolSel.includes("eol") },
            { value: "approaching", label: "Support ends soon", count: stats.eolSoon, checked: eolSel.includes("approaching") },
          ]}
          onToggle={(v) => {
            if (eolRaw === "any") f.set({ eol: v === "eol" ? "approaching" : "eol" })
            else f.toggle("eol", v)
          }}
        />
        {(stats.kinds.length > 1 || kindsSel.length > 0) && (
          <RailFacet
            title="Kind"
            items={stats.kinds.map(([k, c]) => ({ value: k, label: KIND[k] ?? k, count: c, checked: kindsSel.includes(k) }))}
            onToggle={(k) => f.toggle("kind", k)}
          />
        )}
        {(stats.groups.length > 1 || groupsSel.length > 0) && (
          <RailFacet
            title="Group"
            items={stats.groups.map(([g, c]) => ({ value: g, label: g, count: c, checked: groupsSel.includes(g) }))}
            onToggle={(g) => f.toggleAll("group", g)}
          />
        )}
        {f.any(KEYS) && <RailReset onClick={() => { f.clear(KEYS); close?.() }} />}
      </Rail>
    )
  }

  const supportPane = (
    <Inspector title="Security updates" note="How long each system still receives security updates.">
      <Support />
    </Inspector>
  )

  return (
    <Workspace
      rail={buildRail()}
      railLabel="Host filters"
      label="Operating system support"
      panel={supportPane}
      panelClass="border-l lg:block lg:w-[24rem] xl:w-[26rem] 2xl:w-[28.5rem] wall:w-[32%]"
      head={
        <div className="shrink-0 border-b bg-background px-4 py-2.5 lg:px-5">
          <h1 className="sr-only">Hosts</h1>
          <div className="flex flex-wrap items-center gap-2">
            <FilterTrigger count={filterCount} onClick={() => setFiltersOpen(true)} />
            <Search icon value={q} onChange={(v) => f.set({ q: v })} label="Name, IP, system or note" className="min-w-44 flex-1" />
            <Pick label="Group by" value={by} idle="group" onChange={(v) => f.set({ by: v })} options={GROUP_OPTIONS} />
            <Pick label="Sort" value={f.get("sort")} idle="score" onChange={(v) => f.set({ sort: v, order: "" })} options={SORT_OPTIONS} />
          </div>
        </div>
      }
    >
      {!shown.length ? (
        <Nothing onReset={() => f.clear(KEYS)}>No host matches.</Nothing>
      ) : (
        <div>
          <div className="flex items-center justify-between gap-3 border-b bg-background px-4 py-2 text-xs text-muted-foreground lg:px-5">
            <span className="truncate">
              {plural(shown.length, "host")}
              {quiet.length > 0 ? (
                <span className="text-foreground"> · {plural(quiet.length, "host")} need attention</span>
              ) : (
                <span> · all reporting on time</span>
              )}
            </span>
            <div className="flex shrink-0 items-center gap-4 pr-5">
              <span className="w-14 text-right">Critical</span>
              <span className="w-12 text-right">Open</span>
            </div>
          </div>
          {sections.map(([name, hs]) => (
            <section key={name || "all"} aria-label={name || "Hosts"}>
              {name && (
                <div className="sticky top-0 z-[2] flex items-baseline justify-between gap-3 border-b bg-muted/65 px-4 py-1.5 backdrop-blur-[2px] lg:px-5">
                  <span className="text-xs font-semibold text-foreground">
                    {name}
                    <span className="ml-1.5 font-normal text-muted-foreground">
                      {plural(hs.length, "host")}, {plural(hs.reduce((n, h) => n + (byHost.get(h.id)?.length ?? 0), 0), "finding")}
                    </span>
                  </span>
                </div>
              )}
              <ul className="divide-y">
                {hs.map((h) => {
                  const fs = byHost.get(h.id) ?? []
                  const c = countSeverity(fs)
                  const topSev = topSeverity(c)
                  const kev = fs.some((x) => x.adv.kev)
                  const outdated = agentOutdated(h.agent_version, serverAgent)
                  return (
                    <li
                      key={h.id}
                      onClick={() => navigate(`/hosts/${h.id}`)}
                      className="group flex cursor-pointer items-center gap-3 px-4 py-2.5 transition-colors hover:bg-hover lg:px-5"
                    >
                      <div className="flex w-4 shrink-0 items-center justify-center">
                        {topSev ? <SevBars s={topSev} /> : <span className="size-1.5 rounded-full bg-border" aria-hidden="true" />}
                      </div>
                      <div className="min-w-0 flex-1">
                        <div className="flex items-center gap-2">
                          <KindIcon kind={h.kind} />
                          <Link
                            to={`/hosts/${h.id}`}
                            onClick={(e) => e.stopPropagation()}
                            className="truncate rounded font-medium text-foreground outline-none hover:underline focus-visible:ring-2 focus-visible:ring-ring/50"
                          >
                            {h.name}
                          </Link>
                          {kev && <Exploited />}
                          {h.os && <span className="truncate text-xs text-muted-foreground max-sm:hidden" title={h.os}>{osName(h.os)}</span>}
                          {h.ip && <span className="shrink-0 font-mono text-xs text-muted-foreground max-sm:hidden">{h.ip}</span>}
                        </div>
                        <div className="mt-0.5 flex flex-wrap items-center gap-x-2.5 gap-y-0.5 text-xs text-muted-foreground">
                          <Health health={h.status}>
                            <span>
                              {h.status !== "ok" && `${HEALTH[h.status]}, `}
                              <When t={h.last_seen} />
                              {h.interval_sec > 0 && <span className="max-sm:hidden"> · every {span(h.interval_sec).replace(/^1 /, "")}</span>}
                            </span>
                          </Health>
                          {(h.eol?.eol_from || !(h.eol_targets || h.eol_approaching_targets)) && (
                            <span title="Security updates until">
                              Updates: <EolText eol={h.eol} />
                            </span>
                          )}
                          {h.eol_targets ? (
                            <Link to={`/hosts/${h.id}?tab=targets`} onClick={(e) => e.stopPropagation()} className="font-medium text-critical hover:underline">
                              {plural(h.eol_targets, "image")} past support
                            </Link>
                          ) : null}
                          {h.eol_approaching_targets ? (
                            <Link to={`/hosts/${h.id}?tab=targets`} onClick={(e) => e.stopPropagation()} className="font-medium text-foreground hover:underline">
                              {plural(h.eol_approaching_targets, "image")} near end
                            </Link>
                          ) : null}
                          <span className="max-md:hidden">
                            Agent {h.agent_version || "none"}
                            {outdated && <span className="font-medium text-foreground"> (needs {serverAgent})</span>}
                          </span>
                          <span className="max-md:hidden" title="Package lists: the system itself and each image">
                            {plural(h.targets, "list")}
                          </span>
                        </div>
                      </div>
                      <div className="flex shrink-0 items-center gap-4 text-xs tabular-nums">
                        <span className={cn("w-14 text-right font-medium", c.critical > 0 ? "text-critical" : "text-muted-foreground")}>
                          {c.critical > 0 ? num(c.critical) : "—"}
                        </span>
                        <span className="w-12 text-right font-medium text-foreground">{num(fs.length)}</span>
                        <ChevronRight className="size-3.5 text-muted-foreground/50 transition-transform group-hover:translate-x-0.5 group-hover:text-foreground" aria-hidden="true" />
                      </div>
                    </li>
                  )
                })}
              </ul>
            </section>
          ))}
        </div>
      )}
      {!desktop && !f.any(KEYS) && (
        <section aria-label="Operating system support" className="mt-4 border-t bg-muted px-4 py-5 sm:px-6">
          <h2 className="text-base leading-6">Security updates</h2>
          <p className="mt-0.5 text-muted-foreground">How long each system still receives security updates.</p>
          <Support />
        </section>
      )}
      <SideSheet open={filtersOpen} onOpenChange={setFiltersOpen} title="Host filters" side="left">
        <div className="h-full overflow-y-auto pt-2">{buildRail(() => setFiltersOpen(false))}</div>
      </SideSheet>
    </Workspace>
  )
}

// Support windows on one time axis: what has run out, what is next.
function Support() {
  const { hosts } = useModel()
  const q = useQuery({ queryKey: ["eol"], queryFn: () => api.get<EolOverview>("/eol") })
  const all = [
    ...hosts.flatMap((h) => (h.eol?.eol_from ? [{ eol: h.eol, name: h.name }] : [])),
    ...(q.data?.targets ?? []).filter((t) => t.eol.eol_from).map((t) => ({ eol: t.eol, name: t.name })),
  ]
  const rows = [...Map.groupBy(all, (x) => `${x.eol.product} ${x.eol.cycle}`).values()]
    .map((xs) => ({
      label: `${distroName(xs[0].eol.product)} ${xs[0].eol.cycle}`,
      end: Date.parse(xs[0].eol.eol_from!),
      names: [...new Set(xs.map((x) => x.name))],
    }))
    .sort((a, b) => a.end - b.end)

  if (!rows.length) {
    return <p className="mt-4 text-muted-foreground">No host reports a system with a known end date.</p>
  }

  const now = Date.now()
  const year = new Date().getFullYear()
  const first = Math.min(year - 1, ...rows.map((r) => new Date(r.end).getFullYear()))
  const last = Math.max(year + 1, ...rows.map((r) => new Date(r.end).getFullYear() + 1))
  const [from, to] = [Date.UTC(first, 0), Date.UTC(last + 1, 0)]
  const x = (t: number) => Math.min(100, Math.max(0, ((t - from) / (to - from)) * 100))
  const years = Array.from({ length: last - first + 1 }, (_, i) => first + i)
  const step = years.length > 7 ? 2 : 1
  const todayX = x(now)

  return (
    <div className="mt-5">
      <div className="relative mb-2 h-4 text-[0.6875rem] text-muted-foreground tabular-nums">
        {years
          .filter((_, i) => i % step === 0)
          .map((y) => (
            <span key={y} className="absolute -translate-x-1/2 first:translate-x-0" style={{ left: `${x(Date.UTC(y, 0))}%` }}>
              {y}
            </span>
          ))}
      </div>
      <div className="relative space-y-4 border-t pt-3.5 pb-2">
        <span className="pointer-events-none absolute top-0 bottom-0 z-[1] w-px bg-foreground/55" style={{ left: `${todayX}%` }}>
          <span className="absolute top-full left-1/2 mt-1 -translate-x-1/2 whitespace-nowrap text-[0.6875rem] font-medium text-foreground">
            Today
          </span>
        </span>
        {rows.map((r) => {
          const over = r.end < now
          const endX = x(r.end)
          return (
            <div key={r.label}>
              <div className="flex items-baseline justify-between gap-2 text-xs">
                <span className="min-w-0 truncate font-medium text-foreground">{r.label}</span>
                <span className={cn("shrink-0 whitespace-nowrap tabular-nums", over ? "font-medium text-critical" : "text-muted-foreground")}>
                  {over ? `None since ${date(r.end, { month: "short", year: "numeric" })}` : date(r.end, { month: "short", year: "numeric" })}
                </span>
              </div>
              <p className="mt-0.5 truncate text-[0.75rem] text-muted-foreground" title={r.names.join(", ")}>
                {r.names.length > 2 ? plural(r.names.length, "system") : r.names.join(", ")}
              </p>
              <div className="relative mt-1.5 h-2.5 w-full overflow-hidden rounded-[0.1875rem] bg-border/60">
                <span
                  className="absolute inset-y-0 left-0 rounded-l-[0.1875rem] bg-foreground/25 dark:bg-foreground/30"
                  style={{ width: `${endX}%` }}
                />
                {over && (
                  <span
                    className="absolute inset-y-0 bg-critical-2"
                    style={{ left: `${endX}%`, width: `${Math.max(0, todayX - endX)}%` }}
                  />
                )}
              </div>
            </div>
          )
        })}
      </div>
      <p className="mt-7 text-xs text-muted-foreground">Long-term support dates from endoflife.date.</p>
    </div>
  )
}
