import { useMemo, useState, type ReactNode } from "react"
import { Link, useParams, useSearchParams } from "react-router"
import { queryOptions, usePrefetchQuery, useQuery } from "@tanstack/react-query"
import { Clock, ScanLine, ScrollText, X, type LucideIcon } from "lucide-react"
import {
  Chip,
  csvList,
  Empty,
  Failed,
  FilterTrigger,
  Nothing,
  Paged,
  Pick,
  Rail,
  RailFacet,
  RailReset,
  Rows,
  Search,
  Segments,
  SideSheet,
  Workspace,
} from "@/components/parts"
import { EventList, fold, LEVEL, ScanSheet, ScanTable, SOURCE } from "@/components/records"
import { Button } from "@/components/ui/button"
import { Skeleton } from "@/components/ui/skeleton"
import { Tooltip, TooltipContent, TooltipTrigger } from "@/components/ui/tooltip"
import { useFilters, useMedia, usePaged } from "@/hooks"
import { cn } from "@/lib/utils"
import { api, type DailyStat, type EventRow, type List, type ScanRow } from "@/lib/api"
import { DAY } from "@/lib/model"
import { useHosts } from "@/lib/queries"
import { useSheet } from "@/lib/useSheet"
import { ago, date, exact, num, plural, stamp, time } from "@/lib/format"

type ActivityView = "day" | "scans" | "logs"

const ACTIVITY_VIEWS: { id: ActivityView; to: string; label: string; icon: LucideIcon }[] = [
  { id: "day", to: "/activity", label: "Last 24 hours", icon: Clock },
  { id: "scans", to: "/activity/scans", label: "All scans", icon: ScanLine },
  { id: "logs", to: "/activity/logs", label: "Log", icon: ScrollText },
]

export function ActivityPage() {
  const { view = "day" } = useParams()
  return view === "scans" ? <Scans /> : view === "logs" ? <Logs /> : <Day />
}

function ActivityNav({ on, horizontal = false }: { on: ActivityView; horizontal?: boolean }) {
  return (
    <nav
      aria-label="Activity views"
      className={cn(
        horizontal
          ? "flex shrink-0 gap-1 overflow-x-auto border-b bg-muted px-3 py-2 text-[0.8125rem] xl:hidden"
          : "flex flex-col gap-0.5",
      )}
    >
      {ACTIVITY_VIEWS.map((v) => {
        const Icon = v.icon
        return (
          <Link
            key={v.id}
            to={v.to}
            replace
            aria-current={v.id === on ? "page" : undefined}
            className="group flex shrink-0 items-center gap-2 rounded px-2 py-1.5 whitespace-nowrap text-foreground/85 transition-colors outline-none hover:bg-hover hover:text-foreground focus-visible:ring-2 focus-visible:ring-ring/50 aria-[current=page]:bg-foreground/8 aria-[current=page]:font-semibold aria-[current=page]:text-foreground dark:aria-[current=page]:bg-foreground/10"
          >
            <Icon className="size-3.5 shrink-0 text-muted-foreground transition-colors group-hover:text-foreground group-aria-[current=page]:text-primary" aria-hidden="true" />
            <span>{v.label}</span>
          </Link>
        )
      })}
    </nav>
  )
}

function ActivityRail({ on, children }: { on: ActivityView; children?: ReactNode }) {
  return (
    <Rail>
      <ActivityNav on={on} />
      {children && <div className="space-y-5 border-t pt-4">{children}</div>}
    </Rail>
  )
}

const MARKS = [24, 18, 12, 6, 0]

// Pages of scans until one is older than a day.
async function lastDay() {
  const since = Date.now() - DAY
  const out: ScanRow[] = []
  let capped = false
  for (let page = 1; page <= 20; page++) {
    const r = await api.get<List<ScanRow>>("/scans", { page, size: 500 })
    out.push(...r.items)
    const done = !r.items.length || Date.parse(r.items.at(-1)!.received_at) < since || out.length >= r.total
    if (done) break
    if (page === 20) capped = true
  }
  return { items: out.filter((s) => Date.parse(s.received_at) >= since), capped }
}

function ProblemFeed({ rows }: { rows: (EventRow & { times: number; since: string })[] }) {
  return (
    <ul className="divide-y">
      {rows.map((e) => (
        <li key={e.id} className="px-5 py-2.5 text-xs">
          <div className="flex items-baseline justify-between gap-2">
            <div className="flex min-w-0 items-center gap-2">
              <span className={cn("shrink-0 font-medium", e.level === "error" ? "text-critical" : "text-foreground")}>
                {LEVEL[e.level]}
              </span>
              {e.host ? (
                <Link to={`/activity/logs?host=${encodeURIComponent(e.host)}`} className="truncate font-medium text-foreground/85 hover:underline">
                  {e.host}
                </Link>
              ) : (
                <span className="truncate text-muted-foreground">{SOURCE[e.source] ?? e.source}</span>
              )}
            </div>
            <time dateTime={e.ts} title={exact(e.ts)} className="shrink-0 text-muted-foreground tabular-nums">
              {stamp(e.ts)}
            </time>
          </div>
          <p className="mt-1 leading-snug text-foreground/90 [overflow-wrap:anywhere] whitespace-pre-line">{e.message}</p>
          {e.times > 1 && (
            <p className="mt-0.5 text-[0.6875rem] text-muted-foreground">
              {num(e.times)} times since {stamp(e.since)}
            </p>
          )}
        </li>
      ))}
    </ul>
  )
}

const dayScansQuery = queryOptions({ queryKey: ["scans", "day"], queryFn: lastDay, refetchInterval: 60_000 })

function Day() {
  const [sp] = useSearchParams()
  const diff = useSheet("diff", ["scan"])
  const [scan, setScan] = useState<ScanRow | null>(null)
  const scanId = diff.open ? Number(sp.get("scan")) || null : null
  const desktop = useMedia("(min-width: 1024px)")
  usePrefetchQuery(dayScansQuery)
  const errors = usePaged<EventRow>("/events", { level: "error,warn", page: 1, size: 500, sort: "ts", order: "desc" })
  const { hosts } = useHosts()
  const scans = useQuery(dayScansQuery)
  const failing = hosts.filter((h) => h.status === "failing")
  const silent = hosts.filter((h) => h.status === "stale")
  const at = (t: string) => 99 - ((Date.now() - Date.parse(t)) / DAY) * 98
  const folded = useMemo(() => fold(errors.data?.items ?? []).slice(0, 20), [errors.data])

  const problems = (
    <div className="flex h-full min-h-0 flex-col bg-muted">
      <div className="flex shrink-0 items-center justify-between gap-3 border-b px-5 py-3">
        <h2 className="text-sm font-semibold">Warnings and errors</h2>
        <Link to="/activity/logs?level=error,warn" className="text-xs font-medium text-primary hover:underline">
          Full log
        </Link>
      </div>
      <div className="min-h-0 flex-1 overflow-y-auto">
        {errors.isPending ? (
          <Rows rows={8} />
        ) : !errors.data ? (
          <Failed what="The log" error={errors.error!} onRetry={() => void errors.refetch()} />
        ) : folded.length ? (
          <ProblemFeed rows={folded} />
        ) : (
          <Empty icon={<ScrollText />} title="No warnings or errors" />
        )}
      </div>
    </div>
  )

  const summary = scans.data
    ? `${scans.data.capped ? `Latest ${num(scans.data.items.length)} scans` : plural(scans.data.items.length, "scan")} in the last 24 hours`
    : "Scans in the last 24 hours"

  return (
    <Workspace
      rail={
        <ActivityRail on="day">
          <div className="space-y-2.5 px-2 text-xs">
            <p className="font-semibold text-foreground">Fleet status</p>
            <dl className="space-y-1.5 text-muted-foreground">
              <div className="flex items-center justify-between gap-2">
                <dt>Scans (24h)</dt>
                <dd className="font-medium text-foreground tabular-nums">{scans.data ? num(scans.data.items.length) : "—"}</dd>
              </div>
              <div className="flex items-center justify-between gap-2">
                <dt>Reporting</dt>
                <dd className="font-medium text-foreground tabular-nums">{num(hosts.length - failing.length - silent.length)} / {num(hosts.length)}</dd>
              </div>
              {failing.length > 0 && (
                <div className="flex items-center justify-between gap-2">
                  <dt className="text-critical">Failing</dt>
                  <dd className="font-medium text-critical tabular-nums">{num(failing.length)}</dd>
                </div>
              )}
              {silent.length > 0 && (
                <div className="flex items-center justify-between gap-2">
                  <dt>Silent</dt>
                  <dd className="font-medium text-foreground tabular-nums">{num(silent.length)}</dd>
                </div>
              )}
              <div className="flex items-center justify-between gap-2">
                <dt>Warnings &amp; errors</dt>
                <dd className="font-medium text-foreground tabular-nums">{errors.data ? num(errors.data.total) : "—"}</dd>
              </div>
            </dl>
          </div>
        </ActivityRail>
      }
      railLabel="Activity navigation"
      label="Warnings and errors"
      panelClass="border-l lg:block lg:w-[24rem] xl:w-[26rem] 2xl:w-[29rem] wall:w-[34%]"
      panel={desktop ? problems : undefined}
      head={
        <>
          <ActivityNav on="day" horizontal />
          <div className="shrink-0 border-b bg-background px-4 py-2.5 lg:px-5">
            <h1 className="sr-only">Activity</h1>
            <div className="flex flex-wrap items-center justify-between gap-x-4 gap-y-1 text-xs">
              <p className="text-muted-foreground">
                <span className="font-medium text-foreground">{summary}.</span>
                {failing.length > 0 && <span className="text-critical"> {failing.map((h) => h.name).join(", ")} {failing.length === 1 ? "fails its" : "fail their"} scans.</span>}
                {silent.length > 0 && <span> {silent.length > 3 ? plural(silent.length, "host") : silent.map((h) => h.name).join(", ")} {silent.length === 1 ? "has" : "have"} gone silent.</span>}
                {!failing.length && !silent.length && <span> Every host reports on time.</span>}
              </p>
            </div>
          </div>
        </>
      }
    >
      <section aria-label="Scans in the last 24 hours" className="border-b px-4 py-5 lg:px-5">
        {scans.isPending ? (
          <div className="space-y-2">{hosts.slice(0, 12).map((h) => <Skeleton key={h.id} className="h-6" />)}</div>
        ) : !scans.data ? (
          <Failed what="The scans" error={scans.error!} onRetry={() => void scans.refetch()} />
        ) : (
          <div className="overflow-x-auto pb-1">
            <div className="min-w-[34rem]">
              <div className="relative ml-32 h-6 text-xs text-muted-foreground">
                {MARKS.map((x) => (
                  <span
                    key={x}
                    className={cn("absolute", x === 0 ? "-translate-x-full" : x < 24 && "-translate-x-1/2")}
                    style={{ left: `${x === 24 ? 0 : x === 0 ? 100 : 99 - (x / 24) * 98}%` }}
                  >
                    {x ? time(Date.now() - x * 3_600_000) : "Now"}
                  </span>
                ))}
              </div>
              <div className="space-y-1.5">
                {hosts.map((h) => {
                  const mine = scans.data.items.filter((s) => s.host_id === h.id)
                  const silentRow = h.status === "stale" && !mine.length
                  return (
                    <div key={h.id} className="relative grid grid-cols-[8rem_1fr] items-center">
                      <Link to={`/hosts/${h.id}?tab=scans`} className="truncate rounded pr-3 font-medium outline-none hover:underline focus-visible:ring-2 focus-visible:ring-ring/50">
                        {h.name}
                      </Link>
                      <div className={cn("relative h-6 rounded-[0.125rem]", silentRow ? "bg-critical-1" : "bg-tile-empty")}>
                        {silentRow && <span className="absolute top-1/2 left-2 -translate-y-1/2 text-xs font-medium text-critical">Last report {ago(h.last_seen)}</span>}
                        {/* A scan every few minutes is a rhythm, not a row of buttons: only changes are marks. */}
                        {mine.map((s) =>
                          s.new || s.fixed ? (
                            <Tooltip key={s.id}>
                              <TooltipTrigger asChild>
                                <button
                                  type="button"
                                  onClick={() => { setScan(s); diff.showWith({ scan: s.id }) }}
                                  aria-label={`${h.name} at ${time(s.received_at)}: ${s.new} new, ${s.fixed} closed`}
                                  className="group/s absolute inset-y-0 z-[1] grid min-w-5 -translate-x-1/2 place-items-center outline-none"
                                  style={{ left: `${at(s.received_at)}%` }}
                                >
                                  <span className="flex overflow-hidden rounded-[0.1875rem] text-xs font-medium transition-transform group-hover/s:scale-110 group-focus-visible/s:ring-2 group-focus-visible/s:ring-ring">
                                    {s.new > 0 && <span className="bg-tile px-1 leading-4.5">+{s.new}</span>}
                                    {s.fixed > 0 && <span className="bg-cleared-tile px-1 leading-4.5 text-cleared">−{s.fixed}</span>}
                                  </span>
                                </button>
                              </TooltipTrigger>
                              <TooltipContent className="block">
                                <p className="font-semibold">{[s.new && `${s.new} new`, s.fixed && `${s.fixed} closed`].filter(Boolean).join(", ")}</p>
                                <p className="text-muted-foreground">{stamp(s.received_at)}</p>
                              </TooltipContent>
                            </Tooltip>
                          ) : (
                            <span
                              key={s.id}
                              aria-hidden
                              title={time(s.received_at)}
                              className={cn("absolute top-1/2 -translate-1/2 rounded-full bg-muted-foreground/65", mine.length > 48 ? "h-1.5 w-px" : "size-1")}
                              style={{ left: `${at(s.received_at)}%` }}
                            />
                          ),
                        )}
                      </div>
                    </div>
                  )
                })}
              </div>
              <p className="mt-2.5 text-xs text-muted-foreground">A dot is a scan without changes. +6 is six new findings, −2 is two closed. Select one to see it.</p>
            </div>
          </div>
        )}
      </section>
      <Trend />
      {!desktop && <div className="border-t">{problems}</div>}
      <ScanSheet scan={scan?.id === scanId ? scan : null} scanId={scanId} onClose={() => { setScan(null); diff.hide() }} />
    </Workspace>
  )
}

// Two series, named where they end. The point is the critical one.
function Trend() {
  const [days, setDays] = useState<"7" | "30" | "90" | "365">("30")
  const q = useQuery({ queryKey: ["trends", days], queryFn: () => api.get<DailyStat[]>("/trends", { days }) })
  const pts = useMemo(() => (q.data ?? []).map((d) => ({ ts: Date.parse(d.day), critical: d.critical, high: d.high, medium: d.medium, all: d.total })), [q.data])
  const [i, setI] = useState<number | null>(null)
  if (q.error && !q.data) return <Failed what="The history" error={q.error} onRetry={() => void q.refetch()} />
  if (q.isPending) return <div className="px-4 py-6 lg:px-5"><Skeleton className="h-4 w-72" /><Skeleton className="mt-5 h-52" /></div>
  const period = <Segments label="Period" value={days} onChange={setDays} options={[["7", "7 days"], ["30", "30 days"], ["90", "90 days"], ["365", "1 year"]]} />
  if (pts.length < 2) {
    return (
      <section className="px-4 py-6 lg:px-5">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <h2 className="text-base">History</h2>
          {period}
        </div>
        <p className="mt-3 text-muted-foreground">The history starts with the second day of scans in this period.</p>
      </section>
    )
  }
  const step = 10 ** Math.max(1, Math.floor(Math.log10(Math.max(...pts.map((p) => p.all), 1))))
  const top = Math.ceil(Math.max(...pts.map((p) => p.all), 1) / step) * step
  const y = (v: number) => 100 - (v / top) * 100
  const x = (n: number) => (n / (pts.length - 1)) * 100
  const line = (k: "critical" | "all") => pts.map((p, n) => (n ? `H${x(n)}V${y(p[k])}` : `M0 ${y(p[k])}`)).join("")
  const at = Math.min(i ?? pts.length - 1, pts.length - 1)
  const p = pts[at]
  const [first, last] = [pts[0], pts.at(-1)!]
  const d = last.all - first.all
  return (
    <section className="px-4 py-6 lg:px-5">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <h2 className="text-base">
          {d === 0 ? `Open findings held at ${num(last.all)}` : `Open findings ${d > 0 ? "rose" : "fell"} from ${num(first.all)} to ${num(last.all)}`} since {date(first.ts, { day: "numeric", month: "long" })}
        </h2>
        {period}
      </div>
      <div className="mt-4 grid grid-cols-[2.5rem_1fr_5.5rem]">
        <div className="relative h-48 text-xs text-muted-foreground wall:h-72">
          {[0, top / 2, top].map((v) => <span key={v} className="absolute -translate-y-1/2" style={{ top: `${y(v)}%` }}>{num(v)}</span>)}
        </div>
        <div
          className="relative h-48 touch-pan-y wall:h-72"
          onPointerMove={(e) => {
            const r = e.currentTarget.getBoundingClientRect()
            setI(Math.max(0, Math.min(pts.length - 1, Math.round(((e.clientX - r.left) / r.width) * (pts.length - 1)))))
          }}
          onPointerLeave={() => setI(null)}
        >
          <svg viewBox="0 0 100 100" preserveAspectRatio="none" className="absolute inset-0 size-full overflow-visible" role="img" aria-label={`All open findings from ${first.all} to ${last.all}, critical from ${first.critical} to ${last.critical}`}>
            {[0, top / 2, top].map((v) => <path key={v} d={`M0 ${y(v)}H100`} className="stroke-border" vectorEffect="non-scaling-stroke" />)}
            <path d={line("all")} fill="none" className="stroke-muted-foreground" style={{ strokeWidth: "0.095rem" }} vectorEffect="non-scaling-stroke" />
            <path d={line("critical")} fill="none" className="stroke-critical" style={{ strokeWidth: "0.125rem" }} vectorEffect="non-scaling-stroke" />
          </svg>
          {i !== null && (
            <div className="pointer-events-none absolute inset-y-0 w-px bg-foreground/50" style={{ left: `${x(at)}%` }}>
              {(["all", "critical"] as const).map((k) => (
                <span key={k} className={cn("absolute left-1/2 size-2 -translate-1/2 rounded-full ring-2 ring-background", k === "critical" ? "bg-critical" : "bg-muted-foreground")} style={{ top: `${y(p[k])}%` }} />
              ))}
              <div className={cn("absolute top-1 rounded bg-popover px-3 py-2 text-xs whitespace-nowrap shadow-float", at > pts.length / 2 ? "right-3" : "left-3")}>
                <p className="font-semibold">{date(p.ts)}</p>
                <p>{num(p.all)} open</p>
                <p className="text-muted-foreground"><span className="text-critical">{num(p.critical)} critical</span>, {num(p.high)} high, {num(p.medium)} medium</p>
              </div>
            </div>
          )}
        </div>
        <div className="relative h-48 pl-2.5 wall:h-72">
          <span className="absolute -translate-y-1/2 font-medium" style={{ top: `${y(last.all)}%` }}>{num(last.all)} open</span>
          <span className="absolute -translate-y-1/2 font-medium text-critical" style={{ top: `${y(last.critical)}%` }}>{num(last.critical)} critical</span>
        </div>
        <div className="col-start-2 mt-2 flex justify-between text-xs text-muted-foreground">
          <span>{date(first.ts, { day: "numeric", month: "short" })}</span>
          <span>{date(pts[Math.floor(pts.length / 2)].ts, { day: "numeric", month: "short" })}</span>
          <span>Today</span>
        </div>
      </div>
    </section>
  )
}

const SCAN_KEYS = ["q", "source"]
const SCAN_SOURCES: [string, string][] = [["server", "Matched by server"], ["agent", "Matched by agent"]]

function Scans() {
  const f = useFilters()
  const [sp] = useSearchParams()
  const diff = useSheet("diff", ["scan"])
  const [scan, setScan] = useState<ScanRow | null>(null)
  const [filtersOpen, setFiltersOpen] = useState(false)
  const scanId = diff.open ? Number(sp.get("scan")) || null : null
  const sources = csvList(f.get("source"))
  const q = usePaged<ScanRow>("/scans", { q: f.get("q"), source: f.get("source"), page: f.page, size: 50 })

  const buildFacets = (close?: () => void) => (
    <>
      <RailFacet
        title="Source"
        items={SCAN_SOURCES.map(([v, label]) => ({ value: v, label, checked: sources.includes(v) }))}
        onToggle={(v) => f.toggle("source", v)}
      />
      {f.any(SCAN_KEYS) && <RailReset onClick={() => { f.clear(SCAN_KEYS); close?.() }} />}
    </>
  )

  return (
    <Workspace
      rail={<ActivityRail on="scans">{buildFacets()}</ActivityRail>}
      railLabel="Activity navigation and scan filters"
      head={
        <>
          <ActivityNav on="scans" horizontal />
          <div className="shrink-0 border-b bg-background px-4 py-2.5 lg:px-5">
            <h1 className="sr-only">Activity</h1>
            <div className="flex flex-wrap items-center gap-2">
              <FilterTrigger count={sources.length} onClick={() => setFiltersOpen(true)} />
              <Search icon value={f.get("q")} onChange={(v) => f.set({ q: v })} label="Host or image" className="min-w-44 flex-1" />
              {q.data && <span className="shrink-0 text-xs text-muted-foreground tabular-nums">{plural(q.data.total, "scan")} kept</span>}
            </div>
          </div>
        </>
      }
    >
      <Paged
        query={q}
        page={f.page}
        size={50}
        onPage={(p) => f.set({ page: String(p) })}
        empty={f.any(SCAN_KEYS) ? <Nothing onReset={() => f.clear(SCAN_KEYS)}>No scan matches.</Nothing> : <Empty icon={<ScanLine />} title="No scans yet">The first report of an agent starts one.</Empty>}
      >
        {(rows) => <ScanTable rows={rows} onOpen={(r) => { setScan(r); diff.showWith({ scan: r.id }) }} />}
      </Paged>
      <ScanSheet scan={scan?.id === scanId ? scan : null} scanId={scanId} onClose={() => { setScan(null); diff.hide() }} />
      <SideSheet open={filtersOpen} onOpenChange={setFiltersOpen} title="Scan filters" side="left">
        <div className="h-full overflow-y-auto pt-2"><Rail>{buildFacets(() => setFiltersOpen(false))}</Rail></div>
      </SideSheet>
    </Workspace>
  )
}

const LOG_KEYS = ["q", "level", "source", "host", "run_id"]
const LOG_FACET_KEYS = ["level", "source", "host"]

function Logs() {
  const f = useFilters({ live: "1", order: "desc" })
  const [filtersOpen, setFiltersOpen] = useState(false)
  const live = f.get("live") === "1" && f.page === 1
  const levels = csvList(f.get("level"))
  const sources = csvList(f.get("source"))
  const hostsSel = csvList(f.get("host"))
  const filterCount = LOG_FACET_KEYS.reduce((n, k) => n + csvList(f.get(k)).length, 0)
  const q = usePaged<EventRow>(
    "/events",
    { q: f.get("q"), level: f.get("level"), source: f.get("source"), host: f.get("host"), run_id: f.get("run_id"), page: f.page, size: 50, sort: "ts", order: f.get("order") },
    { live: live ? 5_000 : false },
  )
  const { hosts } = useHosts()

  const hostOptions = useMemo(() => {
    const set = new Set<string>(hosts.map((h) => h.name))
    for (const h of hostsSel) set.add(h)
    return [...set].sort((a, b) => a.localeCompare(b))
  }, [hosts, hostsSel])

  const buildFacets = (close?: () => void) => (
    <>
      <RailFacet
        title="Level"
        items={(Object.keys(LEVEL) as EventRow["level"][]).map((l) => ({ value: l, label: LEVEL[l], checked: levels.includes(l) }))}
        onToggle={(l) => f.toggle("level", l)}
      />
      <RailFacet
        title="Source"
        items={Object.entries(SOURCE).map(([k, label]) => ({ value: k, label, checked: sources.includes(k) }))}
        onToggle={(k) => f.toggle("source", k)}
      />
      {hostOptions.length > 0 && (
        <RailFacet
          title="Host"
          items={hostOptions.map((h) => ({ value: h, label: h, checked: hostsSel.includes(h) }))}
          onToggle={(h) => f.toggle("host", h)}
        />
      )}
      {f.any(LOG_KEYS) && <RailReset onClick={() => { f.clear(LOG_KEYS); close?.() }} />}
    </>
  )

  return (
    <Workspace
      rail={<ActivityRail on="logs">{buildFacets()}</ActivityRail>}
      railLabel="Activity navigation and log filters"
      head={
        <>
          <ActivityNav on="logs" horizontal />
          <div className="shrink-0 border-b bg-background px-4 py-2.5 lg:px-5">
            <h1 className="sr-only">Activity</h1>
            <div className="flex flex-wrap items-center gap-2">
              <FilterTrigger count={filterCount} onClick={() => setFiltersOpen(true)} />
              <Search icon value={f.get("q")} onChange={(v) => f.set({ q: v })} label="Message or host" className="min-w-44 flex-1" />
              {f.get("run_id") && (
                <Button variant="outline" onClick={() => f.set({ run_id: "" })}>
                  One run only <X />
                </Button>
              )}
              <Pick label="Order" value={f.get("order")} idle="desc" onChange={(order) => f.set({ order })} options={[["desc", "Newest first"], ["asc", "Oldest first"]]} />
              <Chip on={f.get("live") === "1"} onChange={(on) => f.set({ live: on ? "1" : "0" })}>
                <span className={cn("size-1.5 rounded-full", live ? "animate-pulse bg-current" : "bg-muted-foreground")} /> Live
              </Chip>
            </div>
          </div>
        </>
      }
    >
      {q.data && (
        <div className="flex items-center justify-between gap-3 border-b bg-background px-4 py-2 text-xs text-muted-foreground lg:px-5">
          <span className="tabular-nums">
            {plural(q.data.total, "entry", "entries")}
            {f.any(LOG_KEYS) ? " match" : ""}
          </span>
          <span className="max-sm:hidden">Runs, reports, scans, decisions and sign-ins</span>
        </div>
      )}
      <Paged
        query={q}
        page={f.page}
        size={50}
        onPage={(p) => f.set({ page: String(p) })}
        empty={f.any(LOG_KEYS) ? <Nothing onReset={() => f.clear(LOG_KEYS)}>No entry matches.</Nothing> : <Empty icon={<ScrollText />} title="Nothing logged yet" />}
      >
        {(rows) => <EventList rows={rows} onRun={(run) => f.set({ run_id: run })} />}
      </Paged>
      <SideSheet open={filtersOpen} onOpenChange={setFiltersOpen} title="Log filters" side="left">
        <div className="h-full overflow-y-auto pt-2"><Rail>{buildFacets(() => setFiltersOpen(false))}</Rail></div>
      </SideSheet>
    </Workspace>
  )
}
