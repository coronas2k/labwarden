import { useMemo, useState } from "react"
import { Link, useParams, useSearchParams } from "react-router"
import { useQuery } from "@tanstack/react-query"
import { ScanLine, ScrollText, X } from "lucide-react"
import { Chip, Empty, Failed, Head, KindIcon, Nothing, Paged, Pick, Rows, Search, Segments, Views, Workspace } from "@/components/parts"
import { EventList, fold, LEVEL, ScanSheet, ScanTable, SOURCE } from "@/components/records"
import { Button } from "@/components/ui/button"
import { Skeleton } from "@/components/ui/skeleton"
import { Tooltip, TooltipContent, TooltipTrigger } from "@/components/ui/tooltip"
import { useFilters, useMedia, usePaged } from "@/hooks"
import { cn } from "@/lib/utils"
import { api, type DailyStat, type EventRow, type List, type ScanRow } from "@/lib/api"
import { useModel } from "@/lib/model"
import { useSheet } from "@/lib/useSheet"
import { ago, date, num, plural, stamp, time } from "@/lib/format"

export function ActivityPage() {
  const { view = "day" } = useParams()
  return view === "scans" ? <Scans /> : view === "logs" ? <Logs /> : <Day />
}
const Tabs = ({ on }: { on: string }) => <Views label="Views" items={[{ to: "/activity", label: "Last 24 hours", on: on === "day" }, { to: "/activity/scans", label: "All scans", on: on === "scans" }, { to: "/activity/logs", label: "Log", on: on === "logs" }]} />

const DAY = 86_400_000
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

function Day() {
  const { hosts } = useModel()
  const [sp] = useSearchParams()
  const diff = useSheet("diff", ["scan"])
  const [scan, setScan] = useState<ScanRow | null>(null)
  const scanId = diff.open ? Number(sp.get("scan")) || null : null
  const desk = useMedia("(min-width: 1800px)")
  const scans = useQuery({ queryKey: ["scans", "day"], queryFn: lastDay, refetchInterval: 60_000 })
  const errors = usePaged<EventRow>("/events", { level: "error,warn", page: 1, size: 500, sort: "ts", order: "desc" })
  const failing = hosts.filter((h) => h.status === "failing")
  const silent = hosts.filter((h) => h.status === "stale")
  const at = (t: string) => 99 - ((Date.now() - Date.parse(t)) / DAY) * 98
  const problems = (
    <div className="flex h-full flex-col">
      <div className="flex shrink-0 items-center justify-between border-b px-5 py-3.5"><h2 className="text-base">Latest warnings and errors</h2><Button asChild variant="outline" size="sm"><Link to="/activity/logs">Full log</Link></Button></div>
      <div className="min-h-0 flex-1 overflow-y-auto">{errors.isPending ? <Rows rows={8} /> : !errors.data ? <Failed what="The log" error={errors.error!} onRetry={() => void errors.refetch()} /> : errors.data.items.length ? <EventList rows={fold(errors.data.items).slice(0, 20)} /> : <Empty icon={<ScrollText />} title="No warnings or errors" />}</div>
    </div>
  )
  return (
    <Workspace
      label="Warnings and errors"
      panelClass="min-[1180px]:hidden desk:block w-[38%] 2xl:w-[38%] wall:w-[38%]"
      panel={desk ? problems : undefined}
      head={<Head title="Activity" note={scans.data ? `${scans.data.capped ? `Latest ${num(scans.data.items.length)} scans` : plural(scans.data.items.length, "scan")} in the last 24 hours.${failing.length ? ` ${failing.map((h) => h.name).join(", ")} ${failing.length === 1 ? "fails its" : "fail their"} scans.` : ""}${silent.length ? ` ${silent.length > 3 ? plural(silent.length, "host") : silent.map((h) => h.name).join(", ")} ${silent.length === 1 ? "has" : "have"} gone silent.` : ""}${!failing.length && !silent.length ? " Every host reports on time." : ""}` : "Scans in the last 24 hours"}><Tabs on="day" /></Head>}
    >
      <section aria-label="Scans in the last 24 hours" className="px-5 pt-5">
        {scans.isPending ? <div className="space-y-2">{hosts.slice(0, 12).map((h) => <Skeleton key={h.id} className="h-6" />)}</div> : !scans.data ? <Failed what="The scans" error={scans.error!} onRetry={() => void scans.refetch()} /> : (
          <div className="overflow-x-auto pb-1"><div className="min-w-[44rem]">
            <div className="relative ml-40 h-6 text-xs text-muted-foreground">{MARKS.map((x) => <span key={x} className={cn("absolute", x === 0 ? "-translate-x-full" : x < 24 && "-translate-x-1/2")} style={{ left: `${x === 24 ? 0 : x === 0 ? 100 : 99 - (x / 24) * 98}%` }}>{x ? time(Date.now() - x * 3_600_000) : "Now"}</span>)}</div>
            <div className="relative">
              <div aria-hidden className="absolute inset-y-0 right-0 left-40">{MARKS.slice(1, 4).map((x) => <span key={x} className="absolute inset-y-0 w-px bg-border" style={{ left: `${99 - (x / 24) * 98}%` }} />)}</div>
              {hosts.map((h) => {
                const mine = scans.data.items.filter((s) => s.host_id === h.id)
                return (
                  <div key={h.id} className="relative grid grid-cols-[10rem_1fr] items-center rounded-md transition-colors hover:bg-hover">
                    <Link to={`/hosts/${h.id}?tab=scans`} className="flex items-center gap-2 rounded pr-3 pl-1 font-medium outline-none hover:underline focus-visible:ring-2 focus-visible:ring-ring/50"><KindIcon kind={h.kind} /><span className="truncate">{h.name}</span></Link>
                    <div className="relative h-8">
                      <span aria-hidden className={cn("absolute inset-x-0 top-1/2 h-px", h.status === "ok" ? "bg-border" : "bg-critical/40")} />
                      {h.status === "stale" && !mine.length && <span className="absolute top-1/2 left-0 -translate-y-1/2 rounded-[0.3125rem] bg-critical-2 px-1.5 leading-5 font-semibold text-critical-deep">Last report {ago(h.last_seen)}</span>}
                      {/* A scan every few minutes is a rhythm, not a row of buttons: only changes are marks. */}
                      {mine.map((s) => s.new || s.fixed ? (
                        <Tooltip key={s.id}>
                          <TooltipTrigger asChild><button type="button" onClick={() => { setScan(s); diff.showWith({ scan: s.id }) }} aria-label={`${h.name} at ${time(s.received_at)}: ${s.new} new, ${s.fixed} closed`} className="group/s absolute inset-y-0 z-[1] grid min-w-5 -translate-x-1/2 place-items-center outline-none" style={{ left: `${at(s.received_at)}%` }}><span className="flex overflow-hidden rounded-[0.3125rem] text-xs font-semibold ring-2 ring-card transition-transform group-hover/s:scale-110 group-focus-visible/s:ring-ring">{s.new > 0 && <span className="bg-secondary px-1 leading-5">+{s.new}</span>}{s.fixed > 0 && <span className="bg-cleared-tile px-1 leading-5 text-cleared">−{s.fixed}</span>}</span></button></TooltipTrigger>
                          <TooltipContent className="block"><p className="font-semibold">{[s.new && `${s.new} new`, s.fixed && `${s.fixed} closed`].filter(Boolean).join(", ")}</p><p className="text-muted-foreground">{stamp(s.received_at)}</p></TooltipContent>
                        </Tooltip>
                      ) : <span key={s.id} aria-hidden title={time(s.received_at)} className={cn("absolute top-1/2 -translate-1/2 rounded-full", mine.length > 48 ? "h-2 w-px bg-muted-foreground/60" : "size-[0.4375rem] border-[1.5px] border-muted-foreground/60 bg-card")} style={{ left: `${at(s.received_at)}%` }} />)}
                    </div>
                  </div>
                )
              })}
            </div>
            <p className="mt-2 text-xs text-muted-foreground">Each small mark is a scan without changes. +6 is six new findings, −2 is two closed.</p>
          </div></div>
        )}
      </section>
      <Trend />
      {!desk && <div className="mt-8 border-t">{problems}</div>}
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
  if (q.isPending) return <div className="px-5 pt-9 pb-8"><Skeleton className="h-4 w-72" /><Skeleton className="mt-5 h-52" /></div>
  const period = <Segments label="Period" value={days} onChange={setDays} options={[["7", "7 days"], ["30", "30 days"], ["90", "90 days"], ["365", "1 year"]]} />
  if (pts.length < 2) return <section className="mt-9 px-5 pb-8"><div className="flex flex-wrap items-center justify-between gap-3"><h2 className="text-base">History</h2>{period}</div><p className="mt-3 text-muted-foreground">The history starts with the second day of scans in this period.</p></section>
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
    <section className="mt-9 px-5 pb-8">
      <div className="flex flex-wrap items-center justify-between gap-3"><h2 className="text-base">{d === 0 ? `Open findings held at ${num(last.all)}` : `Open findings ${d > 0 ? "rose" : "fell"} from ${num(first.all)} to ${num(last.all)}`} since {date(first.ts, { day: "numeric", month: "long" })}</h2>{period}</div>
      <div className="mt-4 grid grid-cols-[2.5rem_1fr_5.5rem]">
        <div className="relative h-52 text-xs text-muted-foreground wall:h-80">{[0, top / 2, top].map((v) => <span key={v} className="absolute -translate-y-1/2" style={{ top: `${y(v)}%` }}>{num(v)}</span>)}</div>
        <div className="relative h-52 touch-pan-y wall:h-80" onPointerMove={(e) => { const r = e.currentTarget.getBoundingClientRect(); setI(Math.max(0, Math.min(pts.length - 1, Math.round(((e.clientX - r.left) / r.width) * (pts.length - 1))))) }} onPointerLeave={() => setI(null)}>
          <svg viewBox="0 0 100 100" preserveAspectRatio="none" className="absolute inset-0 size-full overflow-visible" role="img" aria-label={`All open findings from ${first.all} to ${last.all}, critical from ${first.critical} to ${last.critical}`}>
            {[0, top / 2, top].map((v) => <path key={v} d={`M0 ${y(v)}H100`} className="stroke-border" vectorEffect="non-scaling-stroke" />)}
            <path d={`${line("all")}V100H0Z`} className="fill-tile-empty" /><path d={`${line("critical")}V100H0Z`} className="fill-critical-1" />
            <path d={line("all")} fill="none" className="stroke-muted-foreground" style={{ strokeWidth: "0.095rem" }} vectorEffect="non-scaling-stroke" />
            <path d={line("critical")} fill="none" className="stroke-critical" style={{ strokeWidth: "0.125rem" }} vectorEffect="non-scaling-stroke" />
          </svg>
          {i !== null && (
            <div className="pointer-events-none absolute inset-y-0 w-px bg-foreground/50" style={{ left: `${x(at)}%` }}>
              {(["all", "critical"] as const).map((k) => <span key={k} className={cn("absolute left-1/2 size-2 -translate-1/2 rounded-full ring-2 ring-card", k === "critical" ? "bg-critical" : "bg-muted-foreground")} style={{ top: `${y(p[k])}%` }} />)}
              <div className={cn("absolute top-1 rounded-lg bg-popover px-3 py-2 text-xs whitespace-nowrap shadow-float", at > pts.length / 2 ? "right-3" : "left-3")}><p className="font-semibold">{date(p.ts)}</p><p>{num(p.all)} open</p><p className="text-muted-foreground"><span className="text-critical">{num(p.critical)} critical</span>, {num(p.high)} high, {num(p.medium)} medium</p></div>
            </div>
          )}
        </div>
        <div className="relative h-52 pl-2.5 wall:h-80"><span className="absolute -translate-y-1/2 font-medium" style={{ top: `${y(last.all)}%` }}>{num(last.all)} open</span><span className="absolute -translate-y-1/2 font-semibold text-critical" style={{ top: `${y(last.critical)}%` }}>{num(last.critical)} critical</span></div>
        <div className="col-start-2 mt-2 flex justify-between text-xs text-muted-foreground"><span>{date(first.ts, { day: "numeric", month: "short" })}</span><span>{date(pts[Math.floor(pts.length / 2)].ts, { day: "numeric", month: "short" })}</span><span>Today</span></div>
      </div>
    </section>
  )
}

const SCAN_KEYS = ["q", "source"]
function Scans() {
  const f = useFilters()
  const [sp] = useSearchParams()
  const diff = useSheet("diff", ["scan"])
  const [scan, setScan] = useState<ScanRow | null>(null)
  const scanId = diff.open ? Number(sp.get("scan")) || null : null
  const q = usePaged<ScanRow>("/scans", { q: f.get("q"), source: f.get("source"), page: f.page, size: 50 })
  return (
    <Workspace head={
      <Head title="Activity" note={q.data ? `${plural(q.data.total, "scan")} kept` : "Every scan the server keeps"}>
        <Search value={f.get("q")} onChange={(v) => f.set({ q: v })} label="Host or image" />
        <Pick label="Source" value={f.get("source") || "any"} idle="any" onChange={(v) => f.set({ source: v === "any" ? "" : v })} options={[["any", "Any source"], ["server", "Matched by the server"], ["agent", "Matched by the agent"]]} />
        {f.any(SCAN_KEYS) && <Button variant="ghost" className="text-muted-foreground" onClick={() => f.clear(SCAN_KEYS)}><X /> Clear</Button>}
        <Tabs on="scans" />
      </Head>
    }>
      <Paged query={q} page={f.page} size={50} onPage={(p) => f.set({ page: String(p) })} empty={f.any(SCAN_KEYS) ? <Nothing onReset={() => f.clear(SCAN_KEYS)}>No scan matches.</Nothing> : <Empty icon={<ScanLine />} title="No scans yet">The first report of an agent starts one.</Empty>}>{(rows) => <ScanTable rows={rows} onOpen={(r) => { setScan(r); diff.showWith({ scan: r.id }) }} />}</Paged>
      <ScanSheet scan={scan?.id === scanId ? scan : null} scanId={scanId} onClose={() => { setScan(null); diff.hide() }} />
    </Workspace>
  )
}

const LOG_KEYS = ["q", "level", "source", "host", "run_id"]
function Logs() {
  const { hosts } = useModel()
  const f = useFilters({ live: "1", order: "desc" })
  const live = f.get("live") === "1" && f.page === 1
  const levels = f.get("level").split(",").filter(Boolean)
  const q = usePaged<EventRow>("/events", { q: f.get("q"), level: f.get("level"), source: f.get("source"), host: f.get("host"), run_id: f.get("run_id"), page: f.page, size: 50, sort: "ts", order: f.get("order") }, { live: live ? 5_000 : false })
  return (
    <Workspace head={
      <Head title="Activity" note={q.data ? `${plural(q.data.total, "entry", "entries")}${f.any(LOG_KEYS) ? " match" : ""}` : "Runs, reports, scans, decisions and sign-ins"} end={<Chip on={f.get("live") === "1"} onChange={(on) => f.set({ live: on ? "1" : "0" })}><span className={cn("size-1.5 rounded-full", live ? "animate-pulse bg-current" : "bg-muted-foreground")} /> Live</Chip>}>
        <Search value={f.get("q")} onChange={(v) => f.set({ q: v })} label="Message or host" />
        <div role="group" aria-label="Level" className="flex gap-1">{(Object.keys(LEVEL) as EventRow["level"][]).map((l) => <Chip key={l} on={levels.includes(l)} onChange={(on) => f.set({ level: (on ? [...levels, l] : levels.filter((x) => x !== l)).join(",") })}>{LEVEL[l]}</Chip>)}</div>
        <Pick label="Source" value={f.get("source") || "any"} idle="any" onChange={(v) => f.set({ source: v === "any" ? "" : v })} options={[["any", "Any source"], ...Object.entries(SOURCE)]} />
        {hosts.length > 0 && <Pick label="Host" value={f.get("host") || "any"} idle="any" onChange={(v) => f.set({ host: v === "any" ? "" : v })} options={[["any", "Any host"], ...hosts.map((h): [string, string] => [h.name, h.name])]} />}
        <Pick label="Order" value={f.get("order")} idle="desc" onChange={(order) => f.set({ order })} options={[["desc", "Newest first"], ["asc", "Oldest first"]]} />
        {f.get("run_id") && <Button variant="outline" onClick={() => f.set({ run_id: "" })}>One run only <X /></Button>}
        {f.any(LOG_KEYS) && <Button variant="ghost" className="text-muted-foreground" onClick={() => f.clear(LOG_KEYS)}><X /> Clear</Button>}
        <Tabs on="logs" />
      </Head>
    }>
      <Paged query={q} page={f.page} size={50} onPage={(p) => f.set({ page: String(p) })} empty={f.any(LOG_KEYS) ? <Nothing onReset={() => f.clear(LOG_KEYS)}>No entry matches.</Nothing> : <Empty icon={<ScrollText />} title="Nothing logged yet" />}>{(rows) => <EventList rows={rows} onRun={(run) => f.set({ run_id: run })} />}</Paged>
    </Workspace>
  )
}
