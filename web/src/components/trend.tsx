import { useMemo, useState, type ReactNode } from "react"
import { useQuery } from "@tanstack/react-query"
import { Failed, Segments } from "@/components/parts"
import { Skeleton } from "@/components/ui/skeleton"
import { cn } from "@/lib/utils"
import { api, type DailyStat } from "@/lib/api"
import { date, num } from "@/lib/format"

// Two series, named where they end. The point is the critical one.
// The fleet's history counts open findings. One host's or group's comes from
// its scans, which also count the findings somebody has accepted.
export function Trend({ hostId, group, pick }: { hostId?: number; group?: string; pick?: ReactNode }) {
  const [days, setDays] = useState<"7" | "30" | "90" | "365">("30")
  const q = useQuery({
    queryKey: ["trends", days, hostId ?? 0, group ?? ""],
    queryFn: ({ signal }) => api.get<DailyStat[]>("/trends", { days, host_id: hostId, group: group || undefined }, signal),
  })
  const pts = useMemo(() => (q.data ?? []).map((d) => ({ ts: Date.parse(d.day), critical: d.critical, high: d.high, medium: d.medium, all: d.total })), [q.data])
  const [i, setI] = useState<number | null>(null)
  const scoped = Boolean(hostId || group)
  const frame = (title: string, body: ReactNode) => (
    <section aria-label="History" className="px-4 py-6 lg:px-5">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <h2 className="text-base">{title}</h2>
        <div className="flex flex-wrap items-center gap-2">
          {pick}
          <Segments label="Period" value={days} onChange={setDays} options={[["7", "7 days"], ["30", "30 days"], ["90", "90 days"], ["365", "1 year"]]} />
        </div>
      </div>
      {body}
    </section>
  )
  if (q.error && !q.data) return frame("History", <Failed what="The history" error={q.error} onRetry={() => void q.refetch()} />)
  if (q.isPending) return frame("History", <Skeleton className="mt-5 h-52" />)
  if (pts.length < 2) return frame("History", <p className="mt-3 text-muted-foreground">The history starts with the second day of scans in this period.</p>)
  const step = 10 ** Math.max(1, Math.floor(Math.log10(Math.max(...pts.map((p) => p.all), 1))))
  const top = Math.ceil(Math.max(...pts.map((p) => p.all), 1) / step) * step
  const y = (v: number) => 100 - (v / top) * 100
  const x = (n: number) => (n / (pts.length - 1)) * 100
  const line = (k: "critical" | "all") => pts.map((p, n) => (n ? `H${x(n)}V${y(p[k])}` : `M0 ${y(p[k])}`)).join("")
  const at = Math.min(i ?? pts.length - 1, pts.length - 1)
  const p = pts[at]
  const [first, last] = [pts[0], pts.at(-1)!]
  const d = last.all - first.all
  const [what, unit] = scoped ? ["Findings", "found"] : ["Open findings", "open"]
  // The two end labels stay one line apart when the lines end close together.
  const criticalAt = Math.min(100, Math.max(y(last.critical), y(last.all) + 9))
  const allAt = Math.min(y(last.all), criticalAt - 9)
  return frame(
    `${d === 0 ? `${what} held at ${num(last.all)}` : `${what} ${d > 0 ? "rose" : "fell"} from ${num(first.all)} to ${num(last.all)}`} since ${date(first.ts, { day: "numeric", month: "long" })}`,
    <>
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
          <svg viewBox="0 0 100 100" preserveAspectRatio="none" className="absolute inset-0 size-full overflow-visible" role="img" aria-label={`${what} from ${first.all} to ${last.all}, critical from ${first.critical} to ${last.critical}`}>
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
                <p>{num(p.all)} {unit}</p>
                <p className="text-muted-foreground"><span className="text-critical">{num(p.critical)} critical</span>, {num(p.high)} high, {num(p.medium)} medium</p>
              </div>
            </div>
          )}
        </div>
        <div className="relative h-48 pl-2.5 wall:h-72">
          <span className="absolute -translate-y-1/2 font-medium" style={{ top: `${allAt}%` }}>{num(last.all)} {unit}</span>
          <span className="absolute -translate-y-1/2 font-medium text-critical" style={{ top: `${criticalAt}%` }}>{num(last.critical)} critical</span>
        </div>
        <div className="col-start-2 mt-2 flex justify-between text-xs text-muted-foreground">
          <span>{date(first.ts, { day: "numeric", month: "short" })}</span>
          <span>{date(pts[Math.floor(pts.length / 2)].ts, { day: "numeric", month: "short" })}</span>
          <span>Today</span>
        </div>
      </div>
      {scoped && <p className="mt-4 text-xs text-muted-foreground">Counted from the stored scans{group ? " of the hosts that are in this group now" : ""}, so accepted findings are included.</p>}
    </>,
  )
}
