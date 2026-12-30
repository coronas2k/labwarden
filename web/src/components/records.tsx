import { useState } from "react"
import { Link } from "react-router"
import { useQuery } from "@tanstack/react-query"
import { GitCompareArrows } from "lucide-react"
import { Exploited, Facts, Failed, Section, SevTag, sevText } from "@/components/parts"
import { Button } from "@/components/ui/button"
import { Sheet, SheetContent, SheetDescription, SheetHeader, SheetTitle } from "@/components/ui/sheet"
import { Skeleton } from "@/components/ui/skeleton"
import { cn } from "@/lib/utils"
import { api, type DiffFinding, type EventRow, type ScanDiff, type ScanRow } from "@/lib/api"
import { ago, date, exact, num, stamp } from "@/lib/format"
import { absolute } from "@/lib/shell"
import type { Severity } from "@/lib/model"

export const Change = ({ scan: s }: { scan: Pick<ScanRow, "new" | "fixed"> }) => s.new || s.fixed ? (
  <span className="inline-flex gap-1">
    {s.new > 0 && <span className="rounded-[0.1875rem] bg-tile px-1.5 leading-5 font-medium">+{num(s.new)}</span>}
    {s.fixed > 0 && <span className="rounded-[0.1875rem] bg-cleared-tile px-1.5 leading-5 font-medium text-cleared">−{num(s.fixed)}</span>}
  </span>
) : <span className="text-muted-foreground">No change</span>

const counts = (s: ScanRow) => sevText({ critical: s.critical, high: s.high, medium: s.medium, low: s.low, negligible: s.negligible, unknown: s.unknown })
export const scanSource = (s: ScanRow) => (s.run_id ? "Agent report" : "Server")

export function ScanTable({ rows, host = true, onOpen }: { rows: ScanRow[]; host?: boolean; onOpen: (s: ScanRow) => void }) {
  return (
    <table className="tbl max-md:[&_.wide]:hidden">
      <thead><tr><th>Received</th>{host && <th>Host</th>}<th className="wide">Scanned</th><th>Change</th><th className="n">Findings</th><th className="wide pl-8!">Severity</th><th className="wide">Source</th><th className="wide n">Took</th></tr></thead>
      <tbody>{rows.map((s) => (
        <tr key={s.id} onClick={() => onOpen(s)} className="cursor-pointer">
          <td className="whitespace-nowrap"><button type="button" onClick={(e) => { e.stopPropagation(); onOpen(s) }} className="rounded font-medium outline-none hover:underline focus-visible:ring-2 focus-visible:ring-ring/50" title={`Scanned ${exact(s.scanned_at)}, received ${exact(s.received_at)}`}>{stamp(s.received_at)}</button></td>
          {host && <td><Link to={`/hosts/${s.host_id}`} onClick={(e) => e.stopPropagation()} className="hover:underline">{s.host_name}</Link></td>}
          <td className="wide text-muted-foreground [overflow-wrap:anywhere]">{s.target_name === "/" ? "The whole system" : s.target_name}</td>
          <td><Change scan={s} /></td><td className="n">{num(s.total)}</td><td className="wide pl-8! text-muted-foreground">{counts(s)}</td><td className="wide text-muted-foreground">{scanSource(s)}<span className="block text-xs">{s.db_built && `Database ${date(s.db_built, { day: "numeric", month: "short" })}`}</span></td><td className="wide n text-muted-foreground">{s.duration_ms ? `${(s.duration_ms / 1000).toFixed(s.duration_ms < 10_000 ? 1 : 0)} s` : ""}</td>
        </tr>
      ))}</tbody>
    </table>
  )
}

/** What one scan changed. */
export function ScanSheet({ scan, scanId, onClose }: { scan?: ScanRow | null; scanId?: number | null; onClose: () => void }) {
  const id = scan?.id ?? (scanId && scanId > 0 ? scanId : null)
  return <Sheet open={Boolean(id)} onOpenChange={(o) => !o && onClose()}><SheetContent className="gap-0 overflow-y-auto p-5 data-[side=right]:w-full data-[side=right]:sm:max-w-md">{id && <ScanDetail id={id} initial={scan ?? undefined} />}</SheetContent></Sheet>
}
function ScanDetail({ id, initial }: { id: number; initial?: ScanRow }) {
  const q = useQuery({ queryKey: ["diff", id], queryFn: () => api.get<ScanDiff>(`/scans/${id}/diff`) })
  const d = q.data
  const s = initial ?? d?.scan
  return (
    <>
      <SheetHeader className="p-0 pr-8"><SheetTitle className="[overflow-wrap:anywhere]">{s ? `${s.host_name}, ${stamp(s.received_at)}` : `Scan #${id}`}</SheetTitle><SheetDescription className="text-[0.8125rem] [overflow-wrap:anywhere]">{s ? (s.target_name === "/" ? "The whole system" : s.target_name) : "Loading scan details"}</SheetDescription></SheetHeader>
      {s && (
        <>
          <Facts className="mt-4" rows={[["Change", <Change key="change" scan={s} />], ["Findings", `${num(s.total)}: ${counts(s)}`], ["Kind", s.target_type], ["Scanned", exact(s.scanned_at)], ["Received", exact(s.received_at)], ["Source", scanSource(s)], ["Scanner", `Grype ${s.grype_version}`], ["Database", s.db_built ? `Built ${ago(s.db_built)}` : "Not known"], ...(s.run_id ? [["Agent run", <Link key="run" className="link" to={`/activity/logs?run_id=${encodeURIComponent(s.run_id)}`}>See its log</Link>] as [string, React.ReactNode]] : [])]} />
          <Button asChild variant="outline" className="mt-4"><Link to={`/findings?target_id=${s.target_id}`}>See what is open now</Link></Button>
        </>
      )}
      {q.isPending ? <div className="mt-6 space-y-3">{["w-1/3", "w-full", "w-5/6"].map((w) => <Skeleton key={w} className={cn("h-3", w)} />)}</div> : q.error ? <Failed what="The comparison" error={q.error} onRetry={() => void q.refetch()} /> : d && !d.available ? (
        <div className="mt-6 flex gap-3 rounded border p-3"><GitCompareArrows className="mt-0.5 size-4 shrink-0 text-muted-foreground" /><div><p className="font-medium">{d.previous_scan_id ? "The list of changes is gone" : "First scan of this target"}</p><p className="text-muted-foreground">{d.reason || "No comparison is available for this scan. The totals above stay."}</p></div></div>
      ) : d && (
        <>
          <Diff title="New" items={d.added} none="Nothing new." />
          <Diff title="Closed" items={d.resolved} none="Nothing closed." />
        </>
      )}
    </>
  )
}
function Diff({ title, items, none }: { title: string; items: DiffFinding[]; none: string }) {
  const [all, setAll] = useState(false)
  return (
    <Section title={<>{title} <span className="ml-1 font-normal text-muted-foreground">{num(items.length)}</span></>}>
      {!items.length ? <p className="text-muted-foreground">{none}</p> : <ul className="-mx-2">{(all ? items : items.slice(0, 20)).map((f, i) => <li key={i}><Link to={`/findings/${encodeURIComponent(f.vuln_id)}?status=all`} className="flex items-start gap-3 rounded px-2 py-2 hover:bg-hover"><SevTag s={f.severity.toLowerCase() as Severity} className="w-16 shrink-0" /><span className="min-w-0"><span className="font-medium">{f.vuln_id}{f.kev && <Exploited className="ml-1.5" />}</span><span className="block text-xs text-muted-foreground [overflow-wrap:anywhere]">{f.pkg_name} {f.pkg_version}{f.fix_versions && `, fixed in ${f.fix_versions}`}{f.location && `, ${absolute(f.location)}`}</span></span></Link></li>)}</ul>}
      {!all && items.length > 20 && <Button variant="outline" size="sm" className="mt-2" onClick={() => setAll(true)}>Show {items.length - 20} more</Button>}
    </Section>
  )
}

/** The same message over and over is one entry with a count. */
export function fold(rows: EventRow[]): (EventRow & { times: number; since: string })[] {
  const out: (EventRow & { times: number; since: string })[] = []
  for (const e of rows) {
    const last = out.at(-1)
    if (last && last.message === e.message && last.host === e.host && last.level === e.level && last.source === e.source) { last.times++; last.since = e.ts }
    else out.push({ ...e, times: 1, since: e.ts })
  }
  return out
}

export const LEVEL: Record<EventRow["level"], string> = { error: "Error", warn: "Warning", info: "Info", debug: "Debug" }
export const SOURCE: Record<string, string> = { agent: "Agent", ingest: "Reports", scanner: "Scanner", triage: "Decisions", auth: "Sign-in", system: "Server" }
export function EventList({ rows, host = true, onRun }: { rows: (EventRow & { times?: number; since?: string })[]; host?: boolean; onRun?: (run: string) => void }) {
  return (
    <table className="tbl max-md:[&_.wide]:hidden">
      <thead><tr><th className="wide">When</th>{host && <th className="wide">From</th>}<th className="wide">Level</th><th>Message</th></tr></thead>
      <tbody>
        {rows.map((e) => {
          const when = <time dateTime={e.ts} title={exact(e.ts)}>{stamp(e.ts)}</time>
          const from = e.host ? <Link to={`/activity/logs?host=${encodeURIComponent(e.host)}`} className="font-medium text-foreground hover:underline">{e.host}</Link> : <span className="text-muted-foreground">{SOURCE[e.source] ?? e.source}</span>
          const level = <span className={e.level === "error" ? "font-medium text-critical" : e.level === "warn" ? "font-medium text-foreground" : "text-muted-foreground"}>{LEVEL[e.level]}</span>
          return (
            <tr key={e.id} className="group/e">
              <td className="wide whitespace-nowrap align-top text-muted-foreground">{when}</td>
              {host && <td className="wide whitespace-nowrap align-top">{from}</td>}
              <td className="wide whitespace-nowrap align-top">{level}</td>
              <td className="align-top">
                <p className="flex flex-wrap gap-x-2 text-xs text-muted-foreground md:hidden">{when}{host && from}{level}</p>
                <p className="[overflow-wrap:anywhere] whitespace-pre-line">{e.message}</p>
                {((e.times ?? 1) > 1 || (onRun && e.run_id)) && (
                  <p className="mt-0.5 flex items-center gap-3 text-xs text-muted-foreground">
                    {(e.times ?? 1) > 1 && <span className="text-foreground">{num(e.times!)} times since {stamp(e.since!)}</span>}
                    {onRun && e.run_id && <button type="button" onClick={() => onRun(e.run_id)} className="rounded outline-none hover:text-foreground hover:underline focus-visible:ring-2 focus-visible:ring-ring/50">Only this run</button>}
                  </p>
                )}
              </td>
            </tr>
          )
        })}
      </tbody>
    </table>
  )
}
