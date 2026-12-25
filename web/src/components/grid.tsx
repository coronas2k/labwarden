import { Fragment, memo, useMemo, useRef, useState, type ReactNode } from "react"
import { Link } from "react-router"
import NumberFlow from "@number-flow/react"
import { ChevronsLeftRight, ChevronsRightLeft } from "lucide-react"
import { Exploited, heat, sevText } from "@/components/parts"
import { Checkbox } from "@/components/ui/checkbox"
import { Tooltip, TooltipContent, TooltipTrigger } from "@/components/ui/tooltip"
import { useMedia } from "@/hooks"
import { cn } from "@/lib/utils"
import type { HostRow, PatchCounts, PatchHostCell } from "@/lib/api"
import { osName } from "@/lib/model"
import { ago, agoShort, num, plural } from "@/lib/format"

export interface GridRow {
  id: string
  name: string
  icon?: ReactNode
  from: string
  to?: string
  /** Per-host counts cleared by a fix, or waiting. */
  byHost: Record<number, PatchHostCell>
  /** Total across the currently visible hosts. */
  total: number
}
interface Col {
  key: string
  label: string
  hosts: HostRow[]
  /** A whole group in one column. */
  folded?: boolean
}
// Past this many hosts a column each stops being readable, so groups fold.
const FOLD_AFTER = 24
const ROOMY = 8

const emptyCounts = (): PatchCounts => ({ critical: 0, high: 0, medium: 0, low: 0, negligible: 0, unknown: 0 })

/** Work by host: each number is findings, and picking a row shows its effect below. */
export function HostGrid({ rows, hosts, activeByHost, picked, current, onPick, onShow, label, heads, foot }: {
  rows: GridRow[]
  hosts: HostRow[]
  activeByHost: Record<number, number>
  picked?: string[]
  current?: string
  onPick?: (id: string) => void
  onShow: (id: string) => void
  label: string
  heads: [string, string?]
  foot?: { clearedByHost: Record<number, number>; left: string }
}) {
  const [flipped, setFlipped] = useState<string[]>([])
  const wall = useMedia("(min-width: 2400px)")
  const table = useRef<HTMLTableElement>(null)
  const groups = useMemo(() => [...Map.groupBy(hosts, (h) => h.group)].sort(([a], [b]) => a.localeCompare(b)), [hosts])
  const folds = hosts.length > FOLD_AFTER
  const flip = (g: string) => setFlipped((f) => (f.includes(g) ? f.filter((x) => x !== g) : [...f, g]))
  const folded = (g: string) => folds !== flipped.includes(g)
  const sets = groups.map(([g, hs]) => ({ group: g, folded: hs.length > 1 && folded(g), cols: hs.length > 1 && folded(g) ? [{ key: `g:${g}`, label: `${g.length > 14 ? `${g.slice(0, 13)}…` : g} (${hs.length})`, hosts: hs, folded: true }] : hs.map((h): Col => ({ key: String(h.id), label: h.name, hosts: [h] })) }))
  const cols = sets.flatMap((s) => s.cols)
  const roomy = cols.length <= ROOMY
  const tally = (byHost: Record<number, number>) => {
    const m = new Map<string, number>()
    let total = 0
    for (const c of cols) {
      let n = 0
      for (const h of c.hosts) n += byHost[h.id] ?? 0
      if (n > 0) m.set(c.key, n)
      total += n
    }
    return { m, total }
  }
  const now = tally(activeByHost)
  const gone = tally(foot?.clearedByHost ?? {})
  const showFrom = roomy || wall
  const lead = 1 + Number(showFrom) + Number(Boolean(heads[1]))
  const each = (cell: (c: Col) => ReactNode, gapClass?: string) => sets.map((s) => <Fragment key={s.group}><td className={gapClass} />{s.cols.map(cell)}</Fragment>)

  // The column under the pointer lights up, straight in the DOM: the cells
  // should not all render again for a hover.
  const lit = useRef("")
  const light = (id: string) => {
    if (id === lit.current) return
    lit.current = id
    for (const el of table.current?.querySelectorAll<HTMLElement>("[data-col]") ?? []) el.classList.toggle("col-on", el.dataset.col === id)
  }

  return (
    <table ref={table} data-grid onPointerOver={(e) => light((e.target as HTMLElement).closest<HTMLElement>("[data-col]")?.dataset.col ?? "")} onPointerLeave={() => light("")} className="w-full table-fixed border-separate border-spacing-0" style={{ minWidth: `${(roomy ? 34 : 26) + cols.length * (roomy ? 6 : 2.1)}rem` }} aria-label={label}>
      <colgroup>
        <col className={onPick ? "w-12" : "w-6"} />
        <col className={roomy ? undefined : "w-[11rem] 2xl:w-56"} />
        {showFrom && <col className={roomy ? "w-[24%]" : "w-48"} />}
        {heads[1] && <col className={roomy ? "w-[22%]" : "w-[9.5rem] 2xl:w-56 wall:w-60"} />}
        {sets.map((s) => <Fragment key={s.group}><col className="w-3" />{s.cols.map((c) => <col key={c.key} className={roomy ? "w-26" : c.folded ? "w-15" : undefined} />)}</Fragment>)}
        <col className="w-20" />
      </colgroup>
      <thead className="sticky top-0 z-10 bg-background">
        <tr className="text-left text-xs text-muted-foreground">
          <th rowSpan={2} className="border-b">{onPick && <span className="sr-only">Select</span>}</th>
          <th rowSpan={2} className="border-b pb-2 align-bottom font-normal">{heads[0]}</th>
          {showFrom && <th rowSpan={2} className="border-b pb-2 align-bottom font-normal">Installed</th>}
          {heads[1] && <th rowSpan={2} className="border-b pb-2 align-bottom font-normal">{heads[1]}</th>}
          {sets.map((s) => (
            <Fragment key={s.group}>
              <td />
              <th colSpan={s.cols.length} className="h-7 truncate pt-2 font-medium text-muted-foreground">
                {s.folded ? null : folds || flipped.includes(s.group) ? (
                  <button type="button" onClick={() => flip(s.group)} aria-expanded title={`Fold ${s.group}`} className="inline-flex max-w-full items-center gap-1 rounded outline-none hover:underline focus-visible:ring-2 focus-visible:ring-ring/50"><span className="truncate">{s.group}</span><ChevronsRightLeft className="size-3 shrink-0" /></button>
                ) : s.group}
              </th>
            </Fragment>
          ))}
          <th rowSpan={2} className="border-b pr-6 pb-2 text-right align-bottom font-normal">All</th>
        </tr>
        <tr className="text-xs text-muted-foreground">
          {each((c) => (
            <th key={c.key} data-col={c.key} className={cn("relative border-b font-medium text-foreground", roomy ? "h-8 px-1 pb-2 text-center align-bottom" : "h-20 pb-2 text-center align-bottom")}>
              {c.folded ? <button type="button" onClick={() => flip(c.key.slice(2))} aria-expanded={false} title={`Show the hosts of ${c.key.slice(2)}`} className={cn("inline-flex items-center gap-1 rounded whitespace-nowrap outline-none hover:underline focus-visible:ring-2 focus-visible:ring-ring/50", !roomy && "mx-auto [writing-mode:vertical-rl] rotate-180")}>{c.label}<ChevronsLeftRight className="size-3 shrink-0" /></button> : (
                <Tooltip>
                  <TooltipTrigger asChild>
                    <Link to={`/hosts/${c.key}`} className={cn("rounded whitespace-nowrap outline-none hover:underline focus-visible:ring-2 focus-visible:ring-ring/50", roomy ? "block truncate" : "inline-block max-h-16 truncate [writing-mode:vertical-rl] rotate-180")}>{c.label}</Link>
                  </TooltipTrigger>
                  <TooltipContent className="block">
                    <p className="font-semibold">{c.label}</p>
                    <p className="text-muted-foreground">{osName(c.hosts[0].os)}{c.hosts[0].ip && `, ${c.hosts[0].ip}`}</p>
                    <p className={c.hosts[0].status === "ok" ? "text-muted-foreground" : "text-critical"}>{c.hosts[0].status === "failing" ? "Scan failed" : "Reported"} {ago(c.hosts[0].last_seen)}</p>
                  </TooltipContent>
                </Tooltip>
              )}
            </th>
          ), "border-b")}
        </tr>
      </thead>
      <tbody className="before:block before:h-1 before:content-['']">
        {rows.map((r) => <Row key={r.id} row={r} sets={sets} showFrom={showFrom} showTo={Boolean(heads[1])} picked={picked?.includes(r.id) ?? false} current={current === r.id} onPick={onPick} onShow={onShow} />)}
      </tbody>
      {foot && (
        <tfoot className="sticky bottom-0 z-10 border-t bg-background shadow-[0_-1px_0_var(--border)]">
          <tr className="text-foreground"><td /><td colSpan={lead} className="h-7 pt-1.5 font-medium">Open now</td>{each((c) => <td key={c.key} data-col={c.key} className="pt-1.5 text-center font-medium">{num(now.m.get(c.key) ?? 0)}</td>)}<td className="pt-1.5 pr-6 text-right font-medium">{num(now.total)}</td></tr>
          <tr className="text-muted-foreground"><td /><td colSpan={lead} className="h-7">{foot.left}</td>{each((c) => <td key={c.key} data-col={c.key} className={cn("text-center", gone.m.has(c.key) && "font-medium text-cleared")}><NumberFlow value={(now.m.get(c.key) ?? 0) - (gone.m.get(c.key) ?? 0)} /></td>)}<td className={cn("pr-6 text-right", gone.total > 0 && "font-medium text-cleared")}><NumberFlow value={now.total - gone.total} /></td></tr>
          <tr className="text-xs text-muted-foreground"><td /><td colSpan={lead} className="h-7 pb-2">Last report</td>{each((c) => { const bad = c.hosts.filter((h) => h.status !== "ok"); return <td key={c.key} data-col={c.key} className={cn("pb-2 text-center", bad.length && "font-medium text-critical", "whitespace-nowrap")}>{c.folded ? (bad.length ? `${bad.length} silent` : "on time") : agoShort(c.hosts[0].last_seen)}</td> })}<td /></tr>
        </tfoot>
      )}
    </table>
  )
}

function sumCol(c: Col, byHost: Record<number, PatchHostCell>) {
  let count = 0
  let critical = 0
  let kev = false
  let hosts = 0
  const counts = emptyCounts()
  for (const h of c.hosts) {
    const cell = byHost[h.id]
    if (!cell || cell.count <= 0) continue
    hosts++
    count += cell.count
    critical += cell.critical
    if (cell.kev) kev = true
    counts.critical += cell.counts.critical
    counts.high += cell.counts.high
    counts.medium += cell.counts.medium
    counts.low += cell.counts.low
    counts.negligible += cell.counts.negligible
    counts.unknown += cell.counts.unknown
  }
  return { count, critical, kev, hosts, counts }
}

const Row = memo(function Row({ row: r, sets, showFrom, showTo, picked, current, onPick, onShow }: { row: GridRow; sets: { group: string; cols: Col[] }[]; showFrom: boolean; showTo: boolean; picked: boolean; current: boolean; onPick?: (id: string) => void; onShow: (id: string) => void }) {
  return (
    <tr onClick={() => onShow(r.id)} className={cn("group cursor-default [&>td]:transition-colors [&>td]:duration-100", current ? "[&>td]:bg-chosen" : "hover:[&>td]:bg-hover")}>
      <td className="h-8 pl-6" onClick={onPick && ((e) => e.stopPropagation())}>{onPick && <Checkbox checked={picked} onCheckedChange={() => onPick(r.id)} aria-label={`Select ${r.name}`} />}</td>
      <td className="pr-3">
        <button
          type="button"
          data-fix
          aria-current={current || undefined}
          onClick={(e) => { e.stopPropagation(); onShow(r.id) }}
          onKeyDown={(e) => {
            if (e.key === " " && onPick) { e.preventDefault(); return onPick(r.id) }
            const step = e.key === "ArrowDown" ? "nextElementSibling" : e.key === "ArrowUp" ? "previousElementSibling" : null
            if (!step) return
            e.preventDefault()
            const next = e.currentTarget.closest("tr")?.[step]?.querySelector<HTMLElement>("[data-fix]")
            next?.focus()
            next?.click()
          }}
          className="flex max-w-full items-center gap-2 rounded font-medium outline-none focus-visible:ring-2 focus-visible:ring-ring/50"
        >
          <span className="truncate pr-px" title={r.name}>{r.name}</span>
        </button>
      </td>
      {showFrom && <td className="truncate pr-3 text-muted-foreground" title={r.from}>{r.from}</td>}
      {showTo && <td className={cn("truncate pr-3", !showFrom && "text-muted-foreground")} title={r.to}>{r.to}</td>}
      {sets.map((s) => (
        <Fragment key={s.group}>
          <td />
          {s.cols.map((c) => {
            const agg = sumCol(c, r.byHost)
            if (!agg.count) return <td key={c.key} data-col={c.key} className="p-[1.5px]"><span className="block h-[1.875rem] rounded-[0.1875rem] bg-tile-empty" /></td>
            return (
              <td key={c.key} data-col={c.key} className="p-[1.5px]">
                <Tooltip>
                  <TooltipTrigger asChild>
                    <span className={cn("relative flex h-[1.875rem] items-center justify-center rounded-[0.1875rem] font-medium transition-[background-color,color,box-shadow] duration-150 hover:shadow-[inset_0_0_0_1px_currentColor]", picked ? "bg-cleared-tile text-cleared" : agg.critical ? heat(agg.critical) : "bg-tile text-foreground")}>
                      {num(agg.count)}
                      {agg.kev && !picked && <Exploited className="absolute top-1 right-1 size-1.5" />}
                    </span>
                  </TooltipTrigger>
                  <TooltipContent className="block">
                    <p className="font-semibold">{r.name} on {c.folded ? `${s.group}, ${plural(agg.hosts, "host")}` : c.label}</p>
                    <p className="text-muted-foreground">{sevText(agg.counts)}</p>
                    {agg.kev && <p className="mt-0.5 flex items-center gap-1.5"><Exploited label={null} /> Known to be exploited</p>}
                  </TooltipContent>
                </Tooltip>
              </td>
            )
          })}
        </Fragment>
      ))}
      <td className={cn("pr-6 text-right font-medium", picked && "text-cleared")}>{num(r.total)}</td>
    </tr>
  )
})
