import { Fragment, memo, useMemo, useRef, useState, type ReactNode } from "react"
import { Link } from "react-router"
import NumberFlow from "@number-flow/react"
import { Check, ChevronsLeftRight, ChevronsRightLeft } from "lucide-react"
import { Exploited, heat, sevText } from "@/components/parts"
import { Checkbox } from "@/components/ui/checkbox"
import { Tooltip, TooltipContent, TooltipTrigger } from "@/components/ui/tooltip"
import { useMedia } from "@/hooks"
import { cn } from "@/lib/utils"
import type { HostRow } from "@/lib/api"
import { countSeverity, osName, type Finding } from "@/lib/model"
import { ago, agoShort, num, plural } from "@/lib/format"

export interface GridRow {
  id: string
  name: string
  icon?: ReactNode
  from: string
  to?: string
  /** What the row stands for: cleared by a fix, or waiting. */
  findings: Finding[]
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

/** Work by host: each number is findings, and picking a row shows its effect below. */
export function HostGrid({ rows, hosts, active, picked, current, onPick, onShow, label, heads, foot }: {
  rows: GridRow[]
  hosts: HostRow[]
  active: Finding[]
  picked?: string[]
  current?: string
  onPick?: (id: string) => void
  onShow: (id: string) => void
  label: string
  heads: [string, string?]
  foot?: { cleared: Finding[]; left: string }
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
  const colOf = new Map(cols.flatMap((c) => c.hosts.map((h) => [h.id, c.key] as const)))
  const tally = (fs: Finding[]) => { const m = new Map<string, number>(); for (const f of fs) { const k = colOf.get(f.host.id)!; m.set(k, (m.get(k) ?? 0) + 1) } return m }
  const now = tally(active)
  const gone = tally(foot?.cleared ?? [])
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
        <col className={onPick ? "w-12" : "w-5"} />
        <col className={roomy ? undefined : "w-[11rem] 2xl:w-56"} />
        {showFrom && <col className={roomy ? "w-[24%]" : "w-48"} />}
        {heads[1] && <col className={roomy ? "w-[22%]" : "w-[9.5rem] 2xl:w-56 wall:w-60"} />}
        {sets.map((s) => <Fragment key={s.group}><col className="w-3" />{s.cols.map((c) => <col key={c.key} className={roomy ? "w-26" : c.folded ? "w-15" : undefined} />)}</Fragment>)}
        <col className="w-20" />
      </colgroup>
      <thead className="sticky top-0 z-10 bg-card">
        <tr className="text-left text-xs text-muted-foreground">
          <th rowSpan={2} className="border-b">{onPick && <span className="sr-only">Select</span>}</th>
          <th rowSpan={2} className="border-b pb-2 align-bottom font-medium">{heads[0]}</th>
          {showFrom && <th rowSpan={2} className="border-b pb-2 align-bottom font-medium">Installed</th>}
          {heads[1] && <th rowSpan={2} className="border-b pb-2 align-bottom font-medium">{heads[1]}</th>}
          {sets.map((s) => (
            <Fragment key={s.group}>
              <td />
              <th colSpan={s.cols.length} className="h-8 truncate pt-2 font-semibold text-foreground">
                {s.folded ? null : folds || flipped.includes(s.group) ? (
                  <button type="button" onClick={() => flip(s.group)} aria-expanded title={`Fold ${s.group}`} className="inline-flex max-w-full items-center gap-1 rounded outline-none hover:underline focus-visible:ring-2 focus-visible:ring-ring/50"><span className="truncate">{s.group}</span><ChevronsRightLeft className="size-3 shrink-0" /></button>
                ) : s.group}
              </th>
            </Fragment>
          ))}
          <th rowSpan={2} className="border-b pr-5 pb-2 text-right align-bottom font-medium">All</th>
        </tr>
        <tr className="text-xs text-muted-foreground">
          {each((c) => (
            <th key={c.key} data-col={c.key} className={cn("relative border-b font-medium", roomy ? "h-8 px-1 pb-2 text-center align-bottom" : "h-[4.25rem]")}>
              {c.folded ? <button type="button" onClick={() => flip(c.key.slice(2))} aria-expanded={false} title={`Show the hosts of ${c.key.slice(2)}`} className={cn("inline-flex items-center gap-1 rounded whitespace-nowrap outline-none hover:text-foreground hover:underline focus-visible:ring-2 focus-visible:ring-ring/50", !roomy && "absolute bottom-2 left-1/2 origin-bottom-left -translate-x-0.5 -rotate-45")}>{c.label}<ChevronsLeftRight className="size-3 shrink-0" /></button> : (
                <Tooltip>
                  <TooltipTrigger asChild>
                    <Link to={`/hosts/${c.key}`} className={cn("rounded whitespace-nowrap outline-none hover:text-foreground hover:underline focus-visible:ring-2 focus-visible:ring-ring/50", roomy ? "block truncate" : "absolute bottom-2 left-1/2 origin-bottom-left -translate-x-0.5 -rotate-45")}>{c.label.length > 14 && !roomy ? `${c.label.slice(0, 13)}…` : c.label}</Link>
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
      <tbody className="before:block before:h-1.5 before:content-['']">
        {rows.map((r) => <Row key={r.id} row={r} sets={sets} colOf={colOf} showFrom={showFrom} showTo={Boolean(heads[1])} picked={picked?.includes(r.id) ?? false} current={current === r.id} onPick={onPick} onShow={onShow} />)}
      </tbody>
      {foot && (
        <tfoot className="sticky bottom-0 z-10 bg-card shadow-[0_-1px_0_var(--border),0_-12px_16px_-12px_#14171b1f]">
          <tr className="text-muted-foreground"><td /><td colSpan={lead} className="h-8 pt-1.5">Open now</td>{each((c) => <td key={c.key} data-col={c.key} className="pt-1.5 text-center">{num(now.get(c.key) ?? 0)}</td>)}<td className="pt-1.5 pr-5 text-right">{num(active.length)}</td></tr>
          <tr className="text-sm font-semibold"><td /><td colSpan={lead} className="h-7">{foot.left}</td>{each((c) => <td key={c.key} data-col={c.key} className={cn("text-center", gone.has(c.key) && "text-cleared")}><NumberFlow value={(now.get(c.key) ?? 0) - (gone.get(c.key) ?? 0)} /></td>)}<td className={cn("pr-5 text-right", foot.cleared.length > 0 && "text-cleared")}><NumberFlow value={active.length - foot.cleared.length} /></td></tr>
          <tr className="text-xs text-muted-foreground"><td /><td colSpan={lead} className="h-8 pb-2">Last report</td>{each((c) => { const bad = c.hosts.filter((h) => h.status !== "ok"); return <td key={c.key} data-col={c.key} className={cn("pb-2 text-center", bad.length && "font-semibold text-critical", "whitespace-nowrap")}>{c.folded ? (bad.length ? `${bad.length} silent` : "on time") : agoShort(c.hosts[0].last_seen)}</td> })}<td /></tr>
        </tfoot>
      )}
    </table>
  )
}

const Row = memo(function Row({ row: r, sets, colOf, showFrom, showTo, picked, current, onPick, onShow }: { row: GridRow; sets: { group: string; cols: Col[] }[]; colOf: Map<number, string>; showFrom: boolean; showTo: boolean; picked: boolean; current: boolean; onPick?: (id: string) => void; onShow: (id: string) => void }) {
  const by = Map.groupBy(r.findings, (f) => colOf.get(f.host.id)!)
  return (
    <tr onClick={() => onShow(r.id)} className={cn("group cursor-default [&>td]:transition-colors [&>td]:duration-100", current ? "[&>td]:bg-chosen" : "hover:[&>td]:bg-hover")}>
      <td className={cn("h-8 pl-5", current && "shadow-[inset_2px_0_var(--foreground)]")} onClick={onPick && ((e) => e.stopPropagation())}>{onPick && <Checkbox checked={picked} onCheckedChange={() => onPick(r.id)} aria-label={`Select ${r.name}`} />}</td>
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
          {r.icon}<span className="truncate pr-px" title={r.name}>{r.name}</span>
        </button>
      </td>
      {showFrom && <td className="truncate pr-3 text-muted-foreground" title={r.from}>{r.from}</td>}
      {showTo && <td className={cn("truncate pr-3", !showFrom && "text-muted-foreground")} title={r.to}>{r.to}</td>}
      {sets.map((s) => (
        <Fragment key={s.group}>
          <td />
          {s.cols.map((c) => {
            const fs = by.get(c.key)
            if (!fs) return <td key={c.key} data-col={c.key} className="p-px"><span className="block h-[1.875rem] rounded-[0.3125rem] bg-tile-empty" /></td>
            const critical = fs.filter((x) => x.adv.severity === "critical").length
            const kev = fs.some((x) => x.adv.kev)
            return (
              <td key={c.key} data-col={c.key} className="p-px">
                <Tooltip>
                  <TooltipTrigger asChild>
                    <span className={cn("relative flex h-[1.875rem] items-center justify-center rounded-[0.3125rem] font-semibold transition-[background-color,color,box-shadow] duration-200 hover:shadow-[inset_0_0_0_1.5px_currentColor]", picked ? "bg-cleared-tile text-cleared" : critical ? heat(critical) : "bg-tile")}>
                      {picked ? <Check aria-label={`${fs.length} cleared`} className="size-4 animate-in duration-200 zoom-in-50 fade-in" strokeWidth={2.5} /> : num(fs.length)}
                      {kev && !picked && <Exploited className="absolute top-1 right-1 size-1.5" />}
                    </span>
                  </TooltipTrigger>
                  <TooltipContent className="block">
                    <p className="font-semibold">{r.name} on {c.folded ? `${s.group}, ${plural(new Set(fs.map((f) => f.host.id)).size, "host")}` : c.label}</p>
                    <p className="text-muted-foreground">{sevText(countSeverity(fs))}</p>
                    {kev && <p className="mt-0.5 flex items-center gap-1.5"><Exploited label={null} /> Known to be exploited</p>}
                  </TooltipContent>
                </Tooltip>
              </td>
            )
          })}
        </Fragment>
      ))}
      <td className={cn("pr-5 text-right font-medium", picked && "text-cleared")}>{num(r.findings.length)}</td>
    </tr>
  )
})
