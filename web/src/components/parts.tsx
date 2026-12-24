import { useEffect, useRef, useState, type ReactNode } from "react"
import { Link } from "react-router"
import { AppWindow, ArrowDown, ArrowUp, Check, ChevronDown, ChevronLeft, ChevronRight, CloudCog, Container, Copy, FileCode2, Hammer, Layers, Package, RotateCw, Search as SearchIcon, Server, SlidersHorizontal, TriangleAlert, X } from "lucide-react"
import { Button } from "@/components/ui/button"
import { Checkbox } from "@/components/ui/checkbox"
import { DropdownMenu, DropdownMenuCheckboxItem, DropdownMenuContent, DropdownMenuTrigger } from "@/components/ui/dropdown-menu"
import { Input } from "@/components/ui/input"
import { Skeleton } from "@/components/ui/skeleton"
import { Select as Root, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select"
import { Sheet, SheetContent, SheetDescription, SheetHeader, SheetTitle } from "@/components/ui/sheet"
import { toast } from "sonner"
import { cn } from "@/lib/utils"
import type { UseQueryResult } from "@tanstack/react-query"
import type { HostStatus, List } from "@/lib/api"
import { useModel, type Advisory, type Counts, type Finding, type FixKind, type Severity } from "@/lib/model"
import { ago, copy, epss, exact, num } from "@/lib/format"

/** Edge-to-edge architectural planes: crisp main canvas beside a warm-stone inspector (and optional filter rail). */
export function Workspace({ head, children, panel, label, panelClass, bodyClass, rail, railLabel, railClass }: { head?: ReactNode; children: ReactNode; panel?: ReactNode; label?: string; panelClass?: string; bodyClass?: string; rail?: ReactNode; railLabel?: string; railClass?: string }) {
  return (
    <div className="flex min-h-0 flex-1 bg-background">
      {rail && (
        <aside aria-label={railLabel ?? "Filters"} className={cn("hidden w-[14.25rem] shrink-0 overflow-y-auto border-r bg-muted xl:block", railClass)}>
          {rail}
        </aside>
      )}
      <section className="flex min-w-0 flex-1 flex-col overflow-hidden bg-background max-lg:overflow-visible">
        {head}
        <div className={cn("min-h-0 flex-1 scroll-pt-28 scroll-pb-28 lg:overflow-auto", bodyClass)}>{children}</div>
      </section>
      {panel && (
        <aside aria-label={label} className={cn("hidden w-[22.5rem] shrink-0 overflow-hidden bg-muted min-[1180px]:block 2xl:w-[25.5rem] wall:w-[32%]", panelClass)}>
          {panel}
        </aside>
      )}
    </div>
  )
}

/** Title and controls of a page. They stay while the list scrolls. */
export function Head({ title, note, children, end, back }: { title: ReactNode; note?: ReactNode; children?: ReactNode; end?: ReactNode; back?: ReactNode }) {
  return (
    <div className="shrink-0 px-6 pt-5 pb-3">
      {back}
      <div className="flex flex-wrap items-start justify-between gap-x-6 gap-y-2">
        <div className="min-w-0">
          <h1 className="text-lg leading-6">{title}</h1>
          {note && <p className="mt-0.5 text-muted-foreground">{note}</p>}
        </div>
        {end}
      </div>
      {children && <div className="mt-3.5 flex flex-wrap items-center gap-2">{children}</div>}
    </div>
  )
}

/** A detail pane: scrolls in the middle, keeps its actions in reach. */
export function Inspector({ title, note, children, actions, top, className }: { title?: ReactNode; note?: ReactNode; children: ReactNode; actions?: ReactNode; top?: ReactNode; className?: string }) {
  return (
    <div className={cn("flex h-full min-h-0 flex-col bg-muted", className)}>
      {top}
      <div tabIndex={0} className="@container min-h-0 flex-1 overflow-y-auto px-6 pt-5 pb-6 outline-none focus-visible:ring-2 focus-visible:ring-ring/50 focus-visible:ring-inset">
        <div>
          {title && <h2 className="text-base leading-snug break-words max-[1179px]:pr-9">{title}</h2>}
          {note && <div className="mt-0.5 text-muted-foreground">{note}</div>}
          {children}
        </div>
      </div>
      {actions && <div className={cn("flex shrink-0 flex-wrap items-center gap-2 border-t bg-muted px-6 py-3", className)}>{actions}</div>}
    </div>
  )
}

export const Section = ({ title, end, children, className }: { title: ReactNode; end?: ReactNode; children: ReactNode; className?: string }) => (
  <section className={cn("mt-6", className)}>
    <div className="mb-2 flex min-h-6 items-center justify-between gap-3"><h3>{title}</h3>{end}</div>
    {children}
  </section>
)

export const Facts = ({ rows, className }: { rows: [ReactNode, ReactNode][]; className?: string }) => (
  <dl className={cn("grid grid-cols-[6rem_minmax(0,1fr)] gap-x-3 gap-y-1.5", className)}>
    {rows.map(([k, v], i) => <div key={i} className="contents"><dt className="text-muted-foreground">{k}</dt><dd className="min-w-0 break-words">{v}</dd></div>)}
  </dl>
)

/** The brand's alert light: a known-exploited vulnerability, and nothing else. */
export function Exploited({ className, label = "Known exploited" }: { className?: string; label?: string | null }) {
  return (
    <svg viewBox="0 0 10 10" className={cn("inline-block size-2 shrink-0 fill-signal", className)} role={label ? "img" : undefined} aria-label={label ?? undefined} aria-hidden={label ? undefined : true}>
      <path d="M5 0L10 5L5 10L0 5Z" />
    </svg>
  )
}

export const SEV: Record<Severity, string> = { critical: "Critical", high: "High", medium: "Medium", low: "Low", negligible: "Negligible", unknown: "Unrated" }
const TAG: Record<Severity, string> = {
  critical: "font-medium text-critical",
  high: "font-medium text-foreground",
  medium: "text-muted-foreground",
  low: "text-muted-foreground",
  negligible: "text-muted-foreground",
  unknown: "text-muted-foreground",
}
export const SevTag = ({ s, className }: { s: Severity; className?: string }) => <span className={cn("whitespace-nowrap", TAG[s], className)}>{SEV[s]}</span>

const BARS: Record<Severity, { n: number; fill: string }> = {
  critical: { n: 4, fill: "fill-critical" },
  high: { n: 3, fill: "fill-signal" },
  medium: { n: 2, fill: "fill-foreground/60" },
  low: { n: 1, fill: "fill-muted-foreground/65" },
  negligible: { n: 1, fill: "fill-muted-foreground/35" },
  unknown: { n: 0, fill: "fill-muted-foreground/35" },
}
/** Four-bar stacked severity glyph used in dense triage lists and inspectors. */
export function SevBars({ s, className, label }: { s: Severity; className?: string; label?: string | null }) {
  const { n, fill } = BARS[s] ?? BARS.unknown
  const aria = label === undefined ? SEV[s] : label
  return (
    <svg viewBox="0 0 12 12" className={cn("inline-block size-3 shrink-0", className)} role={aria ? "img" : undefined} aria-label={aria ?? undefined} aria-hidden={aria ? undefined : true}>
      {[0, 1, 2, 3].map((i) => {
        const lit = 4 - i <= n
        return <rect key={i} x="1" y={1 + i * 2.8} width="10" height="1.8" rx="0.5" className={lit ? fill : "fill-border"} />
      })}
    </svg>
  )
}

/** Label, tabular value, and crisp horizontal fill bar for key numeric metrics. */
export function MetricBar({ label, value, fraction, title }: { label: string; value: string; fraction: number; title?: string }) {
  const pct = Math.max(0, Math.min(100, fraction * 100))
  return (
    <div title={title} className="min-w-0">
      <div className="flex items-baseline justify-between gap-1.5 text-xs">
        <span className="truncate text-muted-foreground">{label}</span>
        <span className="shrink-0 font-semibold text-foreground">{value}</span>
      </div>
      <div className="mt-1.5 h-[3px] w-full overflow-hidden rounded-full bg-border">
        <div className="h-full rounded-full bg-foreground/80 transition-[width] duration-200" style={{ width: `${pct > 0 ? Math.max(4, pct) : 0}%` }} />
      </div>
    </div>
  )
}

export const heat = (critical: number) => (critical >= 4 ? "bg-critical-3 text-critical-deep" : critical >= 2 ? "bg-critical-2 text-critical-deep" : "bg-critical-1 text-critical")

/** Four aligned count columns; the last holds low, negligible and unrated. */
const lower = (c: Counts) => c.low + c.negligible + c.unknown
export const SevHeads = ({ sort }: { sort?: { on: boolean; order: "asc" | "desc"; onClick: () => void } }) => (
  <>
    {sort ? <SortHead className="n" {...sort}>Critical</SortHead> : <th className="n">Critical</th>}
    <th className="n wide">High</th>
    <th className="n wide">Medium</th>
    <th className="n wide" title="Low, negligible and unrated">Low</th>
  </>
)
export function SevCells({ c }: { c: Counts }) {
  return (
    <>
      <td className={cn("n", c.critical ? "font-medium text-critical" : "text-muted-foreground/45")}>{c.critical}</td>
      {[c.high, c.medium, lower(c)].map((n, i) => <td key={i} className={cn("n wide", n ? (i === 0 ? "font-medium" : "") : "text-muted-foreground/45")}>{n}</td>)}
    </>
  )
}
export const sevText = (c: Counts) =>
  (["critical", "high", "medium"] as const).flatMap((s) => (c[s] ? [`${num(c[s])} ${s}`] : [])).concat(lower(c) ? [`${num(lower(c))} lower`] : []).join(", ") || "none"

export const HEALTH: Record<HostStatus, string> = { ok: "Reporting", stale: "Silent", failing: "Scan fails" }
export const Health = ({ health, children }: { health: HostStatus; children?: ReactNode }) => (
  <span className={cn("whitespace-nowrap", health !== "ok" ? "font-medium text-critical" : "text-muted-foreground")}>
    {children ?? HEALTH[health]}
  </span>
)

export const KIND: Record<string, string> = { vm: "Linux machine", docker: "Docker host", central: "Registry scan", host: "Host" }
const KIND_ICON: Record<string, typeof Server> = { vm: Server, docker: Container, central: CloudCog }
export const KindIcon = ({ kind, className }: { kind: string; className?: string }) => { const I = KIND_ICON[kind] ?? Server; return <I role="img" aria-label={KIND[kind] ?? kind} className={cn("size-3.5 shrink-0 text-muted-foreground", className)} /> }
const FIX_ICON: Record<FixKind, typeof Server> = { os: Package, app: FileCode2, binary: AppWindow, image: Layers, rebuild: Hammer }
export const FixIcon = ({ kind, className }: { kind: FixKind; className?: string }) => { const I = FIX_ICON[kind]; return <I aria-hidden className={cn("size-3.5 shrink-0 text-muted-foreground", className)} /> }

export function CopyButton({ text, label, variant = "default", size = "default" }: { text: string; label: string; variant?: "default" | "outline"; size?: "default" | "sm" }) {
  const [done, setDone] = useState(false)
  return (
    <Button variant={variant} size={size} onClick={async () => { try { await copy(text); setDone(true); setTimeout(() => setDone(false), 1800) } catch { toast.error("Could not copy", { description: "Select the text and copy it manually." }) } }}>
      <span aria-live="polite">{done ? "Copied" : label}</span>
    </Button>
  )
}

/** Shell lines. A line starting with # is something to do by hand. */
export function Commands({ lines, title, note }: { lines: string[]; title?: ReactNode; note?: ReactNode }) {
  const [done, setDone] = useState(false)
  return (
    <div>
      {title && <p className="mb-1.5 font-medium text-foreground">{title}</p>}
      {note && <p className="mb-1.5 text-xs text-muted-foreground">{note}</p>}
      <div className="group/cmd relative rounded border border-border/70 bg-code text-code-foreground">
        <button
          type="button"
          aria-label={`Copy commands${typeof title === "string" ? ` for ${title}` : ""}`}
          onClick={async () => { try { await copy(lines.join("\n")); setDone(true); setTimeout(() => setDone(false), 1600) } catch { toast.error("Could not copy", { description: "Select the commands and copy them manually." }) } }}
          className="absolute top-1.5 right-1.5 grid size-6 place-items-center rounded text-muted-foreground opacity-0 transition-opacity outline-none group-hover/cmd:opacity-100 hover:bg-hover hover:text-foreground focus-visible:opacity-100 focus-visible:ring-2 focus-visible:ring-ring/50"
        >
          {done ? <Check className="size-3.5" /> : <Copy className="size-3.5" />}
        </button>
        <pre className="px-3.5 py-2.5 font-mono text-xs leading-[1.65] break-words whitespace-pre-wrap [font-feature-settings:normal]">
          {lines.map((l, i) => (
            <div key={i} className={l.startsWith("#") ? "text-code-note" : undefined}>{l}</div>
          ))}
        </pre>
      </div>
    </div>
  )
}

export function Search({ value, onChange, label, id, className, icon }: { value: string; onChange: (v: string) => void; label: string; id?: string; className?: string; icon?: boolean }) {
  // Keep a synchronous draft while typing so React Router's startTransition URL
  // updates never drop fast keystrokes, while still syncing external resets.
  const [draft, setDraft] = useState(value)
  const draftRef = useRef(value)
  const inputRef = useRef<HTMLInputElement>(null)
  const inflight = useRef(new Set<string>())

  useEffect(() => {
    if (value === draftRef.current) {
      inflight.current.clear()
      return
    }
    const focused = typeof document !== "undefined" && document.activeElement === inputRef.current
    if (focused && inflight.current.has(value)) return
    inflight.current.clear()
    draftRef.current = value
    setDraft(value)
  }, [value])

  const update = (v: string) => {
    draftRef.current = v
    inflight.current.add(v)
    setDraft(v)
    onChange(v)
  }

  return (
    <div className={cn("relative w-full sm:w-56", className)}>
      {icon && <SearchIcon aria-hidden className="pointer-events-none absolute top-1/2 left-2.5 size-3.5 -translate-y-1/2 text-muted-foreground" />}
      <Input
        ref={inputRef}
        id={id}
        value={draft}
        onChange={(e) => update(e.target.value)}
        onBlur={() => {
          if (value !== draftRef.current) return
          inflight.current.clear()
        }}
        placeholder={label}
        aria-label={label}
        className={cn(icon && "pl-8", draft && "pr-7")}
      />
      {draft && <button type="button" aria-label="Clear search" onClick={() => update("")} className="absolute top-1/2 right-1.5 grid size-5 -translate-y-1/2 place-items-center rounded text-muted-foreground hover:bg-hover hover:text-foreground"><X className="size-3.5" /></button>}
    </div>
  )
}

export const Pick = ({ value, onChange, label, options, className, icon, idle }: { value: string; onChange: (v: string) => void; label: string; options: [string, string][]; className?: string; icon?: ReactNode; idle?: string }) => (
  <Root value={value} onValueChange={onChange}>
    <SelectTrigger aria-label={label} className={cn(idle !== undefined && value !== idle && "border-foreground/45 font-medium", className)}>{icon}<SelectValue /></SelectTrigger>
    <SelectContent position="popper" align="start">{options.map(([v, l]) => <SelectItem key={v} value={v}>{l}</SelectItem>)}</SelectContent>
  </Root>
)

/** A filter that is on or off. */
export const Chip = ({ on, onChange, children }: { on: boolean; onChange: (on: boolean) => void; children: ReactNode }) => (
  <button type="button" aria-pressed={on} onClick={() => onChange(!on)} className="inline-flex h-8 items-center gap-1.5 rounded border border-input bg-background px-2.5 font-medium whitespace-nowrap transition-colors outline-none hover:bg-muted focus-visible:ring-2 focus-visible:ring-ring/50 aria-pressed:border-primary aria-pressed:bg-primary aria-pressed:text-primary-foreground">
    {children}
  </button>
)

export function Segments<T extends string>({ value, onChange, options, label }: { value: T; onChange: (v: T) => void; options: [T, ReactNode][]; label: string }) {
  const refs = useRef<(HTMLButtonElement | null)[]>([])
  const at = Math.max(0, options.findIndex(([v]) => v === value))
  const move = (next: number) => {
    const idx = (next + options.length) % options.length
    onChange(options[idx][0])
    refs.current[idx]?.focus()
  }
  return (
    <div role="tablist" aria-label={label} className="inline-flex items-center gap-4">
      {options.map(([v, l], i) => (
        <button
          key={v}
          ref={(el) => { refs.current[i] = el }}
          type="button"
          role="tab"
          tabIndex={i === at ? 0 : -1}
          aria-selected={v === value}
          onClick={() => onChange(v)}
          onKeyDown={(e) => {
            if (e.key === "ArrowRight") { e.preventDefault(); move(i + 1) }
            else if (e.key === "ArrowLeft") { e.preventDefault(); move(i - 1) }
            else if (e.key === "Home") { e.preventDefault(); move(0) }
            else if (e.key === "End") { e.preventDefault(); move(options.length - 1) }
          }}
          className="rounded py-0.5 text-sm text-muted-foreground transition-colors outline-none hover:text-foreground focus-visible:ring-2 focus-visible:ring-ring/50 aria-selected:font-semibold aria-selected:text-foreground"
        >
          {l}
        </button>
      ))}
    </div>
  )
}

export function SortHead({ on, order = "desc", onClick, children, className }: { on: boolean; order?: "asc" | "desc"; onClick: () => void; children: ReactNode; className?: string }) {
  const Arrow = on && order === "asc" ? ArrowUp : ArrowDown
  // The arrow goes on the side away from the edge the column lines up on.
  const right = className?.split(" ").includes("n")
  return (
    <th className={className} aria-sort={on ? (order === "asc" ? "ascending" : "descending") : undefined}>
      <button type="button" onClick={onClick} className={cn("group/s inline-flex items-center gap-1 rounded outline-none hover:text-foreground focus-visible:ring-2 focus-visible:ring-ring/50", !right && "flex-row-reverse", on && "text-foreground")}>
        <Arrow className={cn("size-3 transition-opacity", on ? "opacity-100" : "opacity-0 group-hover/s:opacity-40")} />{children}
      </button>
    </th>
  )
}

/** "3 h ago", with the exact time on hover. */
export const When = ({ t }: { t: string | number | undefined }) => <time dateTime={t ? new Date(t).toISOString() : undefined} title={t ? exact(t) : undefined}>{ago(t)}</time>

/** Severities, one or several. The value is a comma-separated list. */
export function PickSeverity({ value, onChange }: { value: string; onChange: (v: string) => void }) {
  const on = value.split(",").filter(Boolean)
  const all: Severity[] = ["critical", "high", "medium", "low", "negligible", "unknown"]
  return (
    <DropdownMenu>
      <DropdownMenuTrigger asChild><Button variant="outline" aria-label="Severity" className={cn("font-normal", on.length && "border-foreground/45 font-medium")}>{on.length ? on.map((s) => SEV[s as Severity] ?? s).join(", ") : "Any severity"}<ChevronDown className="text-muted-foreground" /></Button></DropdownMenuTrigger>
      <DropdownMenuContent align="start" className="w-44">
        {all.map((s) => <DropdownMenuCheckboxItem key={s} checked={on.includes(s)} onSelect={(e) => e.preventDefault()} onCheckedChange={(c) => onChange(all.filter((x) => (x === s ? c : on.includes(x))).join(","))}>{SEV[s]}</DropdownMenuCheckboxItem>)}
      </DropdownMenuContent>
    </DropdownMenu>
  )
}

/** A filter set by a link, shown so it can be taken off. */
export const Narrowed = ({ children, onClear }: { children: ReactNode; onClear: () => void }) => (
  <Button variant="outline" className="max-w-72 border-foreground/45" onClick={onClear}><span className="truncate">{children}</span><X aria-label="Remove this filter" /></Button>
)

export const Nothing = ({ children, onReset }: { children: ReactNode; onReset?: () => void }) => (
  <div className="flex flex-col items-center gap-3 px-6 py-20 text-center text-muted-foreground">
    <SearchIcon aria-hidden className="size-5 opacity-60" />
    <p className="max-w-sm">{children}</p>
    {onReset && <Button variant="outline" size="sm" onClick={onReset}>Clear filters</Button>}
  </div>
)

/** Clean stacked advisory list matching the k4 inspector. */
export const VulnList = ({ vulns }: { vulns: Advisory[] }) => (
  <ul className="-mx-2 space-y-1">
    {vulns.map((a) => (
      <li key={a.id}>
        <Link to={`/findings/${encodeURIComponent(a.id)}`} className="block rounded px-2 py-1.5 transition-colors outline-none hover:bg-hover focus-visible:ring-2 focus-visible:ring-ring/50">
          <span className="line-clamp-2 block leading-snug font-medium [overflow-wrap:anywhere]">{a.title}</span>
          <span className="mt-0.5 block text-xs text-muted-foreground">
            <SevTag s={a.severity} />, {a.label}.{" "}
            {a.kev ? <span className="inline-flex items-center gap-1 text-foreground"><Exploited label={null} /> Known exploited</span> : `${epss(a.epss)} likelihood`}
          </span>
        </Link>
      </li>
    ))}
  </ul>
)

/** Each vulnerability once, however many packages carry it. */
export const advisories = (fs: Finding[]) => [...new Map(fs.map((f) => [f.adv.id, f.adv])).values()].sort((a, b) => Number(b.kev) - Number(a.kev) || b.epss - a.epss)

/** Views of one page. They are links, so each can be opened and shared. */
export const Views = ({ items, label }: { items: { to: string; label: string; count?: number; on: boolean }[]; label: string }) => (
  <nav aria-label={label} className="-mx-6 -mb-3 flex w-[calc(100%+3rem)] gap-5 overflow-x-auto border-b px-6 pt-1 [scrollbar-width:none]">
    {items.map((i) => (
      <Link key={i.to} to={i.to} replace aria-current={i.on ? "page" : undefined} className="relative flex h-9 shrink-0 items-center gap-1.5 rounded-t font-medium whitespace-nowrap text-muted-foreground transition-colors outline-none after:absolute after:inset-x-0 after:bottom-0 after:h-0.5 after:bg-transparent hover:text-foreground focus-visible:ring-2 focus-visible:ring-ring/50 focus-visible:ring-inset aria-[current=page]:text-foreground aria-[current=page]:after:bg-foreground">
        {i.label}{i.count !== undefined && <span className="font-normal text-muted-foreground">{num(i.count)}</span>}
      </Link>
    ))}
  </nav>
)

export function Pager({ total, page, size, onPage }: { total: number; page: number; size: number; onPage: (page: number) => void }) {
  const last = Math.max(1, Math.ceil(total / size))
  if (last === 1) return null
  const from = (page - 1) * size + 1
  return (
    <nav aria-label="Pages" className="z-10 flex items-center justify-between gap-4 border-t bg-background px-6 py-2 text-muted-foreground lg:sticky lg:bottom-0 lg:left-0">
      <span>{num(from)} to {num(Math.min(total, from + size - 1))} of {num(total)}</span>
      <span className="flex items-center gap-1">
        <Button variant="ghost" size="sm" disabled={page <= 1} onClick={() => onPage(1)}>First</Button>
        <Button variant="outline" size="icon-sm" aria-label="Previous page" disabled={page <= 1} onClick={() => onPage(page - 1)}><ChevronLeft /></Button>
        <span className="px-1.5 text-foreground">{num(page)} of {num(last)}</span>
        <Button variant="outline" size="icon-sm" aria-label="Next page" disabled={page >= last} onClick={() => onPage(page + 1)}><ChevronRight /></Button>
      </span>
    </nav>
  )
}

export const Failed = ({ error, onRetry, what = "This page" }: { error: Error; onRetry: () => void; what?: string }) => (
  <div role="alert" className="flex flex-col items-center gap-3 px-6 py-20 text-center">
    <TriangleAlert aria-hidden className="size-5 text-critical" />
    <div><p className="font-medium">{what} could not be loaded</p><p className="mt-0.5 max-w-md text-muted-foreground [overflow-wrap:anywhere]">{/fetch|network/i.test(error.message) ? "The server did not answer. Check that it is running and that you can reach it." : error.message}</p></div>
    <Button variant="outline" onClick={onRetry}><RotateCw /> Try again</Button>
  </div>
)

const WIDTHS = ["w-3/5", "w-2/5", "w-1/2", "w-1/3", "w-3/4"]
export const Rows = ({ rows = 12 }: { rows?: number }) => (
  <div role="status" aria-label="Loading" className="px-5">
    {Array.from({ length: rows }, (_, i) => <div key={i} className="flex h-10 items-center gap-6 border-b"><Skeleton className="size-4 shrink-0" /><div className="flex-1"><Skeleton className={cn("h-3", WIDTHS[i % 5])} /></div><Skeleton className="h-3 w-20" /><Skeleton className="h-3 w-12" /></div>)}
  </div>
)
/** What a page looks like before its data is here. */
export const PageSkeleton = () => (
  <Workspace panel={<div className="space-y-4 px-5 pt-5"><Skeleton className="h-4 w-2/3" />{WIDTHS.map((w) => <Skeleton key={w} className={cn("h-3", w)} />)}<Skeleton className="h-28" /></div>} head={<div className="shrink-0 border-b px-5 pt-5 pb-3.5"><Skeleton className="h-4 w-44" /><Skeleton className="mt-3 h-3 w-80 max-w-full" /><div className="mt-5 flex gap-2"><Skeleton className="h-8 w-64" /><Skeleton className="h-8 w-32" /></div></div>}>
    <Rows rows={16} />
  </Workspace>
)

/** A server-side list: loading, failed, empty, or its rows with a pager. */
export function Paged<T>({ query: q, page, size, onPage, empty, children }: { query: UseQueryResult<List<T>>; page: number; size: number; onPage: (page: number) => void; empty: ReactNode; children: (rows: T[]) => ReactNode }) {
  const pastEnd = Boolean(q.data && !q.data.items.length && page > 1 && q.data.total > 0)
  const last = q.data ? Math.max(1, Math.ceil(q.data.total / size)) : 1
  useEffect(() => {
    if (pastEnd) onPage(Math.min(page - 1, last))
  }, [pastEnd, page, last, onPage])
  if (q.isPending || pastEnd) return <Rows />
  if (!q.data) return <Failed what="This list" error={q.error!} onRetry={() => void q.refetch()} />
  if (!q.data.items.length) return empty
  return (
    <div className="flex min-h-full flex-col">
      <div className={cn("flex-1 transition-opacity max-lg:overflow-x-auto", q.isPlaceholderData && "opacity-60")}>{children(q.data.items)}</div>
      <Pager total={q.data.total} page={page} size={size} onPage={onPage} />
    </div>
  )
}

export const Notice = ({ children, title }: { children: ReactNode; title: string }) => (
  <div className="flex gap-3 rounded-lg bg-critical-1 px-3.5 py-3"><TriangleAlert aria-hidden className="mt-0.5 size-4 shrink-0 text-critical" /><div><p className="font-semibold">{title}</p><div className="mt-0.5">{children}</div></div></div>
)

export const SideSheet = ({ open, onOpenChange, title, children, side = "right" }: { open: boolean; onOpenChange: (open: boolean) => void; title: string; children: ReactNode; side?: "left" | "right" }) => (
  <Sheet open={open} onOpenChange={onOpenChange}>
    <SheetContent side={side} className={cn("gap-0 overflow-hidden", side === "left" ? "w-72 bg-muted" : "data-[side=right]:w-full data-[side=right]:sm:max-w-md")}>
      <SheetHeader className="sr-only"><SheetTitle>{title}</SheetTitle><SheetDescription>Details and actions</SheetDescription></SheetHeader>
      {children}
    </SheetContent>
  </Sheet>
)

export function GroupPick({ value, onChange }: { value: string; onChange: (v: string) => void }) {
  const { groups } = useModel()
  return groups.length > 1 ? <Pick label="Group" value={value || "any"} idle="any" onChange={(v) => onChange(v === "any" ? "" : v)} options={[["any", "Any group"], ...groups.map((g): [string, string] => [g, g])]} /> : null
}

export const Empty = ({ icon, title, children, action }: { icon: ReactNode; title: string; children?: ReactNode; action?: ReactNode }) => (
  <div className="flex flex-col items-center gap-3 px-6 py-24 text-center [&>svg]:size-6 [&>svg]:text-muted-foreground">
    {icon}
    <div><h2 className="text-base">{title}</h2>{children && <p className="mt-1 max-w-md text-muted-foreground">{children}</p>}</div>
    {action}
  </div>
)

/** Long lists open on demand. */
export function Capped({ vulns, at = 12 }: { vulns: ReturnType<typeof advisories>; at?: number }) {
  const [all, setAll] = useState(false)
  return <><VulnList vulns={all ? vulns : vulns.slice(0, at)} />{!all && vulns.length > at && <Button variant="outline" size="sm" className="mt-2" onClick={() => setAll(true)}>Show {vulns.length - at} more</Button>}</>
}

export const ECO: Record<string, string> = { deb: "Debian and Ubuntu", apk: "Alpine", rpm: "RPM", python: "Python", npm: "npm", "go-module": "Go", "java-archive": "Java", gem: "Ruby", binary: "Binaries" }
export const csvList = (s: string) => s.split(",").filter(Boolean)

/** Shared 3-pane left filter rail primitives (Findings, Images, Packages). */
export const Rail = ({ children }: { children: ReactNode }) => (
  <div className="flex flex-col gap-5 px-2.5 py-3 text-[0.8125rem]">{children}</div>
)

export function RailQueues({ items, label = "Queues" }: { items: { id: string; label: ReactNode; count?: number; active: boolean; onClick: () => void }[]; label?: string }) {
  return (
    <ul className="space-y-0.5" aria-label={label}>
      {items.map((q) => (
        <li key={q.id}>
          <button
            type="button"
            aria-current={q.active ? "page" : undefined}
            onClick={q.onClick}
            className={cn(
              "flex w-full items-center justify-between gap-2 rounded px-2 py-1.5 text-left transition-colors outline-none hover:bg-hover focus-visible:ring-2 focus-visible:ring-ring/50",
              q.active ? "bg-foreground/8 font-semibold text-foreground dark:bg-foreground/10" : "text-foreground/85",
            )}
          >
            <span className="truncate">{q.label}</span>
            {q.count !== undefined && <span className="shrink-0 text-xs text-muted-foreground">{num(q.count)}</span>}
          </button>
        </li>
      ))}
    </ul>
  )
}

export function RailFacet({
  title,
  items,
  onToggle,
  prefix,
}: {
  title: string
  items: { value: string; label: string; count?: number; checked: boolean }[]
  onToggle: (value: string) => void
  prefix?: string
}) {
  if (!items.length) return null
  return (
    <div className="px-2">
      <p className="mb-2 text-xs font-semibold text-foreground">{title}</p>
      <ul className="space-y-1.5">
        {items.map((item) => (
          <li key={item.value}>
            <label className="flex cursor-pointer items-center justify-between gap-2 text-foreground/85 hover:text-foreground">
              <span className="flex min-w-0 items-center gap-2">
                <Checkbox
                  checked={item.checked}
                  onCheckedChange={() => onToggle(item.value)}
                  aria-label={`Filter ${prefix ?? title.toLowerCase()} ${item.label}`}
                />
                <span className="truncate" title={item.label}>{item.label}</span>
              </span>
              {item.count !== undefined && <span className="shrink-0 text-xs text-muted-foreground">{num(item.count)}</span>}
            </label>
          </li>
        ))}
      </ul>
    </div>
  )
}

export const RailReset = ({ onClick }: { onClick: () => void }) => (
  <div className="px-2 pt-1">
    <button type="button" onClick={onClick} className="text-xs font-medium text-primary hover:underline">
      Clear all filters
    </button>
  </div>
)

export const FilterTrigger = ({ count, onClick }: { count: number; onClick: () => void }) => (
  <Button variant="outline" className="shrink-0 xl:hidden" onClick={onClick} aria-label={count ? `Filters (${count} active)` : "Filters"}>
    <SlidersHorizontal className="size-3.5" aria-hidden="true" />
    <span>Filters</span>
    {count > 0 && <span className="inline-flex h-4 min-w-4 items-center justify-center rounded-full bg-primary px-1 text-[0.6875rem] leading-none font-semibold text-primary-foreground tabular-nums">{count}</span>}
  </Button>
)
