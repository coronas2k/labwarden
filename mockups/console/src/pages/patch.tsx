import { useState, type ReactNode } from "react"
import { Link } from "react-router"
import NumberFlow from "@number-flow/react"
import { ArrowDownWideNarrow, Check, CircleSlash, Hourglass, Layers, PartyPopper, Plus, PowerOff, Unplug } from "lucide-react"
import { toast } from "sonner"
import { DecisionForm } from "@/components/finding"
import { HostGrid } from "@/components/grid"
import { advisories, Chip, Commands, CopyButton, Exploited, Facts, FixIcon, Head, heat, Inspector, Nothing, Pick, Search, Section, Segments, sevText, Views, VulnList, Workspace } from "@/components/parts"
import { Button } from "@/components/ui/button"
import { Checkbox } from "@/components/ui/checkbox"
import { Label } from "@/components/ui/label"
import { RadioGroup, RadioGroupItem } from "@/components/ui/radio-group"
import { Sheet, SheetContent, SheetDescription, SheetHeader, SheetTitle } from "@/components/ui/sheet"
import { useFilters, useMedia } from "@/hooks"
import { cn } from "@/lib/utils"
import { DAY, runbook, useChosen, useModel, useSystem, type Block, type Chosen, type Finding, type Stuck, isActive } from "@/lib/model"
import { ago, date, num, plural } from "@/lib/format"
import { useStore } from "@/lib/store"

const SORTS: Record<string, [label: string, by: (a: Chosen, b: Chosen) => number]> = {
  urgent: ["Most urgent first", () => 0],
  most: ["Clears the most", (a, b) => b.clears.length - a.clears.length],
  hosts: ["On the most hosts", (a, b) => b.hosts.length - a.hosts.length],
  name: ["By name", (a, b) => a.name.localeCompare(b.name)],
}
const kevOf = (fs: Finding[]) => new Set(fs.filter((f) => f.adv.kev).map((f) => f.adv.id)).size
const matches = (q: string, x: { name: string; packages: string[]; hosts: { name: string }[]; findings: Finding[] }) => !q || `${x.name} ${x.packages.join(" ")} ${x.hosts.map((h) => h.name).join(" ")} ${x.findings.map((f) => `${f.adv.id} ${f.adv.label} ${f.row.target_name} ${f.image?.name ?? ""}`).join(" ")}`.toLowerCase().includes(q.toLowerCase())

export function PatchPage() {
  const m = useModel()
  const { get } = useFilters({ view: "fix" })
  if (!m.hosts.length) return <FirstRun />
  return get("view") === "wait" ? <Waiting /> : <Fixing />
}

function PatchHead({ children, view }: { children?: ReactNode; view: "fix" | "wait" }) {
  const { active, vulns, hosts, fixes, blocks } = useModel()
  const system = useSystem()
  const kev = vulns.filter((v) => v.adv.kev && v.open > 0).length
  const quiet = hosts.filter((h) => h.status !== "ok").length
  const ended = hosts.reduce((n, h) => n + (h.eol_targets ?? 0) + Number(h.eol?.state === "eol"), 0)
  const fresh = active.filter((f) => Date.now() - f.firstSeen < 7 * DAY).length
  return (
    <Head
      title="Choose what to patch"
      note={<>{plural(active.length, "open finding")} on {plural(hosts.length, "host")}. {kev > 0 && <><Link className="link text-foreground" to="/findings?kev=true">{plural(kev, "vulnerability", "vulnerabilities")}</Link> {kev === 1 ? "is" : "are"} known to be exploited. </>}{fresh > 0 && <><Link className="link text-foreground" to="/findings?new_days=7">{plural(fresh, "finding")}</Link> came in this week. </>}{quiet > 0 && <><Link className="link font-medium text-critical" to={`/hosts?status=${hosts.some((h) => h.status === "stale") ? "stale" : "failing"}`}>{plural(quiet, "host")}</Link> {quiet === 1 ? "does" : "do"} not report as expected. </>}{ended > 0 && <><Link className="link text-foreground" to="/hosts?eol=eol">{plural(ended, "system")}</Link> {ended === 1 ? "gets" : "get"} no more security updates.</>}</>}
      end={system.data?.scanner.db_built && <span className="text-xs text-muted-foreground max-2xl:hidden">Vulnerability database from {ago(system.data.scanner.db_built)}</span>}
    >
      {children}
      <Views label="Patch views" items={[
        { to: "/", label: "Can be fixed now", count: fixes.reduce((n, f) => n + f.findings.length, 0), on: view === "fix" },
        { to: "/?view=wait", label: "No fix to install", count: blocks.reduce((n, b) => n + b.findings.length, 0), on: view === "wait" },
      ]} />
    </Head>
  )
}

function Fixing() {
  const { active, hosts, vulns } = useModel()
  const fixes = useChosen()
  const { plan, setPlan, togglePlan, setStay } = useStore()
  const f = useFilters({ sort: "urgent" })
  const [q, sort, only, group] = [f.get("q"), f.get("sort"), f.get("exploited"), f.get("group")]
  const [focus, setFocus] = useState<string>()
  const [side, setSide] = useState<"fix" | "chosen">("fix")
  const [sheet, setSheet] = useState(false)
  const grid = useMedia("(min-width: 1024px)")
  const wide = useMedia("(min-width: 1180px)")

  const cols = group ? hosts.filter((h) => h.group === group) : hosts
  const shown = fixes.filter((x) => (!only || x.kev > 0) && (!group || x.hosts.some((h) => h.group === group)) && matches(q, x)).sort((SORTS[sort] ?? SORTS.urgent)[1])
  const chosen = plan.flatMap((id) => fixes.find((x) => x.id === id) ?? [])
  const cleared = chosen.filter((x) => !x.unconfirmed).flatMap((x) => x.clears)
  const maybe = chosen.filter((x) => x.unconfirmed).flatMap((x) => x.clears)
  const fix = shown.find((x) => x.id === focus) ?? shown[0]
  const left = active.length - cleared.length
  const inGroup = (x: Finding) => !group || x.host.group === group
  const clear = () => f.clear(["q", "exploited", "group"])

  const show = (id: string) => { setFocus(id); setSide("fix"); if (!wide) setSheet(true) }
  const tick = (id: string) => {
    togglePlan(id)
    if (!plan.includes(id)) setSide("chosen")
    else if (plan.length === 1) setSide("fix")
  }
  const still = vulns.filter((v) => v.adv.kev && v.open > 0 && !v.findings.filter((x) => isActive(x.status)).every((x) => cleared.includes(x))).length

  const panel = (
    <Inspector
      key={side === "chosen" && chosen.length ? "chosen" : fix?.id}
      top={chosen.length > 0 && <div className="shrink-0 border-b px-5 py-3 max-[1179px]:pr-14"><Segments label="Side pane" value={side} onChange={setSide} options={[["fix", "This fix"], ["chosen", `Selected, ${chosen.length}`]]} /></div>}
      {...(side === "chosen" && chosen.length
        ? chosenView({ fixes: chosen, left, maybe: maybe.length, total: active.length, still, onClear: () => { const before = plan; setPlan([]); setSide("fix"); toast("Selection cleared", { action: { label: "Undo", onClick: () => setPlan(before) } }) } })
        : fix ? fixView({ fix, chosen: plan.includes(fix.id), onTick: () => tick(fix.id), onStay: (s) => setStay(fix.id, s) }) : { children: <Nothing>No fix to show.</Nothing> })}
    />
  )

  return (
    <Workspace
      label="Selected fix"
      panel={panel}
      head={
        <PatchHead view="fix">
          <Search value={q} onChange={(v) => f.set({ q: v })} label="Package, host or CVE" />
          <Pick label="Sort" value={sort} onChange={(v) => f.set({ sort: v })} idle="urgent" icon={<ArrowDownWideNarrow className="size-3.5 text-muted-foreground" />} options={Object.entries(SORTS).map(([k, [l]]) => [k, l])} />
          <GroupPick value={group} onChange={(v) => f.set({ group: v })} />
          <Chip on={Boolean(only)} onChange={(on) => f.set({ exploited: on ? "1" : "" })}><Exploited label={null} /> Exploited only</Chip>
          {grid && <Key />}
        </PatchHead>
      }
    >
      {!fixes.length ? (
        <Empty icon={<PartyPopper />} title={active.length ? "Every available fix is installed" : "Nothing is open"}>{active.length ? <>{plural(active.length, "finding")} {active.length === 1 ? "waits" : "wait"} for a fix. <Link className="link text-foreground" to="/?view=wait">See what they wait for</Link></> : "The last scan of every host found no vulnerability that still counts."}</Empty>
      ) : !shown.length ? <Nothing onReset={clear}>No fix matches.</Nothing> : grid ? (
        <HostGrid
          label="Fixes and the hosts they change"
          heads={["Fix", "Upgrade to"]}
          rows={shown.map((x) => ({ id: x.id, name: x.name, icon: <FixIcon kind={x.kind} />, from: x.from, to: x.target, findings: x.clears.filter(inGroup) }))}
          hosts={cols}
          active={active.filter(inGroup)}
          picked={plan}
          current={wide && side === "fix" ? fix?.id : undefined}
          onPick={tick}
          onShow={show}
          foot={{ cleared: cleared.filter(inGroup), left: chosen.length ? `Left after ${plural(chosen.length, "fix", "fixes")}` : "Left after selected fixes" }}
        />
      ) : (
        <ul className="pb-24">
          {shown.map((x) => {
            const on = plan.includes(x.id)
            return (
              <li key={x.id} className={cn("flex gap-3 border-b px-5 py-3 transition-colors", on && "bg-cleared-tile/40")}>
                <Checkbox className="mt-0.5" checked={on} onCheckedChange={() => tick(x.id)} aria-label={`Select ${x.name}`} />
                <button type="button" onClick={() => show(x.id)} className="min-w-0 flex-1 text-left">
                  <span className="flex items-center gap-1.5 text-sm font-medium"><span className="truncate">{x.name}</span>{x.kev > 0 && <Exploited />}</span>
                  <span className="block text-muted-foreground [overflow-wrap:anywhere]">{x.from} to <span className="text-foreground">{x.target}</span></span>
                  <span className="block truncate text-muted-foreground">{x.hosts.map((h) => h.name).join(", ")}</span>
                </button>
                <span className={cn("flex h-7 min-w-9 shrink-0 items-center justify-center rounded-[0.3125rem] px-2 font-semibold", on ? "bg-cleared-tile text-cleared" : x.counts.critical ? heat(x.counts.critical) : "bg-tile")} aria-label={plural(x.clears.length, "finding")}>{on ? <Check className="size-4" /> : num(x.clears.length)}</span>
              </li>
            )
          })}
        </ul>
      )}
      {!wide && chosen.length > 0 && (
        <div className="fixed inset-x-3 bottom-3 z-20 mx-auto flex max-w-lg animate-in items-center justify-between gap-4 rounded-xl bg-primary py-2 pr-2 pl-4 text-primary-foreground shadow-float duration-200 fade-in slide-in-from-bottom-4">
          <span><b className="font-semibold">{chosen.length} selected.</b> <NumberFlow value={left} /> of {num(active.length)} left</span>
          <Button variant="secondary" onClick={() => { setSide("chosen"); setSheet(true) }}>Commands</Button>
        </div>
      )}
      <SideSheet open={sheet && !wide} onOpenChange={setSheet} title="Selected fix">{panel}</SideSheet>
    </Workspace>
  )
}

export const SideSheet = ({ open, onOpenChange, title, children }: { open: boolean; onOpenChange: (open: boolean) => void; title: string; children: ReactNode }) => (
  <Sheet open={open} onOpenChange={onOpenChange}>
    <SheetContent className="gap-0 overflow-hidden data-[side=right]:w-full data-[side=right]:sm:max-w-md">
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

function FirstRun() {
  const setAddHost = useStore((s) => s.setAddHost)
  return (
    <Workspace bodyClass="grid place-items-center">
      <Empty icon={<Unplug />} title="No host reports yet" action={<div className="flex gap-2"><Button onClick={() => setAddHost(true)}><Plus /> Add host</Button><Button asChild variant="outline"><Link to="/settings/registry">Scan a registry image</Link></Button></div>}>
        Install the agent on a machine or Docker host. Its first report shows up here within a few minutes.
      </Empty>
    </Workspace>
  )
}

const Key = () => (
  <div className="ml-auto flex items-center gap-4 text-xs text-muted-foreground max-xl:hidden">
    <span className="flex items-center gap-1.5">
      Critical on a host
      <span className="flex gap-px">{([["1", heat(1)], ["2", heat(2)], ["4+", heat(4)]] as const).map(([n, c]) => <span key={n} className={cn("grid h-4 min-w-5 place-items-center px-1 text-[0.6875rem] font-semibold first:rounded-l-[0.25rem] last:rounded-r-[0.25rem]", c)}>{n}</span>)}</span>
    </span>
    <span className="flex items-center gap-1.5"><Exploited label={null} /> Exploited</span>
  </div>
)

type View = { title?: ReactNode; note?: ReactNode; children: ReactNode; actions?: ReactNode }

export function fixView({ fix: f, chosen, onTick, onStay, more }: { fix: Chosen; chosen: boolean; onTick: () => void; onStay: (stay: boolean) => void; more?: ReactNode }): View {
  const book = runbook([f])
  const same = book.every((b) => b.lines.join("\n") === book[0].lines.join("\n"))
  const vulns = advisories(f.clears)
  const lines = same ? book[0].lines : book.flatMap((b) => [`# ${b.host.name}`, ...b.lines])
  return {
    title: <span className="flex items-center gap-2"><FixIcon kind={f.kind} className="size-4" /><span className="min-w-0 [overflow-wrap:anywhere]">{f.name}</span></span>,
    note: f.packages.length > 1 ? `${plural(f.packages.length, "package")}: ${f.packages.slice(0, 4).join(", ")}${f.packages.length > 4 ? ` and ${f.packages.length - 4} more` : ""}` : undefined,
    children: (
      <>
        <Facts className="mt-3" rows={[
          ["Installed", f.from],
          ...(f.stay ? [] : [["Upgrade to", <span className="font-medium">{f.to}</span>] as [ReactNode, ReactNode]]),
          [f.hosts.length === 1 ? "Host" : "Hosts", <HostLinks hosts={f.hosts} />],
          [f.unconfirmed ? "May clear" : "Clears", <>{plural(f.clears.length, "finding")}: {sevText(countOf(f.clears))}{f.unconfirmed && <span className="block text-xs text-muted-foreground">Unconfirmed until the new image is scanned</span>}</>],
        ]} />
        {f.stay && (
          <Section title="Upgrade to">
            <RadioGroup value={f.staying ? "stay" : "full"} onValueChange={(v) => onStay(v === "stay")} aria-label="Upgrade to" className="gap-0 divide-y overflow-hidden rounded-lg shadow-pane">
              {([["full", f.to, `Clears all ${f.findings.length}. A new major version, so test it first.`], ["stay", f.stay, `Clears ${f.stayFindings.length} of ${f.findings.length} and keeps the major version.`]] as const).map(([v, version, text]) => (
                <Label key={v} className="flex items-start gap-3 px-3 py-2.5 leading-5 font-normal transition-colors hover:bg-hover has-data-checked:bg-chosen">
                  <RadioGroupItem value={v} className="mt-0.5" /><span><span className="block font-medium">{version}</span><span className="text-muted-foreground">{text}</span></span>
                </Label>
              ))}
            </RadioGroup>
          </Section>
        )}
        <div className="mt-5"><Commands lines={lines} title={book.length === 1 ? book[0].host.name : same ? `Each of ${book.length} hosts` : `${book.length} hosts`} /></div>
        <Section title={plural(vulns.length, "vulnerability", "vulnerabilities")}><Capped vulns={vulns} /></Section>
        {more}
      </>
    ),
    actions: (
      <>
        <Button variant={chosen ? "outline" : "default"} onClick={onTick}>{chosen ? "Remove from selection" : <><Check /> Select this fix</>}</Button>
        <CopyButton text={lines.join("\n")} label="Copy commands" variant="outline" />
      </>
    ),
  }
}
function HostLinks({ hosts }: { hosts: { id: number; name: string }[] }) {
  const [all, setAll] = useState(false)
  const cut = !all && hosts.length > 8
  return <span className="flex flex-wrap gap-x-2.5">{(cut ? hosts.slice(0, 6) : hosts).map((h) => <Link key={h.id} className="link" to={`/hosts/${h.id}`}>{h.name}</Link>)}{cut && <button type="button" className="text-muted-foreground hover:text-foreground" onClick={() => setAll(true)}>and {hosts.length - 6} more</button>}</span>
}
const countOf = (fs: Finding[]) => { const c = { critical: 0, high: 0, medium: 0, low: 0, negligible: 0, unknown: 0 }; for (const f of fs) c[f.adv.severity]++; return c }

/** Long lists open on demand. */
export function Capped({ vulns, at = 12 }: { vulns: ReturnType<typeof advisories>; at?: number }) {
  const [all, setAll] = useState(false)
  return <><VulnList vulns={all ? vulns : vulns.slice(0, at)} />{!all && vulns.length > at && <Button variant="outline" size="sm" className="mt-2" onClick={() => setAll(true)}>Show {vulns.length - at} more</Button>}</>
}

function chosenView({ fixes, left, maybe, total, still, onClear }: { fixes: Chosen[]; left: number; maybe: number; total: number; still: number; onClear: () => void }): View {
  const book = runbook(fixes)
  const text = book.map((b) => [`# ${b.host.name}`, ...b.lines].join("\n")).join("\n\n")
  return {
    children: (
      <>
        <p className="text-[1.75rem] leading-8 font-semibold tracking-[-0.03em]"><NumberFlow value={left} /> <span className="text-base font-medium tracking-normal text-muted-foreground">of {num(total)} findings left</span></p>
        <div className="mt-3 h-1.5 overflow-hidden rounded-full bg-tile" role="img" aria-label={`${total - left} of ${total} cleared`}><div className="h-full rounded-full bg-cleared transition-[width] duration-500 ease-out" style={{ width: `${((total - left) / total) * 100}%` }} /></div>
        {maybe > 0 && <p className="mt-2 text-xs text-muted-foreground">Plus up to {plural(maybe, "finding")} in updated images, confirmed at the next scan.</p>}
        <p className="mt-3 text-muted-foreground">{still ? <span className="inline-flex items-center gap-1.5 font-medium text-foreground"><Exploited label={null} /> {plural(still, "exploited vulnerability", "exploited vulnerabilities")} still open.</span> : "No exploited vulnerability stays open."} Findings close at the next scan of each host.</p>
        <Section title={`Commands for ${plural(book.length, "host")}`}>
          <div className="gap-x-3 @2xl:columns-2">
            {book.map((b) => <div key={b.host.id} className="break-inside-avoid pb-3"><Commands lines={b.lines} note={b.host.notes || undefined} title={<><Link to={`/hosts/${b.host.id}`} className="font-semibold hover:underline">{b.host.name}</Link> <span className="text-code-muted">{b.host.ip}</span></>} /></div>)}
          </div>
        </Section>
      </>
    ),
    actions: <><CopyButton text={text} label="Copy all commands" /><Button variant="outline" onClick={onClear}>Clear selection</Button></>,
  }
}

const REASON: Record<Stuck, { label: string; icon: typeof Hourglass; note: string; next: (b: Block) => string }> = {
  eol: { label: "System no longer supported", icon: PowerOff, note: "Its packages get no more fixes. Moving to a supported release is the way out.", next: (b) => `${b.detail} has had no security updates since ${date(b.eol?.eol_from ?? 0, { month: "long", year: "numeric" })}. No package upgrade will close these findings. Rebuild on a supported release, and they go away together.` },
  image: { label: "Waiting for a newer image", icon: Layers, note: "The fix exists, but no newer image carries it yet.", next: () => "The packages are fixed upstream, but this image has not been rebuilt with them. LabWarden watches its registry and moves it to “Can be fixed now” when a newer image appears." },
  waiting: { label: "No fix released yet", icon: Hourglass, note: "The distribution knows about them and has not shipped a fix.", next: () => "There is no fixed version so far. It moves to “Can be fixed now” when the distribution ships one. Until then you can record that you know about it, with an end date so it comes back." },
  wontfix: { label: "Will not be fixed", icon: CircleSlash, note: "The distribution decided against a fix, usually because the risk is small.", next: () => "The distribution does not plan a fix for this release. If you agree with that, accept the risk and say why. If not, remove the package or move to a newer release." },
  unknown: { label: "No information", icon: CircleSlash, note: "The database does not say whether a fix exists.", next: () => "The vulnerability database does not say whether a fix exists. Check the advisory before you decide." },
}
const ORDER: Stuck[] = ["eol", "image", "waiting", "wontfix", "unknown"]

function Waiting() {
  const { blocks, hosts, active, vulnById } = useModel()
  const f = useFilters()
  const [q, reason, group] = [f.get("q"), f.get("reason"), f.get("group")]
  const [focus, setFocus] = useState<string>()
  const [deciding, setDeciding] = useState(false)
  const [sheet, setSheet] = useState(false)
  const grid = useMedia("(min-width: 1024px)")
  const wide = useMedia("(min-width: 1180px)")
  const inGroup = (x: Finding) => !group || x.host.group === group
  const shown = blocks.filter((b) => (!reason || b.reason === reason) && (!group || b.hosts.some((h) => h.group === group)) && matches(q, b))
  const present = ORDER.filter((r) => blocks.some((b) => b.reason === r))
  const sorted = present.flatMap((r) => shown.filter((b) => b.reason === r))
  const block = sorted.find((b) => b.id === focus) ?? sorted[0]
  const show = (id: string) => { setFocus(id); setDeciding(false); if (!wide) setSheet(true) }

  const panel = block ? (() => {
    const R = REASON[block.reason]
    const vulns = advisories(block.findings)
    return (
      <Inspector
        key={`${block.id}${deciding}`}
        title={<span className="flex items-center gap-2"><R.icon className="size-4 shrink-0 text-muted-foreground" /><span className="min-w-0 [overflow-wrap:anywhere]">{block.name}</span></span>}
        note={R.label}
        actions={deciding ? undefined : <Button variant={block.reason === "eol" ? "outline" : "default"} onClick={() => setDeciding(true)}>{block.reason === "waiting" ? "Acknowledge or accept" : "Accept the risk"}</Button>}
      >
        {deciding ? <Section title={`Decide on ${plural(vulns.length, "vulnerability", "vulnerabilities")}`}><DecisionForm vulns={vulns.flatMap((v) => vulnById.get(v.id) ?? [])} suggest={block.reason === "waiting" ? "acknowledged" : "ignored"} onDone={() => setDeciding(false)} /></Section> : (
          <>
            <p className="mt-3">{R.next(block)}</p>
            <Facts className="mt-4" rows={[
              [block.reason === "eol" ? "System" : "Installed", block.detail],
              ...(block.packages.length > 1 || block.packages[0] !== block.name ? [["Packages", block.packages.length > 5 ? `${block.packages.slice(0, 5).join(", ")} and ${block.packages.length - 5} more` : block.packages.join(", ")] as [ReactNode, ReactNode]] : []),
              [block.hosts.length === 1 ? "Host" : "Hosts", <HostLinks hosts={block.hosts} />],
              ["Open", `${plural(block.findings.length, "finding")}: ${sevText(block.counts)}`],
            ]} />
            <Section title={plural(vulns.length, "vulnerability", "vulnerabilities")}><Capped vulns={vulns} /></Section>
          </>
        )}
      </Inspector>
    )
  })() : <Nothing>Nothing to show.</Nothing>

  return (
    <Workspace
      label="Selected package"
      panel={panel}
      head={
        <PatchHead view="wait">
          <Search value={q} onChange={(v) => f.set({ q: v })} label="Package, host or CVE" />
          <Pick label="Why there is no fix" value={reason || "any"} idle="any" onChange={(v) => f.set({ reason: v === "any" ? "" : v })} options={[["any", "Any reason"], ...present.map((r): [string, string] => [r, REASON[r].label])]} />
          <GroupPick value={group} onChange={(v) => f.set({ group: v })} />
          {grid && <Key />}
        </PatchHead>
      }
    >
      {!blocks.length ? <Empty icon={<PartyPopper />} title="Nothing is waiting for a fix">Every open finding has one you can install.</Empty> : !sorted.length ? <Nothing onReset={() => f.clear(["q", "reason", "group"])}>Nothing matches.</Nothing> : present.map((r) => {
        const rows = sorted.filter((b) => b.reason === r)
        if (!rows.length) return null
        const n = rows.reduce((s, b) => s + b.findings.filter(inGroup).length, 0)
        return (
          <section key={r} aria-label={REASON[r].label} className="border-b pb-3 last:border-0">
            <div className="px-5 pt-5 pb-1"><h2 className="text-sm">{REASON[r].label} <span className="ml-1 font-normal text-muted-foreground">{num(n)}</span></h2><p className="text-muted-foreground">{REASON[r].note}</p></div>
            {grid ? (
              <HostGrid label={REASON[r].label} heads={[r === "eol" ? "System" : r === "image" ? "Image" : "Package"]} rows={rows.map((b) => ({ id: b.id, name: b.name, from: b.detail, findings: b.findings.filter(inGroup) }))} hosts={group ? hosts.filter((h) => h.group === group) : hosts} active={active} current={wide ? block?.id : undefined} onShow={show} />
            ) : (
              <ul>{rows.map((b) => <li key={b.id}><button type="button" onClick={() => show(b.id)} className="flex w-full items-start gap-3 border-b px-5 py-3 text-left last:border-0"><span className="min-w-0 flex-1"><span className="flex items-center gap-1.5 text-sm font-medium"><span className="truncate">{b.name}</span>{kevOf(b.findings) > 0 && <Exploited />}</span><span className="block truncate text-muted-foreground">{b.detail}, {b.hosts.map((h) => h.name).join(", ")}</span></span><span className={cn("flex h-7 min-w-9 shrink-0 items-center justify-center rounded-[0.3125rem] px-2 font-semibold", b.counts.critical ? heat(b.counts.critical) : "bg-tile")}>{num(b.findings.length)}</span></button></li>)}</ul>
            )}
          </section>
        )
      })}
      <SideSheet open={sheet && !wide} onOpenChange={setSheet} title="Selected package">{panel}</SideSheet>
    </Workspace>
  )
}
