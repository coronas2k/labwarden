import { useState, type ReactNode } from "react"
import { usePrefetchQuery } from "@tanstack/react-query"
import { Link } from "react-router"
import NumberFlow from "@number-flow/react"
import { CircleHelp, CircleSlash, Hourglass, Layers, Package, PackageX, PartyPopper, PowerOff, ScanSearch, Store, Unplug } from "lucide-react"
import { toast } from "sonner"
import { DecisionForm, type DecisionVuln } from "@/components/finding"
import { fixView, HostLinks, type InspectorView } from "@/components/fix-inspector"
import { HostGrid } from "@/components/grid"
import { Capped, Chip, Commands, CopyButton, Empty, Exploited, Facts, Failed, GroupPick, Head, heat, Inspector, Nothing, Pick, Rows, Search, Section, Segments, sevText, SideSheet, Views, Workspace } from "@/components/parts"
import { Button } from "@/components/ui/button"
import { Checkbox } from "@/components/ui/checkbox"
import { useFilters, useMedia } from "@/hooks"
import { cn } from "@/lib/utils"
import type { HostRow, ImageRow, PatchBlock, PatchBlockReason, PatchGroupSummary, PatchHostCell, PatchSummary } from "@/lib/api"
import { IMAGE_STATUS, NO_FIX_REASON, useSystem } from "@/lib/model"
import { imagesQuery, patchRunbook, toAdvisory, useChosenPatchFixes, useHosts, useImages, usePatch, usePatchAdvisories, usePatchFiltered, type ChosenPatchFix } from "@/lib/queries"
import { ago, date, num, plural } from "@/lib/format"
import { useStore } from "@/lib/store"
import { useSheet } from "@/lib/useSheet"

const SORTS: Record<string, [label: string, by: (a: ChosenPatchFix, b: ChosenPatchFix) => number]> = {
  urgent: ["Most urgent first", () => 0],
  most: ["Clears the most", (a, b) => b.activeCount - a.activeCount],
  hosts: ["On the most hosts", (a, b) => b.host_ids.length - a.host_ids.length],
  name: ["By name", (a, b) => a.name.localeCompare(b.name)],
}

const totalForHosts = (byHost: Record<number, PatchHostCell>, hosts: HostRow[]) => {
  let n = 0
  for (const h of hosts) n += byHost[h.id]?.count ?? 0
  return n
}

export function PatchPage() {
  usePrefetchQuery(imagesQuery)
  const { hosts } = useHosts()
  const { get } = useFilters({ view: "fix" })
  if (!hosts.length) return <FirstRun />
  return get("view") === "wait" ? <Waiting /> : <Fixing />
}

const NO_FINDINGS: PatchGroupSummary = { active: 0, fixable: 0, waiting: 0, kev: 0, fresh_7d: 0 }

/** The numbers, and the pages they lead to, are those of the picked group. */
function PatchHead({ children, view, summary: all, hosts, group }: { children?: ReactNode; view: "fix" | "wait"; summary: PatchSummary; hosts: HostRow[]; group: string }) {
  const system = useSystem()
  const summary = !group ? all : Object.hasOwn(all.by_group, group) ? all.by_group[group] : NO_FINDINGS
  const to = (path: string, query = "") => {
    const search = [query, group && `group=${encodeURIComponent(group)}`].filter(Boolean).join("&")
    return search ? `${path}?${search}` : path
  }
  const kev = summary.kev
  const quiet = hosts.filter((h) => h.status !== "ok").length
  const ended = hosts.reduce((n, h) => n + (h.eol_targets ?? 0) + Number(h.eol?.state === "eol"), 0)
  const fresh = summary.fresh_7d
  return (
    <Head
      title="Choose what to patch"
      note={<>{plural(summary.active, "open finding")} on {plural(hosts.length, "host")}. {kev > 0 && <><Link className="link text-foreground" to={to("/findings", "kev=true")}>{plural(kev, "vulnerability", "vulnerabilities")}</Link> {kev === 1 ? "is" : "are"} known to be exploited. </>}{fresh > 0 && <><Link className="link text-foreground" to={to("/findings", "new_days=7")}>{plural(fresh, "finding")}</Link> came in this week. </>}{quiet > 0 && <><Link className="link font-medium text-critical" to={to("/hosts", `status=${hosts.some((h) => h.status === "stale") ? "stale" : "failing"}`)}>{plural(quiet, "host")}</Link> {quiet === 1 ? "does" : "do"} not report as expected. </>}{ended > 0 && <><Link className="link text-foreground" to={to("/hosts", "eol=eol")}>{plural(ended, "system")}</Link> {ended === 1 ? "gets" : "get"} no more security updates.</>}</>}
      end={system.data?.scanner.db_built && <span className="text-xs text-muted-foreground max-2xl:hidden">Vulnerability database from {ago(system.data.scanner.db_built)}</span>}
    >
      {children}
      <Views label="Patch views" items={[
        { to: to("/"), label: "Can be fixed now", count: summary.fixable, on: view === "fix" },
        { to: to("/", "view=wait"), label: "No fix to install", count: summary.waiting, on: view === "wait" },
      ]} />
    </Head>
  )
}

function Fixing() {
  const { hosts, hostById } = useHosts()
  const { imageByKey } = useImages()
  const f = useFilters({ sort: "urgent" })
  const [q, sort, only, group] = [f.get("q"), f.get("sort"), f.get("exploited"), f.get("group")]
  const basePatch = usePatch()
  const patch = usePatchFiltered({ q })
  const allFixes = useChosenPatchFixes(basePatch.fixes)
  const fixes = useChosenPatchFixes(patch.fixes)
  const { plan, setPlan, togglePlan, setStay } = useStore()
  const [focus, setFocus] = useState<string>()
  const [side, setSide] = useState<"fix" | "chosen">("fix")
  const [sheet, setSheet] = useState(false)
  const grid = useMedia("(min-width: 1024px)")
  const wide = useMedia("(min-width: 1180px)")

  const cols = group ? hosts.filter((h) => h.group === group) : hosts
  const colIds = new Set(cols.map((h) => h.id))
  const shown = fixes
    .filter((x) => (!only || x.kev > 0) && (!group || x.host_ids.some((id) => colIds.has(id))))
    .sort((SORTS[sort] ?? SORTS.urgent)[1])
  const chosen = plan.flatMap((id) => allFixes.find((x) => x.id === id) ?? [])
  const clearedByHost: Record<number, number> = {}
  let clearedTotal = 0
  // Several image fixes can share a target's findings; two binaries or packages cannot.
  const maybeByTarget = new Map<string, number>()
  const clearedKev: Record<string, number> = {}
  for (const fx of chosen) {
    if (fx.unconfirmed) {
      for (const item of fx.items) {
        const key = `${fx.kind === "binary" || fx.kind === "os" ? fx.id : ""}|${item.target_id}`
        maybeByTarget.set(key, Math.max(maybeByTarget.get(key) ?? 0, item.count))
      }
      continue
    }
    clearedTotal += fx.activeCount
    for (const [hid, cell] of Object.entries(fx.activeByHost)) {
      const id = Number(hid)
      clearedByHost[id] = (clearedByHost[id] ?? 0) + cell.count
    }
    for (const [vid, n] of Object.entries(fx.activeKEVClears)) {
      clearedKev[vid] = (clearedKev[vid] ?? 0) + n
    }
  }
  let maybe = 0
  for (const n of maybeByTarget.values()) maybe += n
  const fix = shown.find((x) => x.id === focus) ?? shown[0]
  const activeTotal = basePatch.summary.active
  const left = Math.max(0, activeTotal - clearedTotal)
  const clear = () => f.clear(["q", "exploited", "group"])

  const show = (id: string) => { setFocus(id); setSide("fix"); if (!wide) setSheet(true) }
  const tick = (id: string) => {
    togglePlan(id)
    if (!plan.includes(id)) setSide("chosen")
    else if (plan.length === 1) setSide("fix")
  }
  const still = Object.entries(basePatch.kev_totals).filter(([vid, total]) => (clearedKev[vid] ?? 0) < total).length

  const panel = (
    <Inspector
      key={side === "chosen" && chosen.length ? "chosen" : fix?.id}
      top={chosen.length > 0 && <div className="shrink-0 px-6 pt-5 pb-1 max-[1179px]:pr-14"><Segments label="Side pane" value={side} onChange={setSide} options={[["fix", "This fix"], ["chosen", `${chosen.length} ticked`]]} /></div>}
      {...(side === "chosen" && chosen.length
        ? chosenView({ fixes: chosen, hostById, imageByKey, left, maybe, total: activeTotal, still, onClear: () => { const before = plan; setPlan([]); setSide("fix"); toast("Selection cleared", { action: { label: "Undo", onClick: () => setPlan(before) } }) } })
        : fix ? fixView({ fix, hostById, imageByKey, chosen: plan.includes(fix.id), onTick: () => tick(fix.id), onStay: (s) => setStay(fix.id, s) }) : { children: <Nothing>No fix to show.</Nothing> })}
    />
  )

  return (
    <Workspace
      label="Selected fix"
      panel={panel}
      head={
        <PatchHead view="fix" summary={patch.summary} hosts={cols} group={group}>
          <Search value={q} onChange={(v) => f.set({ q: v })} label="Package, host or CVE" />
          <Pick label="Sort" value={sort} onChange={(v) => f.set({ sort: v })} idle="urgent" options={Object.entries(SORTS).map(([k, [l]]) => [k, l])} />
          <GroupPick value={group} onChange={(v) => f.set({ group: v })} />
          <Chip on={Boolean(only)} onChange={(on) => f.set({ exploited: on ? "1" : "" })}><Exploited label={null} /> Exploited only</Chip>
        </PatchHead>
      }
    >
      {!patch.summary.fixable ? (
        <Empty icon={<PartyPopper />} title={activeTotal ? "Every available fix is installed" : "Nothing is open"}>{activeTotal ? <>{plural(activeTotal, "finding")} {activeTotal === 1 ? "waits" : "wait"} for a fix. <Link className="link text-foreground" to="/?view=wait">See what they wait for</Link></> : "The last scan of every host found no vulnerability that still counts."}</Empty>
      ) : !shown.length ? <Nothing onReset={clear}>No fix matches.</Nothing> : grid ? (
        <HostGrid
          label="Fixes and the hosts they change"
          heads={["Fix", "Upgrade to"]}
          rows={shown.map((x) => ({ id: x.id, name: x.name, from: x.from, to: x.target, byHost: x.activeByHost, total: totalForHosts(x.activeByHost, cols) }))}
          hosts={cols}
          activeByHost={patch.summary.by_host}
          picked={plan}
          current={wide && side === "fix" ? fix?.id : undefined}
          onPick={tick}
          onShow={show}
          foot={{ clearedByHost, left: chosen.length ? `Left after ${plural(chosen.length, "fix", "fixes")}` : "Left after ticked fixes" }}
        />
      ) : (
        <ul className="pb-24">
          {shown.map((x) => {
            const on = plan.includes(x.id)
            const hostNames = x.host_ids.map((id) => hostById.get(id)?.name).filter(Boolean).join(", ")
            return (
              <li key={x.id} className={cn("flex gap-3 border-b px-6 py-3 transition-colors", on && "bg-cleared-tile/40")}>
                <Checkbox className="mt-0.5" checked={on} onCheckedChange={() => tick(x.id)} aria-label={`Select ${x.name}`} />
                <button type="button" onClick={() => show(x.id)} className="min-w-0 flex-1 text-left">
                  <span className="flex items-center gap-1.5 text-sm font-medium"><span className="truncate">{x.name}</span>{x.kev > 0 && <Exploited />}</span>
                  <span className="block text-muted-foreground [overflow-wrap:anywhere]">{x.from} to <span className="text-foreground">{x.target}</span></span>
                  <span className="block truncate text-muted-foreground">{hostNames}</span>
                </button>
                <span className={cn("flex h-7 min-w-9 shrink-0 items-center justify-center rounded-[0.1875rem] px-2 font-medium", on ? "bg-cleared-tile text-cleared" : x.activeCounts.critical ? heat(x.activeCounts.critical) : "bg-tile")} aria-label={plural(x.activeCount, "finding")}>{num(x.activeCount)}</span>
              </li>
            )
          })}
        </ul>
      )}
      {!wide && chosen.length > 0 && (
        <div className="fixed inset-x-3 bottom-3 z-20 mx-auto flex max-w-lg animate-in items-center justify-between gap-4 rounded bg-primary py-2 pr-2 pl-4 text-primary-foreground shadow-float duration-200 fade-in slide-in-from-bottom-4">
          <span><b className="font-semibold">{chosen.length} selected.</b> <NumberFlow value={left} /> of {num(activeTotal)} left</span>
          <Button variant="secondary" onClick={() => { setSide("chosen"); setSheet(true) }}>Commands</Button>
        </div>
      )}
      <SideSheet open={sheet && !wide} onOpenChange={setSheet} title="Selected fix">{panel}</SideSheet>
    </Workspace>
  )
}

function FirstRun() {
  const addHost = useSheet("add-host")
  return (
    <Workspace bodyClass="grid place-items-center">
      <Empty icon={<Unplug />} title="No host reports yet" action={<div className="flex gap-2"><Button onClick={addHost.show}>Add host</Button><Button asChild variant="outline"><Link to="/settings/registry">Scan a registry image</Link></Button></div>}>
        Install the agent on a machine or Docker host. Its first report shows up here within a few minutes.
      </Empty>
    </Workspace>
  )
}

function chosenView({ fixes, hostById, imageByKey, left, maybe, total, still, onClear }: {
  fixes: ChosenPatchFix[]
  hostById: Map<number, HostRow>
  imageByKey?: Map<string, ImageRow>
  left: number
  maybe: number
  total: number
  still: number
  onClear: () => void
}): InspectorView {
  const book = patchRunbook(fixes, hostById, imageByKey)
  const text = book.map((b) => [`# ${b.host.name}`, ...b.lines].join("\n")).join("\n\n")
  return {
    children: (
      <>
        <p className="text-base font-semibold"><NumberFlow value={left} /> of {num(total)} findings left</p>
        {maybe > 0 && <p className="mt-1 text-xs text-muted-foreground">Plus up to {plural(maybe, "finding")} if the new versions are available and carry the fixes, confirmed at the next scan.</p>}
        <p className="mt-1.5 text-muted-foreground">{still ? `${plural(still, "exploited vulnerability", "exploited vulnerabilities")} still open.` : "No exploited vulnerability stays open."} A finding closes when the next scan of its host no longer sees the old version.</p>
        <div className="mt-4 flex flex-wrap items-center gap-2">
          <CopyButton text={text} label="Copy all commands" />
          <Button variant="outline" onClick={onClear}>Untick all</Button>
        </div>
        <div className="mt-5 space-y-4">
          {book.map((b) => <Commands key={b.host.id} lines={b.lines} note={b.host.notes ? <span className="whitespace-pre-line">{b.host.notes}</span> : undefined} title={<><Link to={`/hosts/${b.host.id}`} className="font-semibold hover:underline">{b.host.name}</Link> <span className="font-normal text-muted-foreground">{b.host.ip}</span></>} />)}
        </div>
      </>
    ),
  }
}

const uncheckedNext = (b: PatchBlock, checksOff: boolean) => {
  if (b.image_status === "pinned") return "This container is pinned to one build by digest and names no tag, so LabWarden has nothing to compare it with. Look up a newer build yourself and change the digest."
  if (checksOff) return "Image checks are off, so LabWarden does not know whether a newer image exists. Set LABWARDEN_IMAGE_CHECK=true on the server to turn them on, or look in the registry yourself."
  if (!b.image_status) return "Containers use this image under several references, and none of them could be compared with a newer one, each for its own reason. The Images page shows the state of each."
  return `LabWarden does not know whether a newer image exists. ${IMAGE_STATUS[b.image_status].help}. The Images page shows the state of each check.`
}

const REASON: Record<PatchBlockReason, { icon: typeof Hourglass; note: string; next: (b: PatchBlock, checksOff: boolean) => string }> = {
  eol: { icon: PowerOff, note: "Its packages get no more fixes. Moving to a supported release is the way out.", next: (b) => `${b.detail} has had no security updates since ${date(b.eol?.eol_from ?? 0, { month: "long", year: "numeric" })}. No package upgrade will close these findings. Rebuild on a supported release, and they go away together.` },
  image: { icon: Layers, note: "The fix exists, but no newer image carries it yet.", next: (b) => b.newer_tag ? `LabWarden scanned the newer image (${b.newer_tag}). It still has these vulnerabilities, or brings others that are at least as bad. They move to “Can be fixed now” when a better image appears.` : "The packages are fixed upstream, but this image has not been rebuilt with them. LabWarden watches its registry and moves it to “Can be fixed now” when a newer image appears." },
  unchecked: { icon: ScanSearch, note: "The packages are fixed upstream, but LabWarden cannot tell whether a newer image has them.", next: uncheckedNext },
  inexact: { icon: CircleHelp, note: "The reference names a release line, not one version, so it may already include the fix.", next: (b) => `“${b.detail}” follows the newest release of that line, so it may already include the fix. Nothing needs an upgrade if it does. Pin an exact version or commit to be sure.` },
  owned: { icon: Package, note: "A system package installed these files, so only its update can fix them.", next: (b) => `These files are part of ${b.name}. Update ${b.name} when the distribution ships a newer one, and the next scan shows whether it carries the fixes. Do not replace the files yourself: that can break ${b.name}, and its next update overwrites them.` },
  unavailable: { icon: PackageX, note: "The distribution has a fix, but the host’s package manager does not offer it.", next: () => "The host’s package lists are recent and do not have the fixed version. It may need a repository or subscription the host does not use, or a version pin may keep it back. It moves to “Can be fixed now” when the host offers it." },
  vendor: { icon: Store, note: "These packages do not come from the distribution, so its data may not fit them.", next: (b) => `${b.origin || "Another publisher"} built this package. The distribution’s data does not say which fixes this build has. Look in the publisher’s changelog or advisories, and take updates from there.` },
  waiting: { icon: Hourglass, note: "The distribution knows about them and has not shipped a fix.", next: () => "There is no fixed version so far. It moves to “Can be fixed now” when the distribution ships one. Until then you can record that you know about it, with an end date so it comes back." },
  wontfix: { icon: CircleSlash, note: "The distribution has not planned a fix for this release.", next: () => "The distribution rated this as minor, postponed it or declined it, so do not expect an update soon. Its advisory says which. If you agree, accept the risk and say why. If not, remove the package or move to a newer release." },
  unknown: { icon: CircleSlash, note: "The database does not say whether a fix exists.", next: () => "The vulnerability database does not say whether a fix exists. Check the advisory before you decide." },
}
const ORDER: PatchBlockReason[] = ["eol", "image", "unchecked", "inexact", "owned", "unavailable", "vendor", "waiting", "wontfix", "unknown"]

function BlockInspector({ block, hostById, deciding, onDeciding }: { block: PatchBlock; hostById: Map<number, HostRow>; deciding: boolean; onDeciding: (v: boolean) => void }) {
  const R = REASON[block.reason]
  const system = useSystem()
  const q = usePatchAdvisories({ id: block.id })
  const rawAdvs = q.data?.advisories ?? []
  const vulns = rawAdvs.map(toAdvisory)
  const blockHosts = block.host_ids.map((id) => hostById.get(id)).filter((h): h is HostRow => Boolean(h))
  const decisionVulns: DecisionVuln[] = rawAdvs.map((a) => ({
    adv: { id: a.id, label: a.label },
    hosts: (a.host_ids ?? block.host_ids).map((id) => hostById.get(id)).filter((h): h is HostRow => Boolean(h)),
    targets: a.targets,
  }))
  return (
    <Inspector
      key={`${block.id}${deciding}`}
      title={<span className="flex items-center gap-2"><R.icon className="size-4 shrink-0 text-muted-foreground" /><span className="min-w-0 [overflow-wrap:anywhere]">{block.name}</span></span>}
      note={NO_FIX_REASON[block.reason]}
      actions={deciding ? undefined : <Button variant={block.reason === "eol" ? "outline" : "default"} onClick={() => onDeciding(true)}>{block.reason === "waiting" ? "Acknowledge or accept" : "Accept the risk"}</Button>}
    >
      {deciding ? (
        <Section title={`Decide on ${plural(q.data ? vulns.length : block.vuln_count, "vulnerability", "vulnerabilities")}`}>
          {q.isPending ? (
            <Rows rows={4} />
          ) : q.error || !q.data ? (
            <Failed what="The vulnerabilities" error={q.error ?? new Error("Could not load")} onRetry={() => void q.refetch()} />
          ) : (
            <DecisionForm vulns={decisionVulns} suggest={block.reason === "waiting" ? "acknowledged" : "ignored"} onDone={() => onDeciding(false)} />
          )}
        </Section>
      ) : (
        <>
          <p className="mt-3">{R.next(block, system.data?.image_check.enabled === false)}</p>
          <Facts className="mt-4" rows={[
            [block.reason === "eol" ? "System" : "Installed", block.detail],
            ...(block.packages.length > 1 || block.packages[0] !== block.name ? [["Packages", block.packages.length > 5 ? `${block.packages.slice(0, 5).join(", ")} and ${block.packages.length - 5} more` : block.packages.join(", ")] as [ReactNode, ReactNode]] : []),
            [blockHosts.length === 1 ? "Host" : "Hosts", <HostLinks key="hosts" hosts={blockHosts} />],
            ["Open", `${plural(block.count, "finding")}: ${sevText(block.counts)}`],
          ]} />
          <Section title={plural(q.data ? vulns.length : block.vuln_count, "vulnerability", "vulnerabilities")}>
            {q.isPending ? (
              <Rows rows={Math.min(block.vuln_count || 3, 5)} />
            ) : q.error || !q.data ? (
              <Failed what="The vulnerabilities" error={q.error ?? new Error("Could not load")} onRetry={() => void q.refetch()} />
            ) : (
              <Capped vulns={vulns} />
            )}
          </Section>
        </>
      )}
    </Inspector>
  )
}

function Waiting() {
  const { hosts, hostById } = useHosts()
  const f = useFilters()
  const [q, reason, group] = [f.get("q"), f.get("reason"), f.get("group")]
  const patch = usePatchFiltered({ q })
  const [focus, setFocus] = useState<string>()
  const [deciding, setDeciding] = useState(false)
  const [sheet, setSheet] = useState(false)
  const grid = useMedia("(min-width: 1024px)")
  const wide = useMedia("(min-width: 1180px)")

  const cols = group ? hosts.filter((h) => h.group === group) : hosts
  const colIds = new Set(cols.map((h) => h.id))
  const blocks = patch.blocks
  const shown = blocks.filter((b) => (!reason || b.reason === reason) && (!group || b.host_ids.some((id) => colIds.has(id))))
  const present = ORDER.filter((r) => blocks.some((b) => b.reason === r))
  const sorted = present.flatMap((r) => shown.filter((b) => b.reason === r))
  const block = sorted.find((b) => b.id === focus) ?? sorted[0]
  const show = (id: string) => { setFocus(id); setDeciding(false); if (!wide) setSheet(true) }

  const panel = block ? <BlockInspector block={block} hostById={hostById} deciding={deciding} onDeciding={setDeciding} /> : <Nothing>Nothing to show.</Nothing>

  return (
    <Workspace
      label="Selected package"
      panel={panel}
      head={
        <PatchHead view="wait" summary={patch.summary} hosts={cols} group={group}>
          <Search value={q} onChange={(v) => f.set({ q: v })} label="Package, host or CVE" />
          <Pick label="Why there is no fix" value={reason || "any"} idle="any" onChange={(v) => f.set({ reason: v === "any" ? "" : v })} options={[["any", "Any reason"], ...present.map((r): [string, string] => [r, NO_FIX_REASON[r]])]} />
          <GroupPick value={group} onChange={(v) => f.set({ group: v })} />
        </PatchHead>
      }
    >
      {!patch.summary.waiting ? <Empty icon={<PartyPopper />} title="Nothing is waiting for a fix">Every open finding has one you can install.</Empty> : !sorted.length ? <Nothing onReset={() => f.clear(["q", "reason", "group"])}>Nothing matches.</Nothing> : present.map((r) => {
        const rows = sorted.filter((b) => b.reason === r)
        if (!rows.length) return null
        const n = rows.reduce((s, b) => s + totalForHosts(b.by_host, cols), 0)
        return (
          <section key={r} aria-label={NO_FIX_REASON[r]} className="border-b pb-3 last:border-0">
            <div className="px-5 pt-5 pb-1"><h2 className="text-sm">{NO_FIX_REASON[r]} <span className="ml-1 font-normal text-muted-foreground">{num(n)}</span></h2><p className="text-muted-foreground">{REASON[r].note}</p></div>
            {grid ? (
              <HostGrid
                label={NO_FIX_REASON[r]}
                heads={[r === "eol" ? "System" : r === "image" || r === "unchecked" ? "Image" : "Package"]}
                rows={rows.map((b) => ({ id: b.id, name: b.name, from: b.detail, byHost: b.by_host, total: totalForHosts(b.by_host, cols) }))}
                hosts={cols}
                activeByHost={patch.summary.by_host}
                current={wide ? block?.id : undefined}
                onShow={show}
              />
            ) : (
              <ul>{rows.map((b) => {
                const hostNames = b.host_ids.map((id) => hostById.get(id)?.name).filter(Boolean).join(", ")
                return <li key={b.id}><button type="button" onClick={() => show(b.id)} className="flex w-full items-start gap-3 border-b px-5 py-3 text-left last:border-0"><span className="min-w-0 flex-1"><span className="flex items-center gap-1.5 text-sm font-medium"><span className="truncate">{b.name}</span>{b.kev > 0 && <Exploited />}</span><span className="block truncate text-muted-foreground">{b.detail}, {hostNames}</span></span><span className={cn("flex h-7 min-w-9 shrink-0 items-center justify-center rounded-[0.3125rem] px-2 font-semibold", b.counts.critical ? heat(b.counts.critical) : "bg-tile")}>{num(b.count)}</span></button></li>
              })}</ul>
            )}
          </section>
        )
      })}
      <SideSheet open={sheet && !wide} onOpenChange={setSheet} title="Selected package">{panel}</SideSheet>
    </Workspace>
  )
}
