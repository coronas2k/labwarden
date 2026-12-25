import { useSheet } from "@/lib/useSheet"
import { useState, type ReactNode } from "react"
import { Link, useNavigate, useParams, useSearchParams } from "react-router"
import { usePrefetchQuery, useQuery, type UseQueryResult } from "@tanstack/react-query"
import { CheckCheck, Download, KeyRound, Pencil, ScanLine, ScrollText, Trash2 } from "lucide-react"
import { Commands, Empty, Exploited, Facts, Failed, HEALTH, Head, Health, Inspector, KIND, Nothing, Notice, PageSkeleton, Paged, Rows, Section, SevCells, SevHeads, SevTag, Views, When, Workspace, sevText } from "@/components/parts"
import { EventList, ScanSheet, ScanTable } from "@/components/records"
import { AlertDialog, AlertDialogAction, AlertDialogCancel, AlertDialogContent, AlertDialogDescription, AlertDialogFooter, AlertDialogHeader, AlertDialogTitle, AlertDialogTrigger } from "@/components/ui/alert-dialog"
import { Button } from "@/components/ui/button"
import { Checkbox } from "@/components/ui/checkbox"
import { Input } from "@/components/ui/input"
import { Label } from "@/components/ui/label"
import { Textarea } from "@/components/ui/textarea"
import { useAction, useFilters, useMedia, usePaged } from "@/hooks"
import { api, ApiError, type EventRow, type HostRow, type ImageRow, type PatchBlockReason, type PatchWaitingVuln, type ScanRow } from "@/lib/api"
import { agentOutdated, distroName, imageKey, imageMajor, imageNewest, useSystem } from "@/lib/model"
import { hostDetailQuery, hostImagesQuery, imagesQuery, patchQuery, patchRunbook, useChosenPatchFixes, useHosts, useImages, usePatch, type ChosenPatchFix } from "@/lib/queries"
import { ago, date, plural, span } from "@/lib/format"
import { useStore } from "@/lib/store"
import { EolText } from "@/pages/hosts"
import { IMAGE_STATUS } from "@/pages/images"

const hostCounts = (h: HostRow) => ({ critical: h.critical, high: h.high, medium: h.medium, low: h.low, negligible: h.negligible, unknown: h.unknown })

export function HostPage() {
  const { id } = useParams()
  const idNumber = id && /^\d+$/.test(id) ? Number(id) : 0
  usePrefetchQuery(imagesQuery)
  // A host opened by name has no number yet: 0 is the whole fleet, which the shell loads anyway.
  usePrefetchQuery(patchQuery({ hostId: idNumber }))
  const { hosts, hostById } = useHosts()
  const { images, imageByKey } = useImages()
  const f = useFilters({ tab: "fixes" })
  const wide = useMedia("(min-width: 1180px)")
  const listed = hosts.find((x) => String(x.id) === id) ?? hosts.find((x) => x.name === id)
  const numericId = listed ? 0 : idNumber
  const fallback = useQuery({ ...hostDetailQuery(numericId), enabled: numericId > 0 })
  if (!listed && numericId > 0) {
    if (fallback.isPending) return <PageSkeleton />
    if (fallback.error && !(fallback.error instanceof ApiError && fallback.error.status === 404)) {
      return <Workspace bodyClass="grid place-items-center"><Failed what="This host" error={fallback.error} onRetry={() => void fallback.refetch()} /></Workspace>
    }
  }
  const h = listed ?? fallback.data?.host
  if (!h) return <Workspace bodyClass="grid place-items-center"><Nothing>There is no such host. It may have been removed. <Link className="link text-foreground" to="/hosts">See all hosts</Link></Nothing></Workspace>
  const effectiveHostById = hostById.has(h.id) ? hostById : new Map(hostById).set(h.id, h)

  return <HostView host={h} hostById={effectiveHostById} images={images} imageByKey={imageByKey} f={f} wide={wide} />
}

function HostView({ host: h, hostById, images, imageByKey, f, wide }: {
  host: HostRow
  hostById: Map<number, HostRow>
  images: ImageRow[]
  imageByKey: Map<string, ImageRow>
  f: ReturnType<typeof useFilters>
  wide: boolean
}) {
  const patch = usePatch({ hostId: h.id })
  const fixes = useChosenPatchFixes(patch.fixes)
  const hostImages = useQuery(hostImagesQuery(h.id))
  const mine = hostImages.data ?? images.filter((i) => i.hosts.some((x) => x.id === h.id))
  const rawTab = f.get("tab")
  const tab = rawTab === "findings" ? "fixes" : rawTab
  const side = <Side key={h.id} host={h} fixes={fixes} hostById={hostById} imageByKey={imageByKey} />
  const to = (t: string) => `/hosts/${h.id}${t === "fixes" ? "" : `?tab=${t}`}`
  const totalOpen = patch.summary.by_host[h.id] ?? h.total
  const fixable = patch.summary.fixable_by_host[h.id] ?? 0
  const waiting = patch.summary.waiting_by_host[h.id] ?? 0

  return (
    <Workspace
      label={`About ${h.name}`}
      panel={side}
      head={
        <Head
          back={<Link to="/hosts" className="link mb-1 inline-block text-xs text-muted-foreground hover:text-foreground">All hosts</Link>}
          title={h.name}
          note={<span className="flex flex-wrap items-center gap-x-4"><Health health={h.status}>{h.status === "ok" ? `Reported ${ago(h.last_seen)}` : `${HEALTH[h.status]}, last report ${ago(h.last_seen)}`}</Health><span>{totalOpen ? `${plural(totalOpen, "open finding")}: ${sevText(hostCounts(h))}` : "No open findings"}</span></span>}
          end={totalOpen > 0 && <Button asChild variant="outline"><Link to={`/findings?host_id=${h.id}`}>See all findings</Link></Button>}
        >
          <Views label="About this host" items={[
            { to: to("fixes"), label: "Fixes", count: fixable, on: tab === "fixes" },
            { to: to("waiting"), label: "No fix to install", count: waiting, on: tab === "waiting" },
            ...(h.kind === "docker" || mine.length ? [{ to: to("images"), label: "Containers", count: mine.reduce((n, i) => n + (i.hosts.find((x) => x.id === h.id)?.containers.length ?? 0), 0), on: tab === "images" }] : []),
            { to: to("targets"), label: "Package lists", count: h.targets, on: tab === "targets" },
            { to: to("scans"), label: "Scans", on: tab === "scans" },
            { to: to("logs"), label: "Log", on: tab === "logs" },
          ]} />
        </Head>
      }
    >
      {tab === "waiting" ? <WaitingHere host={h} rows={patch.waiting_vulns ?? []} /> : tab === "images" ? <Images host={h} query={hostImages} /> : tab === "targets" ? <Targets host={h} /> : tab === "scans" ? <Scans host={h} /> : tab === "logs" ? <Logs host={h} /> : <Fixes host={h} fixes={fixes} />}
      {!wide && <div className="mt-6 border-t">{side}</div>}
    </Workspace>
  )
}

function Fixes({ host: h, fixes }: { host: HostRow; fixes: ChosenPatchFix[] }) {
  const { plan, setPlan, togglePlan } = useStore()
  const ids = fixes.map((x) => x.id)
  if (!fixes.length) return <Empty icon={<CheckCheck />} title="Nothing to install here">Every fix that exists for {h.name} is in place.</Empty>
  return (
    <>
      <div className="max-lg:overflow-x-auto">
        <table className="tbl min-w-[40rem]">
          <thead><tr><th className="w-12"><Checkbox aria-label="Select every fix" checked={ids.every((x) => plan.includes(x)) ? true : ids.some((x) => plan.includes(x)) ? "indeterminate" : false} onCheckedChange={(c) => setPlan(c === true ? [...new Set([...plan, ...ids])] : plan.filter((p) => !ids.includes(p)))} /></th><th>Fix</th><th>Installed</th><th>Upgrade to</th><SevHeads /></tr></thead>
          <tbody>{fixes.map((x) => {
            const cell = x.activeByHost[h.id]
            const counts = cell?.counts ?? { critical: 0, high: 0, medium: 0, low: 0, negligible: 0, unknown: 0 }
            return (
              <tr key={x.id}>
                <td><Checkbox checked={plan.includes(x.id)} onCheckedChange={() => togglePlan(x.id)} aria-label={`Select ${x.name}`} /></td>
                <td className="font-medium"><span className="flex items-center gap-1.5"><Link to={`/?q=${encodeURIComponent(x.name)}`} className="hover:underline">{x.name}</Link>{cell?.kev && <Exploited />}</span></td>
                <td className="text-muted-foreground [overflow-wrap:anywhere]">{x.from}</td><td className="[overflow-wrap:anywhere]">{x.target}</td><SevCells c={counts} />
              </tr>
            )
          })}</tbody>
        </table>
      </div>
      {ids.some((x) => plan.includes(x)) && <p className="px-5 pt-3 text-muted-foreground">A selected fix applies to every host that needs it. <Link to="/" className="link text-foreground">Go to Patch</Link></p>}
    </>
  )
}

const WHY: Record<PatchBlockReason, string> = { eol: "System no longer supported", image: "Waiting for a newer image", waiting: "No fix released yet", wontfix: "Will not be fixed", unknown: "No information" }
function WaitingHere({ host: h, rows }: { host: HostRow; rows: PatchWaitingVuln[] }) {
  const [all, setAll] = useState(false)
  if (!rows.length) return <Empty icon={<CheckCheck />} title="Nothing is waiting">Every open finding on {h.name} has a fix you can install.</Empty>
  return (
    <>
      <table className="tbl max-md:[&_.wide]:hidden">
        <thead><tr><th>Vulnerability</th><th className="wide">Package</th><th>Severity</th><th className="wide">Why</th></tr></thead>
        <tbody>{(all ? rows : rows.slice(0, 100)).map((x) => (
          <tr key={x.id + x.reason}>
            <td className="py-2!"><Link to={`/findings/${encodeURIComponent(x.id)}`} className="line-clamp-2 font-medium [overflow-wrap:anywhere] hover:underline">{x.title}{x.kev && <Exploited className="ml-1.5" />}</Link><span className="block text-xs text-muted-foreground">{x.label}</span></td>
            <td className="wide text-muted-foreground" title={x.packages.join(", ")}>{x.packages[0]}{x.packages.length > 1 && ` +${x.packages.length - 1}`}</td>
            <td><SevTag s={x.severity} /></td>
            <td className="wide text-muted-foreground">{WHY[x.reason]}</td>
          </tr>
        ))}</tbody>
      </table>
      {!all && rows.length > 100 && <div className="p-5"><Button variant="outline" onClick={() => setAll(true)}>Show {rows.length - 100} more</Button></div>}
    </>
  )
}

function Images({ host: h, query: q }: { host: HostRow; query: UseQueryResult<ImageRow[]> }) {
  if (q.isPending) return <Rows rows={4} />
  if (!q.data) return <Failed what="The containers" error={q.error!} onRetry={() => void q.refetch()} />
  const rows = q.data.flatMap((i) => { const on = i.hosts.find((x) => x.id === h.id); return on ? [{ i, on }] : [] })
  if (!rows.length) return <Empty icon={<ScanLine />} title="No running containers">The agent lists running containers at the end of each run.</Empty>
  return (
    <div className="max-lg:overflow-x-auto"><table className="tbl min-w-[44rem]">
      <thead><tr><th>Container</th><th>Image</th><th>State</th><th>Newest</th><SevHeads /></tr></thead>
      <tbody>{rows.map(({ i, on }) => (
        <tr key={imageKey(i)}>
          <td className="font-medium [overflow-wrap:anywhere]">{on.containers.join(", ")}{i.kev > 0 && <Exploited className="ml-1.5" />}</td>
          <td><Link to={`/images?q=${encodeURIComponent(i.name)}`} className="hover:underline">{i.name}</Link><span className="block text-xs text-muted-foreground">{i.tag || "no tag"}</span></td>
          <td title={IMAGE_STATUS[i.status].help}>{IMAGE_STATUS[i.status].label}</td>
          <td className="text-muted-foreground">{imageNewest(i) || (i.drift ? "newer build" : "")}{imageMajor(i) && <span className="block text-xs">{imageMajor(i)} is a new major</span>}</td>
          {on.target_id ? <SevCells c={{ critical: i.critical, high: i.high, medium: i.medium, low: i.low, negligible: i.negligible, unknown: i.unknown }} /> : <td colSpan={4} className="n text-muted-foreground">Not scanned yet</td>}
        </tr>
      ))}</tbody>
    </table></div>
  )
}

function Targets({ host: h }: { host: HostRow }) {
  const q = useQuery(hostDetailQuery(h.id))
  if (q.isPending) return <Rows rows={4} />
  if (!q.data) return <Failed what="The package lists" error={q.error!} onRetry={() => void q.refetch()} />
  const rows = [...q.data.targets].sort((a, b) => Number(Boolean(a.retired_at)) - Number(Boolean(b.retired_at)) || b.total - a.total)
  const ended = rows.filter((t) => !t.retired_at && t.eol?.state === "eol")
  return (
    <>
      {ended.length > 0 && <div className="p-5 pb-2"><Notice title={ended.length === 1 ? `${ended[0].name === "/" ? h.name : ended[0].name} runs a system without security updates` : `${ended.length} systems here get no security updates`}>{ended.map((t) => <p key={t.id}>{distroName(t.eol!.product)} {t.eol!.cycle}{t.eol!.eol_from && `, ended ${date(t.eol!.eol_from)}`}. Rebuild on a supported release.</p>)}</Notice></div>}
      <div className="max-lg:overflow-x-auto"><table className="tbl min-w-[46rem]">
        <thead><tr><th>What was scanned</th><th>System</th><th>Updates until</th><SevHeads /><th>Last scan</th><th><span className="sr-only">Download</span></th></tr></thead>
        <tbody>{rows.map((t) => (
          <tr key={t.id} className={t.retired_at ? "text-muted-foreground" : undefined}>
            <td className="font-medium [overflow-wrap:anywhere]">{t.retired_at ? t.name : <Link to={`/findings?target_id=${t.id}`} className="hover:underline">{t.name === "/" ? "The whole system" : t.name}</Link>}<span className="block text-xs font-normal text-muted-foreground">{t.type}, first seen <When t={t.first_seen} /></span>{t.retired_at && <span className="block text-xs font-normal">No longer running since {date(t.retired_at)}</span>}</td>
            <td>{t.distro || "Not known"}</td><td><EolText eol={t.eol} /></td>
            {t.retired_at ? <td colSpan={4} className="n">Not counted</td> : <SevCells c={{ critical: t.critical, high: t.high, medium: t.medium, low: t.low, negligible: t.negligible, unknown: t.unknown }} />}
            <td className="whitespace-nowrap text-muted-foreground"><When t={t.last_scanned} /></td>
            <td className="n">{t.has_sbom && <Button asChild variant="outline" size="sm"><a href={`/api/v1/targets/${t.id}/sbom`} download aria-label={`Download the package list of ${t.name}`}><Download /> SBOM</a></Button>}</td>
          </tr>
        ))}</tbody>
      </table></div>
    </>
  )
}

function Scans({ host: h }: { host: HostRow }) {
  const f = useFilters()
  const [sp] = useSearchParams()
  const diff = useSheet("diff", ["scan"])
  const [open, setOpen] = useState<ScanRow | null>(null)
  const scanId = diff.open ? Number(sp.get("scan")) || null : null
  const q = usePaged<ScanRow>("/scans", { host_id: h.id, page: f.page, size: 50 })
  return <><Paged query={q} page={f.page} size={50} onPage={(p) => f.set({ page: String(p) })} empty={<Empty icon={<ScanLine />} title="No scans yet">The first report of the agent starts one.</Empty>}>{(rows) => <ScanTable rows={rows} host={false} onOpen={(r) => { setOpen(r); diff.showWith({ scan: r.id }) }} />}</Paged><ScanSheet scan={open?.id === scanId ? open : null} scanId={scanId} onClose={() => { setOpen(null); diff.hide() }} /></>
}
function Logs({ host: h }: { host: HostRow }) {
  const f = useFilters()
  const navigate = useNavigate()
  const q = usePaged<EventRow>("/events", { host: h.name, page: f.page, size: 50, sort: "ts", order: "desc" }, { live: 15_000 })
  return <Paged query={q} page={f.page} size={50} onPage={(p) => f.set({ page: String(p) })} empty={<Empty icon={<ScrollText />} title="Nothing logged">Runs, warnings and errors of this host's agent show up here.</Empty>}>{(rows) => <EventList rows={rows} host={false} onRun={(r) => navigate(`/activity/logs?run_id=${encodeURIComponent(r)}`)} />}</Paged>
}

function Side({ host: h, fixes, hostById, imageByKey }: { host: HostRow; fixes: ChosenPatchFix[]; hostById: Map<number, HostRow>; imageByKey: Map<string, ImageRow> }) {
  const system = useSystem()
  const [editing, setEditing] = useState(false)
  const current = system.data?.agent_version
  const old = agentOutdated(h.agent_version, current)
  // Only this host's part of each fix.
  const lines = patchRunbook(fixes.flatMap((x) => { const items = x.items.filter((i) => i.host_id === h.id); return items.length ? [{ ...x, items }] : [] }), hostById, imageByKey)[0]?.lines ?? []
  const rows: [string, ReactNode][] = [
    ["System", <>{h.os || "Not known"}{h.eol?.eol_from && <span className={h.eol.state === "eol" ? "block font-medium text-critical" : "block text-muted-foreground"}>{h.eol.state === "eol" ? "No updates since" : "Updates until"} {date(h.eol.eol_from)}</span>}</>],
    ["Kind", KIND[h.kind] ?? h.kind],
    ["Address", h.ip || "Not known"],
    ["Architecture", h.arch || "Not known"],
    ["Scans", h.interval_sec ? `Every ${span(h.interval_sec).replace(/^1 /, "")}` : "Not known"],
    ["Last run", h.last_run_status === "ok" ? "Worked" : h.last_run_status === "error" ? <span className="font-medium text-critical">Failed. <Link className="link" to={`/hosts/${h.id}?tab=logs`}>See the log</Link></span> : "Not known"],
    ["Agent", old ? <>{h.agent_version}, needs {current}. <Link className="link" to="/settings/enrollment#update">How to update</Link></> : h.agent_version || "None"],
    ["First seen", <When key="seen" t={h.first_seen} />],
  ]
  return (
    <Inspector
      title="About this host"
      actions={<>
        {h.kind !== "central" && <Confirm icon={<KeyRound />} label="Reset credential" title={`Reset the credential of ${h.name}?`} body="Its agent stops reporting until you enroll it again with a new token. The history stays." run={() => api.del(`/hosts/${h.id}/credential`)} done="Credential reset" invalidate={[["credentials"], ["hosts"]]} />}
        <Confirm danger icon={<Trash2 />} label="Remove host" title={`Remove ${h.name}?`} body="Its findings, scans and credential are deleted. The agent keeps running until you uninstall it, but its reports are refused." run={() => api.del(`/hosts/${h.id}`)} done={`${h.name} removed`} to="/hosts" />
      </>}
    >
      <Facts className="mt-3" rows={rows} />
      {editing ? <EditForm host={h} onDone={() => setEditing(false)} /> : (
        <Section title="Group and notes" end={<Button variant="ghost" size="sm" onClick={() => setEditing(true)}><Pencil /> Edit</Button>}>
          <Facts rows={[["Group", h.group], ["Notes", h.notes ? <span className="whitespace-pre-line">{h.notes}</span> : <span className="text-muted-foreground">None. A good place for the owner or patch window.</span>]]} />
        </Section>
      )}
      {lines.length > 0 && <Section title="Apply every fix"><Commands lines={lines} title={h.name} /></Section>}
    </Inspector>
  )
}

function EditForm({ host: h, onDone }: { host: HostRow; onDone: () => void }) {
  const { groups } = useHosts()
  const [group, setGroup] = useState(h.group)
  const [notes, setNotes] = useState(h.notes)
  const save = useAction(() => api.patch(`/hosts/${h.id}`, { group: group.trim(), notes: notes.trim() }), "Host saved", "The host was not saved", undefined, [["hosts"], ["host", h.id]])
  return (
    <Section title="Group and notes">
      <form className="space-y-3" onSubmit={(e) => { e.preventDefault(); save.mutate(undefined, { onSuccess: onDone }) }}>
        <div className="grid gap-1.5"><Label htmlFor="h-group">Group</Label><Input id="h-group" required maxLength={64} list="h-groups" value={group} onChange={(e) => setGroup(e.target.value)} /><datalist id="h-groups">{groups.map((g) => <option key={g} value={g} />)}</datalist></div>
        <div className="grid gap-1.5"><Label htmlFor="h-notes">Notes</Label><Textarea id="h-notes" rows={3} value={notes} onChange={(e) => setNotes(e.target.value)} placeholder="Owner, purpose, when it may be patched" /></div>
        <div className="flex gap-2"><Button type="submit" disabled={save.isPending || !group.trim()}>{save.isPending ? "Saving" : "Save"}</Button><Button type="button" variant="outline" onClick={onDone}>Cancel</Button></div>
      </form>
    </Section>
  )
}

export function Confirm({ icon, label, title, body, run, done, danger, to, quiet, invalidate }: { icon?: ReactNode; label: string; title: string; body: string; run: () => Promise<unknown>; done: string; danger?: boolean; to?: string; quiet?: boolean; invalidate?: readonly (readonly unknown[])[] }) {
  const navigate = useNavigate()
  const act = useAction(run, done, `${label} did not work`, to ? () => navigate(to) : undefined, invalidate)
  return (
    <AlertDialog>
      <AlertDialogTrigger asChild><Button className={quiet ? "align-middle" : undefined} variant={quiet ? "ghost" : danger ? "destructive" : "outline"} size={quiet ? "sm" : "default"} disabled={act.isPending}>{icon} {label}</Button></AlertDialogTrigger>
      <AlertDialogContent>
        <AlertDialogHeader><AlertDialogTitle>{title}</AlertDialogTitle><AlertDialogDescription>{body}</AlertDialogDescription></AlertDialogHeader>
        <AlertDialogFooter><AlertDialogCancel>Cancel</AlertDialogCancel><AlertDialogAction variant={danger ? "destructive" : "default"} onClick={() => act.mutate()}>{label}</AlertDialogAction></AlertDialogFooter>
      </AlertDialogContent>
    </AlertDialog>
  )
}
