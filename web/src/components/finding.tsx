import { useId, useRef, useState, type ReactNode } from "react"
import { Link } from "react-router"
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query"
import { ArrowUpRight, Trash2 } from "lucide-react"
import { toast } from "sonner"
import { Exploited, Facts, Failed, Inspector, Nothing, Section, SevTag, When } from "@/components/parts"
import { AlertDialog, AlertDialogAction, AlertDialogCancel, AlertDialogContent, AlertDialogDescription, AlertDialogFooter, AlertDialogHeader, AlertDialogTitle, AlertDialogTrigger } from "@/components/ui/alert-dialog"
import { Button } from "@/components/ui/button"
import { Input } from "@/components/ui/input"
import { Label } from "@/components/ui/label"
import { RadioGroup, RadioGroupItem } from "@/components/ui/radio-group"
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select"
import { Skeleton } from "@/components/ui/skeleton"
import { Textarea } from "@/components/ui/textarea"
import { cn } from "@/lib/utils"
import { api, ApiError, type TriageRule, type TriageStatus, type VulnDetail } from "@/lib/api"
import { absolute } from "@/lib/shell"
import { splitList, titleOf, useChosen, type Severity, type Vuln } from "@/lib/model"
import { date, epss, num, plural } from "@/lib/format"
import { TRIAGE, useStore } from "@/lib/store"

const web = (u: string) => /^https?:\/\//i.test(u)
const Out = ({ href, children }: { href: string; children: ReactNode }) => <a className="link [overflow-wrap:anywhere]" href={href} target="_blank" rel="noopener noreferrer">{children}<ArrowUpRight className="ml-0.5 inline size-3" /></a>

export const FIX_STATE: Record<string, string> = { fixed: "Fix released", "not-fixed": "No fix released yet", "wont-fix": "Will not be fixed", unknown: "No fix information" }

export function ClosedFindingDetail({ id }: { id: string }) {
  const q = useQuery({
    queryKey: ["vuln", id],
    queryFn: () => api.get<{ vulnerability: VulnDetail; triage_rules: TriageRule[] | null }>(`/vulnerabilities/${encodeURIComponent(id)}`),
    retry: (n, err) => !(err instanceof ApiError && err.status === 404) && n < 2,
  })
  if (q.isPending) {
    return (
      <Inspector title={id}>
        <div className="mt-4 space-y-2">{["w-2/3", "w-full", "w-5/6", "w-3/4"].map((w) => <Skeleton key={w} className={`h-3.5 ${w}`} />)}</div>
      </Inspector>
    )
  }
  if (q.error) {
    if (q.error instanceof ApiError && q.error.status === 404) return <Nothing>{id} is not on any host.</Nothing>
    return <Failed what={`Details for ${id}`} error={q.error} onRetry={() => void q.refetch()} />
  }
  const d = q.data.vulnerability
  const cve = /CVE-\d{4}-\d+/.exec(d.aliases)?.[0]
  const vuln: Vuln = {
    adv: {
      id: d.id,
      label: d.id.startsWith("CVE-") ? d.id : (cve ?? d.id),
      title: titleOf(d.description, d.id),
      severity: d.severity.toLowerCase() as Severity,
      cvss: d.cvss,
      epss: d.epss,
      epssPct: d.epss_pct,
      risk: d.risk,
      kev: d.kev,
      aliases: splitList(d.aliases).filter((x) => x !== d.id),
    },
    findings: [],
    hosts: [],
    packages: [],
    fixable: false,
    firstSeen: d.first_seen ? Date.parse(d.first_seen) : 0,
    status: d.status,
    open: 0,
  }
  return <FindingDetail key={vuln.adv.id} vuln={vuln} />
}

export function FindingDetail({ vuln: v }: { vuln: Vuln }) {
  const fixes = useChosen()
  const { plan, togglePlan } = useStore()
  const [deciding, setDeciding] = useState(false)
  const [allHosts, setAllHosts] = useState(false)
  const a = v.adv
  const q = useQuery({ queryKey: ["vuln", a.id], queryFn: () => api.get<{ vulnerability: VulnDetail; triage_rules: TriageRule[] | null }>(`/vulnerabilities/${encodeURIComponent(a.id)}`) })
  const d = q.data?.vulnerability
  const rules = q.data?.triage_rules ?? []
  const urls = splitList(d?.urls ?? "").filter(web)
  const aliases = (a.aliases.length ? [a.id, ...a.aliases] : []).filter((x) => x !== a.label)
  const mine = fixes.filter((f) => f.findings.some((x) => x.adv.id === a.id))
  const stuck = v.findings.filter((f) => f.stuck)
  const source = d && web(d.data_source) ? d.data_source : urls[0]

  return (
    <Inspector
      key={`${a.id}${deciding}`}
      title={<span className="[overflow-wrap:anywhere]">{a.title}</span>}
      note={<>{source ? <Out href={source}>{a.label}</Out> : a.label}{v.firstSeen > 0 ? <>, first seen <When t={v.firstSeen} /></> : " · Not on any host"}</>}
    >
      {deciding ? <Section title="Decision">{q.isPending ? <Skeleton className="h-64" /> : q.error || !q.data ? <Failed what="The existing exceptions" error={q.error ?? new Error("Could not load")} onRetry={() => void q.refetch()} /> : <DecisionForm vulns={[v]} rules={rules} onDone={() => setDeciding(false)} />}</Section> : (
        <>
          <Facts className="mt-4" rows={[
            ["Severity", <><SevTag s={a.severity} />{a.cvss ? `, CVSS ${a.cvss.toFixed(1)}` : ""}</>],
            ["Exploited", a.kev ? <span className="inline-flex items-center gap-1.5 font-medium"><Exploited label={null} /> Yes, in the CISA catalog</span> : "Not known"],
            ["Likelihood", <>{epss(a.epss)} within 30 days (EPSS){a.epssPct > 0 && <span className="block text-xs text-muted-foreground">Higher than {Math.min(99, Math.floor(a.epssPct * 100))}% of all</span>}</>],
            ["Risk", a.risk ? `${a.risk.toFixed(1)} (Grype)` : "Not rated"],
            ...(d && splitList(d.cwes).length ? [["Weakness", splitList(d.cwes).join(", ")] as [ReactNode, ReactNode]] : []),
          ]} />

          {mine.length > 0 && (
            <Section title={mine.length === 1 ? "Fix" : plural(mine.length, "fix", "fixes")}>
              <ul className="divide-y border-y">
                {mine.map((f) => {
                  const on = plan.includes(f.id)
                  return (
                    <li key={f.id} className="flex items-center gap-3 py-2.5">
                      <div className="min-w-0 flex-1">
                        <p className="font-medium [overflow-wrap:anywhere]">{f.name} <span className="font-normal text-muted-foreground">{f.from} to</span> {f.target}</p>
                        <p className="text-xs text-muted-foreground">{f.staying && !f.clears.some((x) => x.adv.id === a.id) ? "The version you chose does not clear this one" : `On ${f.hosts.map((h) => h.name).join(", ")}`}</p>
                      </div>
                      <Button size="sm" variant={on ? "secondary" : "outline"} className={cn(on && "bg-cleared-tile text-cleared")} aria-pressed={on} onClick={() => togglePlan(f.id)}>{on ? "Ticked" : "Tick to patch"}</Button>
                    </li>
                  )
                })}
              </ul>
            </Section>
          )}
          {stuck.length > 0 && v.open > 0 && <p className={cn("text-muted-foreground", mine.length ? "mt-2" : "mt-6")}>{mine.length ? `${plural(stuck.length, "finding")} in ${[...new Set(stuck.map((f) => f.row.pkg_name))].slice(0, 3).join(", ")} ${stuck.length === 1 ? "has" : "have"} no fix to install.` : "There is no fix to install yet."} <Link className="link text-foreground" to={`/?view=wait&q=${encodeURIComponent(a.label)}`}>See why</Link></p>}

          {v.findings.length > 0 ? (
            <Section title={`Found on ${plural(v.hosts.length, "host")}`}>
              <ul className="-mx-2">
                {(allHosts ? v.findings : v.findings.slice(0, 8)).map((f) => (
                  <li key={f.id}>
                    <Link to={`/hosts/${f.host.id}`} className="grid grid-cols-[6rem_minmax(0,1fr)] gap-x-3 rounded px-2 py-1.5 transition-colors outline-none hover:bg-hover focus-visible:ring-2 focus-visible:ring-ring/50">
                      <span className="truncate font-medium" title={f.host.name}>{f.host.name}</span>
                      <span className="min-w-0">
                        <span className="block [overflow-wrap:anywhere]">{f.row.location ? absolute(f.row.location) : `${f.row.pkg_name} ${f.row.pkg_version}`}</span>
                        <span className="block text-xs text-muted-foreground [overflow-wrap:anywhere]">{f.row.pkg_name} {f.row.pkg_version}{f.image || f.row.target_name !== "/" ? ` in ${f.row.target_name}` : ""}{f.status !== "open" && `, ${TRIAGE[f.status].label.toLowerCase()}`}</span>
                      </span>
                    </Link>
                  </li>
                ))}
              </ul>
              {!allHosts && v.findings.length > 8 && <Button variant="outline" size="sm" className="mt-2" onClick={() => setAllHosts(true)}>Show {v.findings.length - 8} more</Button>}
            </Section>
          ) : (
            <Section title="Hosts">
              <p className="text-muted-foreground">Not currently found on any host.</p>
            </Section>
          )}

          <Section title="Decision">
            {rules.length > 0 ? (
              <ul className="mb-3 divide-y border-y">{rules.map((r) => <li key={r.id} className="py-2"><RuleText rule={r} end={<RemoveRule rule={r} />} /></li>)}</ul>
            ) : <p className="mb-3 text-muted-foreground">Open everywhere.</p>}
            <Button variant="outline" onClick={() => setDeciding(true)}>Accept or dismiss</Button>
          </Section>

          <Section title="Description">
            {q.isPending ? <div className="space-y-2">{["w-full", "w-11/12", "w-3/4"].map((w) => <Skeleton key={w} className={`h-3 ${w}`} />)}</div> : q.error ? <Failed what="The description" error={q.error} onRetry={() => void q.refetch()} /> : <Clamped text={d?.description || "The data sources give no description."} />}
          </Section>

          {d && (
            <Section title="References">
              <Facts rows={[
                ...(aliases.length ? [["Also known as", aliases.map((x, i) => <span key={x}>{i > 0 && ", "}<Link className="link" to={`/findings/${encodeURIComponent(x)}?status=all`}>{x}</Link></span>)] as [ReactNode, ReactNode]] : []),
                ...(d.cvss_vector ? [["Vector", <span className="font-mono text-xs [overflow-wrap:anywhere]">{d.cvss_vector}</span>] as [ReactNode, ReactNode]] : []),
                ["Source", d.namespace || "Not given"],
                ["Updated", <When t={d.updated_at} />],
              ]} />
              <Links urls={urls} />
            </Section>
          )}
        </>
      )}
    </Inspector>
  )
}

function Clamped({ text }: { text: string }) {
  const [open, setOpen] = useState(false)
  const long = text.length > 320
  return <><p className={cn("whitespace-pre-line [overflow-wrap:anywhere]", long && !open && "line-clamp-5")}>{text.trim()}</p>{long && <button type="button" className="link mt-1" onClick={() => setOpen(!open)}>{open ? "Show less" : "Read all"}</button>}</>
}
function Links({ urls }: { urls: string[] }) {
  const [all, setAll] = useState(false)
  if (!urls.length) return null
  return <><ul className="mt-3 space-y-1">{(all ? urls : urls.slice(0, 4)).map((u) => <li key={u}><Out href={u}>{u.replace(/^https?:\/\/(www\.)?/, "")}</Out></li>)}</ul>{!all && urls.length > 4 && <button type="button" className="link mt-1.5" onClick={() => setAll(true)}>{urls.length - 4} more links</button>}</>
}

export const ruleScope = (r: TriageRule) => (r.scope === "global" ? "Every host" : r.scope_label || r.group || r.scope)
export const RuleText = ({ rule: r, end }: { rule: TriageRule; end?: ReactNode }) => (
  <div className="flex items-start gap-3">
    <div className="min-w-0 flex-1">
      <p className={cn("font-medium", r.expired && "text-muted-foreground line-through")}>{TRIAGE[r.status].label}, {ruleScope(r).replace(/^Every/, "every")}</p>
      {r.note && <p className="[overflow-wrap:anywhere]">{r.note}</p>}
      <p className="text-xs text-muted-foreground">{r.expires_at ? `${r.expired ? "Ended" : "Until"} ${date(r.expires_at)}` : "No end date"}</p>
    </div>
    {end}
  </div>
)

export function RemoveRule({ rule: r }: { rule: TriageRule }) {
  const qc = useQueryClient()
  const body = { vuln_ids: [r.vuln_id], scope: r.scope, host_id: r.host_id, target_id: r.target_id, group: r.group, status: r.status, note: r.note, expires_at: r.expires_at }
  const undo = async () => { await api.post("/triage", body); await qc.invalidateQueries() }
  const remove = useMutation({
    mutationFn: () => api.del(`/triage/${r.id}`),
    onSuccess: async () => {
      toast(`Exception for ${r.vuln_id} removed`, r.expired ? undefined : { action: { label: "Undo", onClick: () => void undo().catch((e: Error) => toast.error("Could not bring it back", { description: e.message })) } })
      await qc.invalidateQueries()
    },
    onError: (e) => toast.error("Could not remove the exception", { description: e.message }),
  })
  return (
    <AlertDialog>
      <AlertDialogTrigger asChild>
        <Button size="icon-sm" variant="ghost" className="text-muted-foreground" aria-label={`Remove exception for ${r.vuln_id}`} disabled={remove.isPending}><Trash2 /></Button>
      </AlertDialogTrigger>
      <AlertDialogContent>
        <AlertDialogHeader>
          <AlertDialogTitle>Remove exception for {r.vuln_id}?</AlertDialogTitle>
          <AlertDialogDescription>{r.expired ? "This expired exception will be removed from the list." : `Findings matching ${ruleScope(r).replace(/^Every/, "every")} will return to open status.`}</AlertDialogDescription>
        </AlertDialogHeader>
        <AlertDialogFooter>
          <AlertDialogCancel>Cancel</AlertDialogCancel>
          <AlertDialogAction variant="destructive" onClick={() => remove.mutate()}>Remove exception</AlertDialogAction>
        </AlertDialogFooter>
      </AlertDialogContent>
    </AlertDialog>
  )
}

const ENDS: [string, string][] = [["", "No end date"], ["7", "In 7 days"], ["30", "In 30 days"], ["90", "In 90 days"], ["custom", "On a date"]]

const keyOf = (r: TriageRule) => (r.scope === "group" ? `group:${r.group}` : r.scope === "host" ? `host:${r.host_id}` : r.scope === "target" ? `target:${r.target_id}` : "global")

/** One form for one vulnerability or many. With `rules`, it starts from the
 *  decision that is already there, so saving never drops a reason unseen. */
const BULK_LIMIT = 200

export function DecisionForm({ vulns, onDone, suggest = "ignored", rules = [] }: { vulns: Vuln[]; onDone: () => void; suggest?: TriageStatus; rules?: TriageRule[] }) {
  const qc = useQueryClient()
  const uid = useId()
  const noteRef = useRef<HTMLTextAreaElement>(null)
  const dayRef = useRef<HTMLInputElement>(null)
  const start = (scope: string) => {
    const r = rules.find((x) => keyOf(x) === scope)
    if (r) {
      const keep = r.expires_at && !r.expired ? r.expires_at : ""
      return { scope, status: r.status, note: r.note, end: keep ? "custom" : "", day: keep ? keep.slice(0, 10) : "", rawExpiry: keep }
    }
    return { scope, status: suggest, note: "", end: suggest === "acknowledged" ? "30" : "", day: "", rawExpiry: "" }
  }
  const [form, setForm] = useState(() => start(rules.length ? keyOf(rules.find((r) => !r.expired) ?? rules[0]) : "global"))
  const { scope, status, note, end, day, rawExpiry } = form
  const put = (patch: Partial<typeof form>) => setForm((f) => ({ ...f, ...patch }))
  const [error, setError] = useState(false)
  const exists = rules.find((r) => keyOf(r) === scope)
  const hosts = [...new Map(vulns.flatMap((v) => v.hosts.map((h) => [h.id, h]))).values()]
  const groups = [...new Set(hosts.map((h) => h.group))]
  const targets = [...new Map(vulns.flatMap((v) => v.findings.filter((f) => f.row.target_name !== "/").map((f) => [f.row.target_id, `${f.row.target_name} on ${f.host.name}`]))).entries()]
  const known = new Set(["global", ...groups.map((g) => `group:${g}`), ...hosts.map((h) => `host:${h.id}`), ...targets.map(([id]) => `target:${id}`)])
  const others = rules.filter((r) => !known.has(keyOf(r)))
  const needsReason = status === "ignored" || status === "false_positive"
  const today = new Date().toISOString().slice(0, 10)
  const expires = rawExpiry || (end === "custom" ? (day ? `${day}T23:59:59Z` : "") : end ? new Date(Date.now() + Number(end) * 86_400_000).toISOString() : "")
  const save = useMutation({
    mutationFn: async () => {
      const [kind, target = ""] = scope.split(/:(.*)/s)
      const body = { scope: kind, host_id: kind === "host" ? Number(target) : 0, target_id: kind === "target" ? Number(target) : 0, group: kind === "group" ? target : "", status, note: note.trim(), expires_at: expires }
      const ids = vulns.map((v) => v.adv.id)
      let applied = 0
      const skipped: string[] = []
      for (let i = 0; i < ids.length; i += BULK_LIMIT) {
        try {
          const r = await api.post<{ applied: number; skipped: string[] | null }>("/triage", { vuln_ids: ids.slice(i, i + BULK_LIMIT), ...body })
          applied += r.applied
          if (r.skipped) skipped.push(...r.skipped)
        } catch (e) {
          if (applied > 0) {
            await qc.invalidateQueries()
            throw new Error(`Saved ${num(applied)} of ${num(ids.length)} before stopping: ${e instanceof Error ? e.message : String(e)}`)
          }
          throw e
        }
      }
      return { applied, skipped }
    },
    onSuccess: async (r) => {
      toast(`${vulns.length === 1 ? vulns[0].adv.label : plural(r.applied, "vulnerability", "vulnerabilities")}: ${TRIAGE[status].label.toLowerCase()}`, r.skipped.length ? { description: `${num(r.skipped.length)} could not be found and were skipped.` } : undefined)
      await qc.invalidateQueries()
      onDone()
    },
    onError: (e) => toast.error("The decision was not saved", { description: e.message }),
  })
  return (
    <form
      noValidate
      className="space-y-5"
      onSubmit={(e) => {
        e.preventDefault()
        if (needsReason && !note.trim()) { setError(true); return noteRef.current?.focus() }
        if (end === "custom" && !rawExpiry && (!day || day < today)) return dayRef.current?.focus()
        save.mutate()
      }}
    >
      <RadioGroup value={status} onValueChange={(v) => put({ status: v as TriageStatus })} aria-label="Decision" className="gap-0 divide-y overflow-hidden rounded border bg-background">
        {(Object.keys(TRIAGE) as TriageStatus[]).map((s) => (
          <Label key={s} className="flex items-start gap-3 px-3 py-2.5 leading-5 font-normal transition-colors hover:bg-hover has-data-checked:bg-chosen">
            <RadioGroupItem value={s} className="mt-0.5" /><span><span className="block font-medium">{TRIAGE[s].label}</span><span className="text-muted-foreground">{TRIAGE[s].help}</span></span>
          </Label>
        ))}
      </RadioGroup>
      <div className="grid gap-1.5">
        <Label htmlFor={`${uid}-note`}>Reason</Label>
        <Textarea ref={noteRef} id={`${uid}-note`} rows={3} maxLength={2000} value={note} aria-invalid={error && needsReason && !note.trim()} aria-describedby={`${uid}-note-error`} onChange={(e) => { put({ note: e.target.value }); setError(false) }} />
        <p id={`${uid}-note-error`} className="text-critical empty:hidden">{error && needsReason ? "Write a reason, so others know why this is not patched." : ""}</p>
      </div>
      <div className="grid grid-cols-2 gap-3">
        <div className="grid gap-1.5"><Label htmlFor={`${uid}-scope`}>Applies to</Label>
          <Select value={scope} onValueChange={(v) => { const seen = rules.find((r) => keyOf(r) === v); if (seen || exists) setForm(start(v)); else put({ scope: v }) }}><SelectTrigger id={`${uid}-scope`} className="w-full"><SelectValue /></SelectTrigger>
            <SelectContent position="popper"><SelectItem value="global">Every host</SelectItem>{groups.map((g) => <SelectItem key={g} value={`group:${g}`}>Group {g}</SelectItem>)}{hosts.map((h) => <SelectItem key={h.id} value={`host:${h.id}`}>Only {h.name}</SelectItem>)}{targets.map(([id, name]) => <SelectItem key={id} value={`target:${id}`}>Only {name}</SelectItem>)}{others.map((r) => <SelectItem key={r.id} value={keyOf(r)}>{ruleScope(r)}</SelectItem>)}</SelectContent>
          </Select>
        </div>
        <div className="grid gap-1.5"><Label htmlFor={`${uid}-end`}>Ends</Label>
          <Select value={end || "none"} onValueChange={(v) => put({ end: v === "none" ? "" : v, rawExpiry: "" })}><SelectTrigger id={`${uid}-end`} className="w-full"><SelectValue /></SelectTrigger><SelectContent position="popper">{ENDS.map(([v, l]) => <SelectItem key={v} value={v || "none"}>{l}</SelectItem>)}</SelectContent></Select>
        </div>
        {end === "custom" && <div className="col-start-2 grid gap-1.5"><Label htmlFor={`${uid}-day`}>Last day</Label><Input ref={dayRef} id={`${uid}-day`} type="date" min={today} value={day} onChange={(e) => put({ day: e.target.value, rawExpiry: "" })} aria-invalid={Boolean(day) && day < today} /></div>}
      </div>
      <p className="text-xs text-muted-foreground">{exists ? "Saving replaces the decision that is there for this scope. " : ""}{end ? "When it ends, the findings count again." : ""}</p>
      <div className="flex gap-2"><Button type="submit" disabled={save.isPending}>{save.isPending ? "Saving" : "Save decision"}</Button><Button type="button" variant="outline" onClick={onDone}>Cancel</Button></div>
    </form>
  )
}
