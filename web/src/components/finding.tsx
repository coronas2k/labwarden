import { useId, useRef, useState, type ReactNode } from "react"
import { Link } from "react-router"
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query"
import { ArrowUpRight, Trash2 } from "lucide-react"
import { toast } from "sonner"
import { Exploited, Facts, Failed, Inspector, MetricBar, Nothing, Section, SEV, SevBars, When } from "@/components/parts"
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
import { splitList, titleOf, useChosen, useModel, type Severity, type Vuln } from "@/lib/model"
import { date, epss, num, plural } from "@/lib/format"
import { TRIAGE, useStore } from "@/lib/store"

const web = (u: string) => /^https?:\/\//i.test(u)
const Out = ({ href, children }: { href: string; children: ReactNode }) => (
  <a className="inline-flex items-center gap-0.5 font-medium text-primary hover:underline [overflow-wrap:anywhere]" href={href} target="_blank" rel="noopener noreferrer">
    {children}
    <ArrowUpRight className="inline size-3 shrink-0" />
  </a>
)

const linkLabel = (u: string) => {
  if (/nvd\.nist\.gov\/vuln\/detail\//i.test(u)) return "National Vulnerability Database"
  if (/cve\.org\/CVERecord|cve\.mitre\.org/i.test(u)) return "CVE record"
  if (/github\.com\/advisories\//i.test(u)) return "GitHub Advisory"
  return u.replace(/^https?:\/\/(www\.)?/, "")
}

export const FIX_STATE: Record<string, string> = { fixed: "Fix released", "not-fixed": "No fix released yet", "wont-fix": "Will not be fixed", unknown: "No fix information" }

export function ClosedFindingDetail({ id }: { id: string }) {
  const q = useQuery({
    queryKey: ["vuln", id],
    queryFn: () => api.get<{ vulnerability: VulnDetail; triage_rules: TriageRule[] | null }>(`/vulnerabilities/${encodeURIComponent(id)}`),
    retry: (n, err) => !(err instanceof ApiError && err.status === 404) && n < 2,
  })
  if (q.isPending) {
    return (
      <Inspector className="bg-background" title={id}>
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
  const { hosts: fleetHosts } = useModel()
  const fixes = useChosen()
  const { plan, togglePlan } = useStore()
  const [allHosts, setAllHosts] = useState(false)
  const a = v.adv
  const q = useQuery({ queryKey: ["vuln", a.id], queryFn: () => api.get<{ vulnerability: VulnDetail; triage_rules: TriageRule[] | null }>(`/vulnerabilities/${encodeURIComponent(a.id)}`) })
  const d = q.data?.vulnerability
  const rules = q.data?.triage_rules ?? []
  const urls = splitList(d?.urls ?? "").filter(web)
  const cwes = splitList(d?.cwes ?? "")
  const aliases = (a.aliases.length ? [a.id, ...a.aliases] : []).filter((x) => x !== a.label)
  const mine = fixes.filter((f) => f.findings.some((x) => x.adv.id === a.id))
  const stuck = v.findings.filter((f) => f.stuck)
  const source = d && web(d.data_source) ? d.data_source : urls[0]
  const exposure = fleetHosts.length > 0 ? v.hosts.length / fleetHosts.length : 0
  const rulesKey = rules.map((r) => `${r.id}:${r.status}:${r.updated_at}`).join("|")

  return (
    <Inspector className="bg-background">
      <div className="flex flex-wrap items-center gap-x-2.5 gap-y-1 text-xs max-[1179px]:pr-9">
        <span className="inline-flex items-center gap-1.5 font-medium text-foreground">
          <SevBars s={a.severity} label={null} />
          {SEV[a.severity]}
        </span>
        {a.kev && (
          <span className="inline-flex items-center gap-1 font-medium text-foreground">
            <Exploited label={null} />
            Known exploited
          </span>
        )}
        <span className="rounded border bg-background px-1.5 py-0.5 text-[0.6875rem] leading-tight font-medium text-foreground">
          {TRIAGE[v.status].label}
        </span>
      </div>

      <h2 className="mt-2 text-[1.0625rem] leading-snug font-semibold [overflow-wrap:anywhere] max-[1179px]:pr-9">{a.title}</h2>
      <p className="mt-1 text-xs text-muted-foreground">
        {source ? <a className="hover:text-foreground hover:underline" href={source} target="_blank" rel="noopener noreferrer">{a.label}</a> : a.label}
        {cwes.length > 0 && <>, {cwes.slice(0, 3).join(", ")}</>}
        {v.firstSeen > 0 ? <>, first seen <When t={v.firstSeen} /></> : " · Not on any host"}
      </p>

      <div className="mt-4 grid grid-cols-3 gap-3 border-b pb-4">
        <MetricBar label="CVSS" value={a.cvss ? a.cvss.toFixed(1) : "—"} fraction={a.cvss / 10} title={d?.cvss_vector || undefined} />
        <MetricBar
          label="Exploit chance"
          value={epss(a.epss)}
          fraction={a.epss}
          title={a.epssPct > 0 ? `EPSS: higher than ${Math.min(99, Math.floor(a.epssPct * 100))}% of all known vulnerabilities` : "30-day exploitation probability (EPSS)"}
        />
        <MetricBar
          label="Your exposure"
          value={`${Math.round(exposure * 100)}%`}
          fraction={exposure}
          title={`${v.hosts.length} of ${fleetHosts.length} ${fleetHosts.length === 1 ? "host" : "hosts"} affected${a.risk ? ` · Grype risk ${a.risk.toFixed(1)}` : ""}`}
        />
      </div>

      {(mine.length > 0 || (stuck.length > 0 && v.open > 0)) && (
        <Section title="How to fix it">
          {mine.length > 0 && (
            <ul className="space-y-2">
              {mine.map((f) => {
                const on = plan.includes(f.id)
                return (
                  <li key={f.id} className="flex items-center justify-between gap-3 rounded border bg-background px-3.5 py-2.5">
                    <div className="min-w-0 flex-1">
                      <p className="font-semibold [overflow-wrap:anywhere]">{f.name}</p>
                      <p className="text-xs [overflow-wrap:anywhere]">
                        <span className="text-muted-foreground">{f.from} → </span>
                        <span className="font-medium text-primary">{f.target}</span>
                      </p>
                      <p className="mt-0.5 text-xs text-muted-foreground">
                        {f.staying && !f.clears.some((x) => x.adv.id === a.id)
                          ? "The version you chose does not clear this one"
                          : `${f.hosts.map((h) => h.name).join(", ")}. Clears ${plural(f.clears.length, "finding")}`}
                      </p>
                    </div>
                    <Button
                      size="sm"
                      variant={on ? "secondary" : "outline"}
                      className={cn("shrink-0", on && "border-primary/40 bg-chosen text-primary")}
                      aria-pressed={on}
                      onClick={() => togglePlan(f.id)}
                    >
                      {on ? "In plan" : "+ Plan"}
                    </Button>
                  </li>
                )
              })}
            </ul>
          )}
          {stuck.length > 0 && v.open > 0 && (
            <p className={cn("text-muted-foreground", mine.length > 0 && "mt-2")}>
              {mine.length
                ? `${plural(stuck.length, "finding")} in ${[...new Set(stuck.map((f) => f.row.pkg_name))].slice(0, 3).join(", ")} ${stuck.length === 1 ? "has" : "have"} no fix to install.`
                : "There is no fix to install yet."}{" "}
              <Link className="font-medium text-primary hover:underline" to={`/?view=wait&q=${encodeURIComponent(a.label)}`}>See why</Link>
            </p>
          )}
        </Section>
      )}

      <Section title="Where it runs">
        {v.findings.length > 0 ? (
          <>
            <ul className="divide-y">
              {(allHosts ? v.findings : v.findings.slice(0, 8)).map((f) => (
                <li key={f.id} className="grid grid-cols-[6.5rem_minmax(0,1fr)] gap-x-3 py-1.5">
                  <Link to={`/hosts/${f.host.id}`} className="truncate font-medium text-primary hover:underline" title={f.host.name}>
                    {f.host.name}
                  </Link>
                  <div className="min-w-0">
                    <p className="[overflow-wrap:anywhere]">
                      <span className="font-medium">{f.row.pkg_name}</span>{" "}
                      <span className="text-muted-foreground">{f.row.pkg_version}</span>
                      {f.status !== "open" && <span className="text-xs text-muted-foreground"> · {TRIAGE[f.status].label}</span>}
                    </p>
                    {(f.row.location || f.row.target_name !== "/") && (
                      <p className="text-xs text-muted-foreground [overflow-wrap:anywhere]">
                        {f.row.location ? absolute(f.row.location) : f.row.target_name}
                        {f.row.location && f.row.target_name !== "/" ? ` (${f.row.target_name})` : ""}
                      </p>
                    )}
                  </div>
                </li>
              ))}
            </ul>
            {!allHosts && v.findings.length > 8 && (
              <Button variant="outline" size="sm" className="mt-2" onClick={() => setAllHosts(true)}>
                Show {v.findings.length - 8} more
              </Button>
            )}
          </>
        ) : (
          <p className="text-muted-foreground">Not currently found on any host.</p>
        )}
      </Section>

      <Section title="Decision">
        {q.isPending ? (
          <Skeleton className="h-56" />
        ) : q.error || !q.data ? (
          <Failed what="The existing exceptions" error={q.error ?? new Error("Could not load")} onRetry={() => void q.refetch()} />
        ) : (
          <>
            {rules.length > 0 && (
              <ul className="mb-3 divide-y border-y">
                {rules.map((r) => (
                  <li key={r.id} className="py-2">
                    <RuleText rule={r} end={<RemoveRule rule={r} />} />
                  </li>
                ))}
              </ul>
            )}
            <DecisionForm key={`${a.id}:${rulesKey}`} vulns={[v]} rules={rules} suggest={v.status} />
          </>
        )}
      </Section>

      {d?.description && (
        <Section title="Description">
          <Clamped text={d.description} />
        </Section>
      )}

      {d && (
        <Section title="References">
          <Links urls={urls} />
          <Facts
            className={cn(urls.length > 0 && "mt-3")}
            rows={[
              ...(aliases.length ? [["Also known as", aliases.map((x, i) => <span key={x}>{i > 0 && ", "}<Link className="font-medium text-primary hover:underline" to={`/findings/${encodeURIComponent(x)}?status=all`}>{x}</Link></span>)] as [ReactNode, ReactNode]] : []),
              ...(d.cvss_vector ? [["Vector", <span key="vec" className="font-mono text-xs [overflow-wrap:anywhere]">{d.cvss_vector}</span>] as [ReactNode, ReactNode]] : []),
              ["Source", d.namespace || "Not given"],
              ["Updated", <When key="upd" t={d.updated_at} />],
            ]}
          />
        </Section>
      )}
    </Inspector>
  )
}

function Clamped({ text }: { text: string }) {
  const [open, setOpen] = useState(false)
  const long = text.length > 320
  return (
    <>
      <p className={cn("whitespace-pre-line text-muted-foreground [overflow-wrap:anywhere]", long && !open && "line-clamp-5")}>{text.trim()}</p>
      {long && <button type="button" className="mt-1 font-medium text-primary hover:underline" onClick={() => setOpen(!open)}>{open ? "Show less" : "Read all"}</button>}
    </>
  )
}

function Links({ urls }: { urls: string[] }) {
  const [all, setAll] = useState(false)
  if (!urls.length) return null
  return (
    <>
      <ul className="space-y-1">
        {(all ? urls : urls.slice(0, 4)).map((u) => <li key={u}><Out href={u}>{linkLabel(u)}</Out></li>)}
      </ul>
      {!all && urls.length > 4 && <button type="button" className="mt-1.5 font-medium text-primary hover:underline" onClick={() => setAll(true)}>{urls.length - 4} more links</button>}
    </>
  )
}

export const ruleScope = (r: TriageRule) => (r.scope === "global" ? "Everywhere" : r.scope_label || r.group || r.scope)
export const RuleText = ({ rule: r, end }: { rule: TriageRule; end?: ReactNode }) => (
  <div className="flex items-start gap-3">
    <div className="min-w-0 flex-1">
      <p className={cn("font-medium", r.expired && "text-muted-foreground line-through")}>{TRIAGE[r.status].label}, {ruleScope(r).replace(/^Everywhere/, "everywhere")}</p>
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
          <AlertDialogDescription>{r.expired ? "This expired exception will be removed from the list." : `Findings matching ${ruleScope(r).replace(/^Everywhere/, "everywhere")} will return to open status.`}</AlertDialogDescription>
        </AlertDialogHeader>
        <AlertDialogFooter>
          <AlertDialogCancel>Cancel</AlertDialogCancel>
          <AlertDialogAction variant="destructive" onClick={() => remove.mutate()}>Remove exception</AlertDialogAction>
        </AlertDialogFooter>
      </AlertDialogContent>
    </AlertDialog>
  )
}

const keyOf = (r: TriageRule) => (r.scope === "group" ? `group:${r.group}` : r.scope === "host" ? `host:${r.host_id}` : r.scope === "target" ? `target:${r.target_id}` : "global")

/** One form for one vulnerability or many. With `rules`, it starts from the
 *  decision that is already there, so saving never drops a reason unseen. */
const BULK_LIMIT = 200
const EXPIRY_PRESETS: [string, string][] = [
  ["never", "No end date"],
  ["7", "In 7 days"],
  ["30", "In 30 days"],
  ["90", "In 90 days"],
  ["custom", "Custom date"],
]

export interface DecisionVuln {
  adv: { id: string; label: string }
  hosts: { id: number; name: string; group: string }[]
  findings?: { row: { target_id: number; target_name: string }; host: { name: string } }[]
  targets?: { id: number; name: string; host_name: string }[]
}

export function DecisionForm({ vulns, onDone, suggest = "ignored", rules = [] }: { vulns: DecisionVuln[]; onDone?: () => void; suggest?: TriageStatus; rules?: TriageRule[] }) {
  const qc = useQueryClient()
  const uid = useId()
  const noteRef = useRef<HTMLTextAreaElement>(null)
  const dayRef = useRef<HTMLInputElement>(null)
  const start = (scope: string) => {
    const r = rules.find((x) => keyOf(x) === scope)
    if (r) {
      const keep = r.expires_at && !r.expired ? r.expires_at : ""
      return { scope, status: r.status, note: r.note, preset: keep ? "custom" : "never", day: keep ? keep.slice(0, 10) : "", rawExpiry: keep }
    }
    return { scope, status: suggest, note: "", preset: "never", day: "", rawExpiry: "" }
  }
  const [form, setForm] = useState(() => start(rules.length ? keyOf(rules.find((r) => !r.expired) ?? rules[0]) : "global"))
  const { scope, status, note, preset, day, rawExpiry } = form
  const put = (patch: Partial<typeof form>) => setForm((f) => ({ ...f, ...patch }))
  const [error, setError] = useState(false)
  const [dayError, setDayError] = useState(false)
  const exists = rules.find((r) => keyOf(r) === scope)
  const hosts = [...new Map(vulns.flatMap((v) => v.hosts.map((h) => [h.id, h]))).values()]
  const groups = [...new Set(hosts.map((h) => h.group).filter(Boolean))]
  const targets = [...new Map(vulns.flatMap((v) => [
    ...(v.findings ?? []).filter((f) => f.row.target_name !== "/").map((f) => [f.row.target_id, `${f.row.target_name} on ${f.host.name}`] as const),
    ...(v.targets ?? []).filter((t) => t.name !== "/").map((t) => [t.id, `${t.name} on ${t.host_name}`] as const),
  ])).entries()]
  const known = new Set(["global", ...groups.map((g) => `group:${g}`), ...hosts.map((h) => `host:${h.id}`), ...targets.map(([id]) => `target:${id}`)])
  const others = rules.filter((r) => !known.has(keyOf(r)))
  const needsReason = status === "ignored" || status === "false_positive"
  const today = new Date().toISOString().slice(0, 10)
  const invalidCustom = preset === "custom" && (!day || (!rawExpiry && day < today))
  const expires = rawExpiry
    ? rawExpiry
    : preset === "never"
      ? ""
      : preset === "custom"
        ? (day ? `${day}T23:59:59Z` : "")
        : `${new Date(Date.now() + Number(preset) * 86_400_000).toISOString().slice(0, 10)}T23:59:59Z`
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
      onDone?.()
    },
    onError: (e) => toast.error("The decision was not saved", { description: e.message }),
  })
  return (
    <form
      noValidate
      className="space-y-3.5"
      onSubmit={(e) => {
        e.preventDefault()
        if (needsReason && !note.trim()) { setError(true); return noteRef.current?.focus() }
        if (invalidCustom) { setDayError(true); return dayRef.current?.focus() }
        save.mutate()
      }}
    >
      <RadioGroup value={status} onValueChange={(v) => put({ status: v as TriageStatus })} aria-label="Decision" className="grid grid-cols-2 gap-2">
        {(Object.keys(TRIAGE) as TriageStatus[]).map((s) => (
          <Label key={s} className="flex items-start gap-2.5 rounded border bg-background p-2.5 leading-4 font-normal transition-colors hover:bg-hover has-data-checked:border-primary has-data-checked:bg-chosen">
            <RadioGroupItem value={s} className="mt-0.5" />
            <span className="min-w-0">
              <span className="block font-medium text-foreground">{TRIAGE[s].label}</span>
              <span className="mt-0.5 block text-[0.75rem] leading-4 text-muted-foreground">{TRIAGE[s].help}</span>
            </span>
          </Label>
        ))}
      </RadioGroup>
      <div className="grid grid-cols-2 gap-3">
        <div className="grid gap-1.5">
          <Label htmlFor={`${uid}-scope`}>Applies to</Label>
          <Select value={scope} onValueChange={(v) => { const seen = rules.find((r) => keyOf(r) === v); if (seen || exists) setForm(start(v)); else put({ scope: v }) }}>
            <SelectTrigger id={`${uid}-scope`} className="w-full"><SelectValue /></SelectTrigger>
            <SelectContent position="popper">
              <SelectItem value="global">Everywhere</SelectItem>
              {groups.map((g) => <SelectItem key={g} value={`group:${g}`}>Group {g}</SelectItem>)}
              {hosts.map((h) => <SelectItem key={h.id} value={`host:${h.id}`}>Only {h.name}</SelectItem>)}
              {targets.map(([id, name]) => <SelectItem key={id} value={`target:${id}`}>Only {name}</SelectItem>)}
              {others.map((r) => <SelectItem key={r.id} value={keyOf(r)}>{ruleScope(r)}</SelectItem>)}
            </SelectContent>
          </Select>
        </div>
        <div className="grid gap-1.5">
          <Label htmlFor={`${uid}-preset`}>Ends on</Label>
          <Select value={preset} onValueChange={(v) => { setDayError(false); put({ preset: v, rawExpiry: "", ...(v !== "custom" ? { day: "" } : {}) }) }}>
            <SelectTrigger id={`${uid}-preset`} className="w-full"><SelectValue /></SelectTrigger>
            <SelectContent position="popper">
              {EXPIRY_PRESETS.map(([v, l]) => <SelectItem key={v} value={v}>{l}</SelectItem>)}
            </SelectContent>
          </Select>
        </div>
      </div>
      {preset === "custom" && (
        <div className="grid gap-1.5">
          <Label htmlFor={`${uid}-day`}>Expiration date</Label>
          <Input ref={dayRef} id={`${uid}-day`} type="date" min={today} value={day} onChange={(e) => { setDayError(false); put({ day: e.target.value, rawExpiry: "" }) }} aria-invalid={dayError && invalidCustom} />
          <p className="text-critical empty:hidden">{dayError && invalidCustom ? "Choose today or a future date (expires at 23:59 UTC)." : ""}</p>
        </div>
      )}
      <div className="grid gap-1.5">
        <Label htmlFor={`${uid}-note`}>Reason</Label>
        <Textarea ref={noteRef} id={`${uid}-note`} rows={3} maxLength={2000} placeholder="Why this is the right call" value={note} aria-invalid={error && needsReason && !note.trim()} aria-describedby={`${uid}-note-error`} onChange={(e) => { put({ note: e.target.value }); setError(false) }} />
        <p id={`${uid}-note-error`} className="text-critical empty:hidden">{error && needsReason ? "Write a reason, so others know why this is not patched." : ""}</p>
      </div>
      <div className="flex items-center gap-2">
        <Button type="submit" disabled={save.isPending}>{save.isPending ? "Saving" : "Save decision"}</Button>
        {onDone && <Button type="button" variant="outline" onClick={onDone}>Cancel</Button>}
      </div>
    </form>
  )
}
