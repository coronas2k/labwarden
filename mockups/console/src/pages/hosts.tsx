import { Link, useNavigate } from "react-router"
import { Plus, Unplug, X } from "lucide-react"
import { Exploited, Head, Health, HEALTH, KIND, KindIcon, Nothing, Pick, Search, SevCells, SevHeads, Workspace, SortHead, When } from "@/components/parts"
import { Button } from "@/components/ui/button"
import { useFilters, useMedia } from "@/hooks"
import { cn } from "@/lib/utils"
import type { EOLInfo, HostRow } from "@/lib/api"
import { useQuery } from "@tanstack/react-query"
import { api } from "@/lib/api"
import { agentOutdated, countSeverity, distroName, osName, useModel, useSystem, type EolOverview } from "@/lib/model"
import { ago, date, num, plural, span } from "@/lib/format"
import { useStore } from "@/lib/store"
import { Empty, GroupPick } from "@/pages/patch"

const ended = (h: HostRow) => h.eol?.state === "eol" || (h.eol_targets ?? 0) > 0
const ending = (h: HostRow) => h.eol?.state === "approaching" || (h.eol_approaching_targets ?? 0) > 0
const BY: Record<string, (a: HostRow, b: HostRow) => number> = {
  score: (a, b) => b.score - a.score,
  name: (a, b) => b.name.localeCompare(a.name),
  total: (a, b) => b.total - a.total,
  targets: (a, b) => b.targets - a.targets,
  seen: (a, b) => b.last_seen.localeCompare(a.last_seen),
  health: (a, b) => Number(b.status !== "ok") - Number(a.status !== "ok"),
}
const month = (d: string) => date(d, { month: "short", year: "numeric" })
const KEYS = ["q", "group", "kind", "status", "eol"]

export const EolText = ({ eol }: { eol?: EOLInfo }) =>
  !eol?.eol_from ? <span className="text-muted-foreground">Not known</span> : eol.state === "eol" ? <span className="rounded-[0.3125rem] bg-critical-1 px-1.5 py-0.5 font-medium text-critical">Ended {month(eol.eol_from)}</span> : <span className={eol.state === "approaching" ? "font-medium" : "text-muted-foreground"}>{month(eol.eol_from)}</span>

export function HostsPage() {
  const { hosts, byHost } = useModel()
  const setAddHost = useStore((s) => s.setAddHost)
  const system = useSystem()
  const navigate = useNavigate()
  const f = useFilters({ by: "group", sort: "score" })
  const desk = useMedia("(min-width: 1800px)")
  const [q, group, kind, health, eol, by] = ["q", "group", "kind", "status", "eol", "by"].map(f.get)
  const compare = (BY[f.get("sort")] ?? BY.score)
  const order = f.get("order") || (f.get("sort") === "name" ? "asc" : "desc")
  const shown = hosts.filter((h) =>
    (!q || `${h.name} ${h.ip} ${h.os} ${h.group} ${h.notes}`.toLowerCase().includes(q.toLowerCase())) && (!group || h.group === group) && (!kind || h.kind === kind) && (!health || h.status === health) &&
    (!eol || (eol !== "approaching" && ended(h)) || (eol !== "eol" && ending(h)))).sort((a, b) => (order === "asc" ? -1 : 1) * compare(a, b) || a.name.localeCompare(b.name))
  const quiet = hosts.filter((h) => h.status !== "ok")
  const kinds = [...new Set(hosts.map((h) => h.kind))]
  const sections: [string, HostRow[]][] = by === "none" ? [["", shown]] : [...Map.groupBy(shown, (h) => (by === "kind" ? (KIND[h.kind] ?? h.kind) : h.group))].sort(([a], [b]) => a.localeCompare(b))
  const pick = (k: string, any: string, options: [string, string][], label: string) => <Pick label={label} value={f.get(k) || "any"} idle="any" onChange={(v) => f.set({ [k]: v === "any" ? "" : v })} options={[["any", any], ...options]} />

  if (!hosts.length) return <Workspace bodyClass="grid place-items-center"><Empty icon={<Unplug />} title="No host reports yet" action={<Button onClick={() => setAddHost(true)}><Plus /> Add host</Button>}>Install the agent on a machine or Docker host. It shows up here with its first report.</Empty></Workspace>
  return (
    <Workspace
      label="Operating system support"
      panelClass="min-[1180px]:hidden desk:block w-[38%] 2xl:w-[38%] wall:w-[38%]"
      panel={desk ? <Support /> : undefined}
      head={
        <Head title="Hosts" note={quiet.length ? <>{quiet.slice(0, 3).map((h, i) => <span key={h.id}>{i > 0 && " "}<Link className="link text-foreground" to={`/hosts/${h.id}`}>{h.name}</Link> {h.status === "stale" ? `last reported ${ago(h.last_seen)}.` : "fails its scans."}</span>)}{quiet.length > 3 && ` ${quiet.length - 3} more need a look.`}{quiet.length < hosts.length && ` The other ${hosts.length - quiet.length} report on time.`}</> : `${plural(hosts.length, "host")}, all reporting on time`}>
          <Search value={q} onChange={(v) => f.set({ q: v })} label="Name, IP, system or note" />
          <GroupPick value={group} onChange={(v) => f.set({ group: v })} />
          {kinds.length > 1 && pick("kind", "Any kind", kinds.map((k) => [k, KIND[k] ?? k]), "Kind")}
          {pick("status", "Any health", [["ok", "Reporting"], ["stale", "Silent"], ["failing", "Scan fails"]], "Health")}
          <Pick label="System support" value={eol === "any" ? "both" : eol || "idle"} idle="idle" onChange={(v) => f.set({ eol: v === "idle" ? "" : v === "both" ? "any" : v })} options={[["idle", "Any system support"], ["eol", "Support ended"], ["approaching", "Support ends soon"], ["both", "Ended or ends soon"]]} />
          <Pick label="Group by" value={by} idle="group" onChange={(v) => f.set({ by: v })} options={[["group", "Grouped by group"], ["kind", "Grouped by kind"], ["none", "Not grouped"]]} />
          {f.any(KEYS) && <Button variant="ghost" className="text-muted-foreground" onClick={() => f.clear(KEYS)}><X /> Clear</Button>}
        </Head>
      }
    >
      {!shown.length ? <Nothing onReset={() => f.clear(KEYS)}>No host matches.</Nothing> : (
        <div className="max-lg:overflow-x-auto">
          <table className="tbl min-w-[62rem] whitespace-nowrap">
            <thead><tr><SortHead {...f.sort("name", "asc")}>Host</SortHead><SevHeads sort={f.sort("score")} /><SortHead className="n" {...f.sort("total")}>All</SortHead><th className="pl-8!">System</th><th>Updates until</th><SortHead className="n" {...f.sort("targets")}>Lists</SortHead><th>Agent</th><SortHead {...f.sort("seen")}>Last report</SortHead></tr></thead>
            {sections.map(([name, hs]) => (
              <tbody key={name}>
                {name && <tr><th colSpan={11}>{name} <span className="ml-1 font-normal text-muted-foreground">{plural(hs.length, "host")}, {plural(hs.reduce((n, h) => n + (byHost.get(h.id)?.length ?? 0), 0), "finding")}</span></th></tr>}
                {hs.map((h) => {
                  const fs = byHost.get(h.id) ?? []
                  return (
                    <tr key={h.id} onClick={() => navigate(`/hosts/${h.id}`)} className="cursor-pointer">
                      <td><span className="flex items-center gap-2.5"><KindIcon kind={h.kind} /><Link to={`/hosts/${h.id}`} onClick={(e) => e.stopPropagation()} className="rounded font-medium outline-none focus-visible:ring-2 focus-visible:ring-ring/50">{h.name}</Link>{fs.some((x) => x.adv.kev) && <Exploited className="-ml-1" />}</span></td>
                      <SevCells c={countSeverity(fs)} />
                      <td className="n">{num(fs.length)}</td>
                      <td className="pl-8!" title={h.os}>{osName(h.os)}{h.ip && <span className="block text-xs text-muted-foreground">{h.ip}</span>}</td>
                      <td><span className="flex flex-col items-start gap-1">{(h.eol?.eol_from || !(h.eol_targets || h.eol_approaching_targets)) && <EolText eol={h.eol} />}{h.eol_targets ? <Link to={`/hosts/${h.id}?tab=targets`} onClick={(e) => e.stopPropagation()} className="rounded-[0.3125rem] bg-critical-1 px-1.5 py-0.5 font-medium text-critical hover:underline">{plural(h.eol_targets, "image")} past support</Link> : null}{h.eol_approaching_targets ? <Link to={`/hosts/${h.id}?tab=targets`} onClick={(e) => e.stopPropagation()} className="font-medium hover:underline">{plural(h.eol_approaching_targets, "image")} near the end</Link> : null}</span></td>
                      <td className="n" title="Package lists: the system itself and each image">{num(h.targets)}</td>
                      <td className="text-muted-foreground">{h.agent_version || "none"}{agentOutdated(h.agent_version, system.data?.agent_version) && <span className="text-foreground">, needs {system.data?.agent_version}</span>}</td>
                      <td><Health health={h.status}><span>{h.status !== "ok" && `${HEALTH[h.status]}, `}<When t={h.last_seen} /></span></Health>{h.interval_sec > 0 && <span className="block pl-3.5 text-xs text-muted-foreground">every {span(h.interval_sec).replace(/^1 /, "")}</span>}</td>
                    </tr>
                  )
                })}
              </tbody>
            ))}
          </table>
        </div>
      )}
      {!desk && !f.any(KEYS) && <div className="mt-6 border-t"><Support /></div>}
    </Workspace>
  )
}

// Support windows on one time axis: what has run out, what is next.
function Support() {
  const { hosts } = useModel()
  const q = useQuery({ queryKey: ["eol"], queryFn: () => api.get<EolOverview>("/eol") })
  const all = [...hosts.flatMap((h) => (h.eol?.eol_from ? [{ eol: h.eol, name: h.name }] : [])), ...(q.data?.targets ?? []).filter((t) => t.eol.eol_from).map((t) => ({ eol: t.eol, name: t.name }))]
  const rows = [...Map.groupBy(all, (x) => `${x.eol.product} ${x.eol.cycle}`).values()].map((xs) => ({ label: `${distroName(xs[0].eol.product)} ${xs[0].eol.cycle}`, end: Date.parse(xs[0].eol.eol_from!), names: [...new Set(xs.map((x) => x.name))] })).sort((a, b) => a.end - b.end)
  const now = Date.now()
  const year = new Date().getFullYear()
  const first = Math.min(year - 1, ...rows.map((r) => new Date(r.end).getFullYear()))
  const last = Math.max(year + 1, ...rows.map((r) => new Date(r.end).getFullYear() + 1))
  const [from, to] = [Date.UTC(first, 0), Date.UTC(last + 1, 0)]
  const x = (t: number) => Math.min(100, Math.max(0, ((t - from) / (to - from)) * 100))
  const years = Array.from({ length: last - first + 1 }, (_, i) => first + i)
  return (
    <section className="h-full overflow-auto px-5 pt-4 pb-10">
      <h2 className="text-base">Security updates by system</h2>
      <p className="text-muted-foreground">Of hosts and images, after endoflife.date</p>
      {!rows.length ? <p className="mt-6 text-muted-foreground">No host reports a system with a known end date.</p> : (
        <div className="relative mt-5 min-w-[36rem] pr-28 pl-44">
          <div className="relative h-7 text-xs text-muted-foreground">{years.map((y) => <span key={y} className="absolute" style={{ left: `${x(Date.UTC(y, 0))}%` }}>{y}</span>)}</div>
          <div className="relative">
            {years.map((y) => <span key={y} aria-hidden className="absolute inset-y-0 w-px bg-border" style={{ left: `${x(Date.UTC(y, 0))}%` }} />)}
            {rows.map((r) => {
              const over = r.end < now
              return (
                <div key={r.label} className="relative h-13">
                  <p className="absolute top-1.5 right-full w-44 pr-4 leading-tight"><span className="font-medium">{r.label}</span><span className="mt-0.5 block truncate text-xs text-muted-foreground" title={r.names.join(", ")}>{r.names.length > 2 ? plural(r.names.length, "system") : r.names.join(", ")}</span></p>
                  <span className="absolute top-2 left-0 h-6 rounded-[0.3125rem] bg-secondary" style={{ right: `${100 - x(r.end)}%` }} />
                  {over && <span className="absolute top-2 ml-0.5 h-6 rounded-[0.3125rem] bg-critical-2" style={{ left: `${x(r.end)}%`, right: `${100 - x(now)}%` }} />}
                  <span className={cn("absolute top-2 bg-card py-px pl-2.5 leading-6 whitespace-nowrap", over ? "font-medium text-critical" : "text-muted-foreground")} style={{ left: `calc(${x(over ? now : r.end)}% + 2px)` }}>{over ? `None since ${date(r.end, { month: "short", year: "numeric" })}` : date(r.end, { month: "short", year: "numeric" })}</span>
                </div>
              )
            })}
            <span className="absolute -top-1 -bottom-1 w-0.5 -translate-x-1/2 rounded-full bg-foreground" style={{ left: `${x(now)}%` }}><span className="absolute top-full left-1/2 mt-1 -translate-x-1/2 rounded-md bg-primary px-1.5 text-xs font-medium text-primary-foreground">Today</span></span>
          </div>
        </div>
      )}
    </section>
  )
}
