import { useEffect, useMemo, useRef, useState } from "react"
import { Link, useNavigate, useParams, useSearchParams } from "react-router"
import { keepPreviousData, useQuery } from "@tanstack/react-query"
import { Download, ShieldCheck, X } from "lucide-react"
import { DecisionForm, FindingDetail, FIX_STATE, RemoveRule, ruleScope } from "@/components/finding"
import { Chip, Empty, Exploited, GroupPick, Head, Inspector, KindIcon, Narrowed, Nothing, Notice, Paged, Pager, Pick, PickSeverity, Search, SevCells, SevHeads, SevTag, SideSheet, SortHead, Views, When, Workspace } from "@/components/parts"
import { Button } from "@/components/ui/button"
import { Checkbox } from "@/components/ui/checkbox"
import { useFilters, useMedia, usePaged, useSettled, type Filters } from "@/hooks"
import { cn } from "@/lib/utils"
import { qs, type FindingRow, type TriageRule } from "@/lib/api"
import { absolute } from "@/lib/shell"
import { countSeverity, DAY, everything, isActive, sevRank, useModel, type Finding, type Severity, type Vuln } from "@/lib/model"
import { date, epss, num, plural } from "@/lib/format"
import { TRIAGE } from "@/lib/store"

const STATUS: [string, string][] = [["active", "Open and acknowledged"], ["open", "Open"], ["acknowledged", "Acknowledged"], ["ignored", "Risk accepted"], ["false_positive", "False positive"], ["all", "Every status"]]
const NEW: [string, string][] = [["7", "New in 7 days"], ["30", "New in 30 days"], ["90", "New in 90 days"]]
const ECO: Record<string, string> = { deb: "Debian and Ubuntu", apk: "Alpine", rpm: "RPM", python: "Python", npm: "npm", "go-module": "Go", "java-archive": "Java", gem: "Ruby", binary: "Binaries" }
// The names the server uses, so the CSV export takes the same filters.
const KEYS = ["q", "status", "severity", "fix", "kev", "new_days", "host_id", "target_id", "pkg_type", "pkg_name", "pkg_version", "group", "location"]
const SIZE = 100

export function FindingsPage() {
  const view = useSearchParams()[0].get("view") ?? ""
  return view === "exceptions" ? <Exceptions /> : view === "hosts" ? <ByHost /> : view === "locations" ? <ByLocation /> : view === "places" ? <Places /> : <List />
}

/** The filters every view shares, applied to single findings as the server does. */
function useNarrowed(f: Filters) {
  const { findings } = useModel()
  const key = KEYS.map(f.get).join("\n")
  // Full descriptions stay on the server, so it does the text search; host
  // and image names are matched here on top.
  const text = useSettled(f.get("q").trim())
  const hits = useQuery({ queryKey: ["search", text], queryFn: async () => new Set((await everything<FindingRow>("/findings", { q: text, status: "all" })).map((x) => x.id)), enabled: text !== "", placeholderData: keepPreviousData }).data
  return useMemo(() => {
    const [q, status, severity, fix, kev, days, host, target, type, name, version, group, location] = KEYS.map(f.get)
    const words = q.trim().toLowerCase()
    const since = days ? Date.now() - Number(days) * DAY : 0
    return findings.filter((x) =>
      (status === "all" || (status === "active" ? isActive(x.status) : x.status === status)) && (!severity || severity.split(",").includes(x.adv.severity)) && (!fix || x.row.fix_state === fix) && (!kev || x.adv.kev) && x.firstSeen >= since &&
      (!host || x.host.id === Number(host)) && (!target || x.row.target_id === Number(target)) && (!type || x.row.pkg_type === type) && (!name || x.row.pkg_name === name) && (!version || x.row.pkg_version === version) && (!group || x.host.group === group) && (!location || x.row.location === location) &&
      (!words || hits?.has(x.id) || `${x.adv.id}\n${x.adv.label}\n${x.adv.title}\n${x.row.pkg_name}\n${x.host.name}\n${x.row.target_name}`.toLowerCase().includes(words)))
  }, [findings, key, hits])
}
const DEFAULTS = { status: "active", sort: "severity" }

/** Title, filters and views; switching the view keeps the filters. */
function Top({ f, on, rows, note }: { f: Filters; on: string; rows: Finding[]; note: string }) {
  const { hosts, findings, partial } = useModel()
  const [sp] = useSearchParams()
  // On a phone the filters used less often wait behind a button.
  const [more, setMore] = useState(false)
  const extra = ["fix", "status", "new_days", "host_id", "pkg_type", "group"].filter((k) => sp.get(k)).length
  const rules = usePaged<TriageRule>("/triage", { size: 1 })
  const types = useMemo(() => [...Map.groupBy(findings.filter((x) => isActive(x.status)), (x) => x.row.pkg_type)].sort((a, b) => b[1].length - a[1].length), [findings])
  const pick = (k: string, any: string, options: [string, string][], label: string) => <Pick label={label} value={f.get(k) || "any"} idle="any" onChange={(v) => f.set({ [k]: v === "any" ? "" : v })} options={[["any", any], ...options]} />
  const to = (view: string) => { const n = new URLSearchParams([...sp].filter(([k]) => KEYS.includes(k))); if (view) n.set("view", view); return `/findings?${n}` }
  const target = f.get("target_id") && findings.find((x) => x.row.target_id === Number(f.get("target_id")))
  const csv = `/api/v1/vulnerabilities/export.csv${qs(Object.fromEntries(KEYS.map((k) => [k, k === "severity" ? f.get(k).split(",").filter(Boolean).map((s) => s[0].toUpperCase() + s.slice(1)).join(",") : k === "kev" && f.get(k) ? "true" : f.get(k)])))}`
  return (
    <Head title="Findings" note={note} end={rows.length > 0 && <Button asChild variant="outline"><a href={csv} download><Download /> Export CSV</a></Button>}>
      <Search id="finding-search" value={f.get("q")} onChange={(q) => f.set({ q })} label="CVE, package, host or words" />
      <Chip on={Boolean(f.get("kev"))} onChange={(c) => f.set({ kev: c ? "true" : "" })}><Exploited label={null} /> Exploited only</Chip>
      <PickSeverity value={f.get("severity")} onChange={(severity) => f.set({ severity })} />
      <Button variant="outline" className="md:hidden" aria-expanded={more} onClick={() => setMore(!more)}>{more ? "Fewer filters" : `More filters${extra ? ` (${extra})` : ""}`}</Button>
      <div className={cn("contents", !more && "max-md:hidden")}>
        {pick("fix", "Any fix state", Object.entries(FIX_STATE), "Fix state")}
        <Pick label="Status" value={f.get("status")} idle="active" onChange={(status) => f.set({ status })} options={STATUS} />
        {pick("new_days", "Any age", NEW, "First seen")}
        {hosts.length > 1 && pick("host_id", "Any host", hosts.map((h) => [String(h.id), h.name]), "Host")}
        {types.length > 1 && pick("pkg_type", "Any ecosystem", types.map(([t, xs]) => [t, `${ECO[t] ?? t} (${num(xs.length)})`]), "Ecosystem")}
        <GroupPick value={f.get("group")} onChange={(group) => f.set({ group })} />
      </div>
      {f.get("pkg_name") && <Narrowed onClear={() => f.set({ pkg_name: "", pkg_version: "" })}>{f.get("pkg_name")} {f.get("pkg_version")}</Narrowed>}
      {target && <Narrowed onClear={() => f.set({ target_id: "" })}>{target.row.target_name === "/" ? target.host.name : target.row.target_name}</Narrowed>}
      {f.get("location") && <Narrowed onClear={() => f.set({ location: "" })}>{absolute(f.get("location"))}</Narrowed>}
      {f.any(KEYS) && <Button variant="ghost" className="text-muted-foreground" onClick={() => f.clear(KEYS)}><X /> Clear</Button>}
      {partial && <div className="w-full"><Notice title="Showing the first 20,000 findings">Client-side counts are capped at 20,000 rows. Use filters or Export CSV for complete results.</Notice></div>}
      <Views label="Views" items={[
        { to: to(""), label: "Vulnerabilities", count: on === "" || on === "places" ? new Set(rows.map((x) => x.adv.id)).size : undefined, on: on === "" },
        { to: to("places"), label: "Every place", count: on === "" || on === "places" ? rows.length : undefined, on: on === "places" },
        { to: to("hosts"), label: "By host", on: on === "hosts" },
        { to: to("locations"), label: "By file", on: on === "locations" },
        { to: "/findings?view=exceptions", label: "Exceptions", count: rules.data?.total, on: on === "exceptions" },
      ]} />
    </Head>
  )
}
const pageOf = (f: Filters, n: number) => Math.min(f.page, Math.max(1, Math.ceil(n / SIZE)))
const cut = <T,>(rows: T[], page: number) => rows.slice((page - 1) * SIZE, page * SIZE)
const flip = (f: Filters, first = "desc") => ((f.get("order") || first) === "asc" ? -1 : 1)

interface Row { v: Vuln; fs: Finding[]; hosts: string[]; packages: string[]; seen: number; fixable: boolean }
const BY: Record<string, (a: Row, b: Row) => number> = {
  severity: (a, b) => Number(b.v.adv.kev) - Number(a.v.adv.kev) || sevRank(b.v.adv.severity) - sevRank(a.v.adv.severity) || b.v.adv.epss - a.v.adv.epss,
  id: (a, b) => b.v.adv.label.localeCompare(a.v.adv.label, "en", { numeric: true }),
  package: (a, b) => b.packages[0].localeCompare(a.packages[0]),
  cvss: (a, b) => b.v.adv.cvss - a.v.adv.cvss,
  epss: (a, b) => b.v.adv.epss - a.v.adv.epss,
  risk: (a, b) => b.v.adv.risk - a.v.adv.risk,
  places: (a, b) => b.fs.length - a.fs.length,
  hosts: (a, b) => b.hosts.length - a.hosts.length,
  seen: (a, b) => b.seen - a.seen,
}

function List() {
  const { id } = useParams()
  const { vulns, vulnById } = useModel()
  const navigate = useNavigate()
  const [sp] = useSearchParams()
  const f = useFilters(DEFAULTS)
  const found = useNarrowed(f)
  const [picked, setPicked] = useState<string[]>([])
  const [bulk, setBulk] = useState(false)
  const wide = useMedia("(min-width: 1180px)")
  const wall = useMedia("(min-width: 2400px)")
  const [by, order] = [f.get("sort"), f.get("order")]

  const items = useMemo(() => {
    const rows = [...Map.groupBy(found, (x) => x.adv.id)].map(([vid, fs]): Row => ({ v: vulnById.get(vid)!, fs, hosts: [...new Set(fs.map((x) => x.host.name))], packages: [...new Set(fs.map((x) => x.row.pkg_name))], seen: Math.min(...fs.map((x) => x.firstSeen)), fixable: fs.some((x) => x.fixId) }))
    const compare = BY[by] ?? BY.severity
    return rows.sort((a, b) => flip(f) * compare(a, b) || BY.severity(a, b))
  }, [found, by, order])
  const page = pageOf(f, items.length)
  const rows = cut(items, page)

  const selected = id ? (vulnById.get(id) ?? vulns.find((v) => v.adv.label === id || v.adv.aliases.includes(id))) : wide ? rows[0]?.v : undefined
  // Navigation renders as a transition, so held-down keys outrun `id`; the
  // cursor is what the keyboard moves.
  const cursor = useRef(selected?.adv.id)
  useEffect(() => { cursor.current = selected?.adv.id }, [selected])
  const open = (vid?: string, at = page) => {
    cursor.current = vid
    const search = new URLSearchParams(sp)
    if (at > 1) search.set("page", String(at))
    else search.delete("page")
    navigate({ pathname: vid ? `/findings/${encodeURIComponent(vid)}` : "/findings", search: search.toString() }, { replace: Boolean(id) })
  }
  const pick = (vid: string) => setPicked((p) => (p.includes(vid) ? p.filter((x) => x !== vid) : [...p, vid]))

  // J and K move, X picks, / searches. Never while typing.
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if (e.metaKey || e.ctrlKey || e.altKey || (e.target as HTMLElement).closest("input, textarea, [role=dialog], [role=combobox], [role=listbox], [role=radiogroup], [role=menu]")) return
      if (e.key === "/") { e.preventDefault(); return document.getElementById("finding-search")?.focus() }
      if (e.key === "x" && cursor.current) return pick(cursor.current)
      const step = e.key === "j" ? 1 : e.key === "k" ? -1 : 0
      if (!step) return
      const at = items.findIndex((r) => r.v.adv.id === cursor.current) + step
      const next = items[at]?.v
      if (!next) return
      open(next.adv.id, Math.floor(at / SIZE) + 1)
      requestAnimationFrame(() => document.getElementById(`row-${next.adv.id}`)?.scrollIntoView({ block: "nearest" }))
    }
    window.addEventListener("keydown", onKey)
    return () => window.removeEventListener("keydown", onKey)
  })

  const pickedVulns = picked.flatMap((x) => vulnById.get(x) ?? [])
  const endBulk = () => { setBulk(false); setPicked([]) }
  const names = pickedVulns.map((v) => v.adv.label)
  const bulkForm = <Inspector key="bulk" title={`Decide on ${pickedVulns.length} at once`} note={names.length > 6 ? `${names.slice(0, 6).join(", ")} and ${names.length - 6} more` : names.join(", ")}><div className="mt-5"><DecisionForm vulns={pickedVulns} onDone={endBulk} /></div></Inspector>

  return (
    <Workspace
      label="Details"
      panel={bulk && pickedVulns.length ? bulkForm : selected ? <FindingDetail key={selected.adv.id} vuln={selected} /> : <Nothing>{id ? `${id} is not on any host.` : "Pick a vulnerability to see its details."}</Nothing>}
      head={<Top f={f} on="" rows={found} note={`${plural(items.length, "vulnerability", "vulnerabilities")} in ${plural(found.length, "place")}`} />}
    >
      {!vulns.length ? <Empty icon={<ShieldCheck />} title="No findings">The last scan of every host came back clean.</Empty> : rows.length ? (
        <table className="tbl max-md:[&_.wide]:hidden">
          <thead>
            <tr>
              <th className="w-12"><Checkbox aria-label="Pick this page" checked={rows.every((r) => picked.includes(r.v.adv.id)) ? true : rows.some((r) => picked.includes(r.v.adv.id)) ? "indeterminate" : false} onCheckedChange={(c) => { const pageIds = new Set(rows.map((r) => r.v.adv.id)); setPicked(c === true ? [...new Set([...picked, ...pageIds])] : picked.filter((x) => !pageIds.has(x))) }} /></th>
              <SortHead {...f.sort("id")}>Vulnerability</SortHead>
              <SortHead className="wide" {...f.sort("package", "asc")}>Package</SortHead>
              <SortHead {...f.sort("severity")}>Severity</SortHead>
              <SortHead className="n hidden 2xl:table-cell" {...f.sort("cvss")}>CVSS</SortHead>
              <SortHead className="wide n" {...f.sort("epss")}>Likelihood</SortHead>
              <SortHead className="wide n" {...f.sort("risk")}>Risk</SortHead>
              <SortHead className="n hidden 2xl:table-cell" {...f.sort("hosts")}>Hosts</SortHead>
              <SortHead className="wide n" {...f.sort("places")}>Places</SortHead>
              <SortHead className="n hidden desk:table-cell" {...f.sort("seen")}>First seen</SortHead>
              {wall && <th className="pl-8!">On</th>}
            </tr>
          </thead>
          <tbody>
            {rows.map(({ v, fs, hosts, packages, seen, fixable }) => (
              <tr key={v.adv.id} id={`row-${v.adv.id}`} data-on={wide && selected?.adv.id === v.adv.id} onClick={() => open(v.adv.id)} className="cursor-default">
                <td onClick={(e) => e.stopPropagation()}><Checkbox checked={picked.includes(v.adv.id)} onCheckedChange={() => pick(v.adv.id)} aria-label={`Pick ${v.adv.label}`} /></td>
                <td className="py-2!">
                  <button type="button" aria-current={selected?.adv.id === v.adv.id || undefined} onClick={(e) => { e.stopPropagation(); open(v.adv.id) }} className="line-clamp-2 rounded text-left leading-snug font-medium [overflow-wrap:anywhere] outline-none focus-visible:ring-2 focus-visible:ring-ring/50">{v.adv.title}{v.adv.kev && <Exploited className="ml-1.5" />}</button>
                  <span className="block text-xs text-muted-foreground">{v.adv.label}<span className="md:hidden">, {epss(v.adv.epss)} likelihood</span>{v.open > 0 && !fixable && ", no fix to install"}{fs[0].status !== "open" && `, ${TRIAGE[fs[0].status].label.toLowerCase()}`}</span>
                </td>
                <td className="wide text-muted-foreground"><span className="block max-w-40 truncate 2xl:max-w-60" title={packages.join(", ")}>{packages[0]}{packages.length > 1 && ` +${packages.length - 1}`}</span></td>
                <td><SevTag s={v.adv.severity} className="w-18" /></td>
                <td className="n hidden text-muted-foreground 2xl:table-cell">{v.adv.cvss ? v.adv.cvss.toFixed(1) : ""}</td>
                <td className={cn("wide n", v.adv.epss >= 0.5 ? "font-semibold" : v.adv.epss < 0.05 && "text-muted-foreground")} title={v.adv.epssPct ? `Higher than ${Math.min(99, Math.floor(v.adv.epssPct * 100))}% of all known vulnerabilities` : undefined}>{epss(v.adv.epss)}</td>
                <td className="wide n text-muted-foreground">{v.adv.risk ? v.adv.risk.toFixed(1) : ""}</td>
                <td className="n hidden 2xl:table-cell" title={hosts.join(", ")}>{num(hosts.length)}</td>
                <td className="wide n">{num(fs.length)}</td>
                <td className="n hidden whitespace-nowrap text-muted-foreground desk:table-cell"><When t={seen} /></td>
                {wall && <td className="pl-8! text-muted-foreground"><span className="block max-w-80 truncate" title={hosts.join(", ")}>{hosts.join(", ")}</span></td>}
              </tr>
            ))}
          </tbody>
        </table>
      ) : <Nothing onReset={() => f.clear(KEYS)}>No vulnerability matches.</Nothing>}
      {picked.length > 0 && !bulk && (
        <div className="sticky bottom-14 z-20 mx-auto mb-4 flex w-fit animate-in items-center gap-2 rounded-xl bg-primary py-1.5 pr-1.5 pl-4 text-primary-foreground shadow-float duration-200 fade-in slide-in-from-bottom-3 max-lg:fixed max-lg:inset-x-0 max-lg:mb-0">
          <span className="mr-2 font-medium">{picked.length} picked</span>
          <Button variant="secondary" onClick={() => setBulk(true)}>Decide on these</Button>
          <Button variant="ghost" size="icon" className="hover:bg-white/12 hover:text-current dark:hover:bg-black/10" aria-label="Unpick all" onClick={endBulk}><X /></Button>
        </div>
      )}
      <Pager total={items.length} page={page} size={SIZE} onPage={(p) => f.set({ page: String(p) })} />
      <SideSheet open={!wide && Boolean(id && selected)} onOpenChange={(o) => !o && open()} title={selected?.adv.label ?? "Details"}>{selected && <FindingDetail key={selected.adv.id} vuln={selected} />}</SideSheet>
      <SideSheet open={!wide && bulk && pickedVulns.length > 0} onOpenChange={setBulk} title="Decide on several">{bulkForm}</SideSheet>
    </Workspace>
  )
}

const PLACE_BY: Record<string, (a: Finding, b: Finding) => number> = {
  severity: (a, b) => Number(b.adv.kev) - Number(a.adv.kev) || sevRank(b.adv.severity) - sevRank(a.adv.severity) || b.adv.epss - a.adv.epss,
  id: (a, b) => b.adv.label.localeCompare(a.adv.label, "en", { numeric: true }),
  package: (a, b) => b.row.pkg_name.localeCompare(a.row.pkg_name),
  epss: (a, b) => b.adv.epss - a.adv.epss,
  host: (a, b) => b.host.name.localeCompare(a.host.name) || b.row.target_name.localeCompare(a.row.target_name),
  seen: (a, b) => b.firstSeen - a.firstSeen,
}
/** One row per installed package and vulnerability. */
function Places() {
  const f = useFilters(DEFAULTS)
  const found = useNarrowed(f)
  const compare = PLACE_BY[f.get("sort")] ?? PLACE_BY.severity
  const all = [...found].sort((a, b) => flip(f) * compare(a, b) || PLACE_BY.severity(a, b))
  const page = pageOf(f, all.length)
  return (
    <Workspace head={<Top f={f} on="places" rows={found} note={`${plural(found.length, "place")} where a vulnerable package is installed`} />}>
      {!all.length ? <Nothing onReset={() => f.clear(KEYS)}>Nothing matches.</Nothing> : (
        <div className="max-lg:overflow-x-auto"><table className="tbl max-md:[&_.wide]:hidden">
          <thead><tr><SortHead {...f.sort("id")}>Vulnerability</SortHead><SortHead {...f.sort("severity")}>Severity</SortHead><SortHead {...f.sort("package", "asc")}>Package</SortHead><th className="wide">Fixed in</th><SortHead className="wide n" {...f.sort("epss")}>Likelihood</SortHead><SortHead className="wide" {...f.sort("host", "asc")}>Host</SortHead><th className="hidden desk:table-cell">File</th><SortHead className="wide" {...f.sort("seen")}>First seen</SortHead><th className="wide">Status</th></tr></thead>
          <tbody>{cut(all, page).map((x) => (
            <tr key={x.id}>
              <td className="whitespace-nowrap"><Link to={`/findings/${encodeURIComponent(x.adv.id)}?status=all`} title={x.adv.title} className="font-medium hover:underline">{x.adv.label}</Link>{x.adv.kev && <Exploited className="ml-1.5" />}</td>
              <td><SevTag s={x.adv.severity} className="w-18" /></td>
              <td className="[overflow-wrap:anywhere]">{x.row.pkg_name}<span className="block text-xs text-muted-foreground">{x.row.pkg_version}, {x.row.pkg_type}</span></td>
              <td className="wide text-muted-foreground"><span className="line-clamp-2 max-w-56 [overflow-wrap:anywhere]" title={x.row.fix_versions}>{x.row.fix_versions || FIX_STATE[x.row.fix_state]}</span></td>
              <td className="wide n">{epss(x.adv.epss)}</td>
              <td className="wide"><Link to={`/hosts/${x.host.id}`} className="hover:underline">{x.host.name}</Link>{x.row.target_name !== "/" && <span className="block text-xs text-muted-foreground [overflow-wrap:anywhere]">{x.row.target_name}</span>}</td>
              <td className="hidden max-w-72 text-muted-foreground [overflow-wrap:anywhere] desk:table-cell">{x.row.location && absolute(x.row.location)}</td>
              <td className="wide whitespace-nowrap text-muted-foreground"><When t={x.firstSeen} /></td>
              <td className="wide whitespace-nowrap text-muted-foreground">{TRIAGE[x.status].label}</td>
            </tr>
          ))}</tbody>
        </table></div>
      )}
      <Pager total={all.length} page={page} size={SIZE} onPage={(p) => f.set({ page: String(p) })} />
    </Workspace>
  )
}

const vulnCount = (fs: Finding[]) => new Set(fs.map((x) => x.adv.id)).size
const maxRisk = (fs: Finding[]) => Math.max(...fs.map((x) => x.adv.risk))
const newest = (fs: Finding[]) => Math.max(...fs.map((x) => x.firstSeen))
const GROUP_BY: Record<string, (a: Finding[], b: Finding[]) => number> = {
  severity: (a, b) => { const [x, y] = [countSeverity(a), countSeverity(b)]; return (["critical", "high", "medium"] as Severity[]).reduce((d, s) => d || y[s] - x[s], 0) || b.length - a.length },
  name: (a, b) => b[0].host.name.localeCompare(a[0].host.name) || b[0].row.location.localeCompare(a[0].row.location),
  file: (a, b) => b[0].row.location.localeCompare(a[0].row.location),
  vulns: (a, b) => vulnCount(b) - vulnCount(a),
  places: (a, b) => b.length - a.length,
  risk: (a, b) => maxRisk(b) - maxRisk(a),
  seen: (a, b) => newest(b) - newest(a),
}
const arrange = (f: Filters, groups: Finding[][]) => { const c = GROUP_BY[f.get("sort")] ?? GROUP_BY.severity; return groups.sort((a, b) => flip(f) * c(a, b) || GROUP_BY.severity(a, b)) }
/** Keep the other filters when going from a group to its findings. */
const useDrill = () => { const [sp] = useSearchParams(); return (patch: Record<string, string | number>) => { const n = new URLSearchParams([...sp].filter(([k]) => KEYS.includes(k))); for (const [k, v] of Object.entries(patch)) n.set(k, String(v)); return `/findings?${n}` } }

function ByHost() {
  const f = useFilters(DEFAULTS)
  const found = useNarrowed(f)
  const drill = useDrill()
  const rows = arrange(f, [...Map.groupBy(found, (x) => x.host.id).values()])
  return (
    <Workspace head={<Top f={f} on="hosts" rows={found} note={`On ${plural(rows.length, "host")}`} />}>
      {!rows.length ? <Nothing onReset={() => f.clear(KEYS)}>No host matches.</Nothing> : (
        <div className="max-lg:overflow-x-auto"><table className="tbl max-md:[&_.wide]:hidden">
          <thead><tr><SortHead {...f.sort("name", "asc")}>Host</SortHead><th className="wide">Group</th><SevHeads /><SortHead className="n" {...f.sort("vulns")}>Vulnerabilities</SortHead><SortHead className="n wide" {...f.sort("places")}>Places</SortHead><th className="n wide">Fixable</th><th className="n wide">Exploited</th><SortHead className="n wide" {...f.sort("risk")}>Highest risk</SortHead><SortHead className="n wide" {...f.sort("seen")}>Newest</SortHead><th><span className="sr-only">Open</span></th></tr></thead>
          <tbody>{rows.map((fs) => { const h = fs[0].host; const kev = vulnCount(fs.filter((x) => x.adv.kev)); return (
            <tr key={h.id}>
              <td><span className="flex items-center gap-2.5"><KindIcon kind={h.kind} /><Link to={drill({ host_id: h.id })} className="font-medium hover:underline">{h.name}</Link>{kev > 0 && <Exploited className="-ml-1" />}</span></td>
              <td className="wide text-muted-foreground">{h.group}</td><SevCells c={countSeverity(fs)} /><td className="n">{num(vulnCount(fs))}</td><td className="n wide">{num(fs.length)}</td><td className="n wide">{num(fs.filter((x) => x.fixId).length)}</td><td className="n wide">{kev || <span className="text-muted-foreground/50">0</span>}</td><td className="n wide">{maxRisk(fs).toFixed(1)}</td><td className="n wide whitespace-nowrap text-muted-foreground"><When t={newest(fs)} /></td>
              <td className="n"><Button asChild variant="ghost" size="sm"><Link to={`/hosts/${h.id}`}>Host page</Link></Button></td>
            </tr>
          ) })}</tbody>
        </table></div>
      )}
    </Workspace>
  )
}

function ByLocation() {
  const f = useFilters(DEFAULTS)
  const found = useNarrowed(f)
  const drill = useDrill()
  const rows = arrange(f, [...Map.groupBy(found, (x) => `${x.row.target_id}\n${x.row.location}`).values()])
  const page = pageOf(f, rows.length)
  return (
    <Workspace head={<Top f={f} on="locations" rows={found} note={`In ${plural(rows.length, "file")}`} />}>
      {!rows.length ? <Nothing onReset={() => f.clear(KEYS)}>No file matches.</Nothing> : (
        <div className="max-lg:overflow-x-auto"><table className="tbl max-md:[&_.wide]:hidden">
          <thead><tr><SortHead {...f.sort("file", "asc")}>File</SortHead><SortHead {...f.sort("name", "asc")}>Host</SortHead><th className="wide">Packages</th><SevHeads /><SortHead className="n wide" {...f.sort("vulns")}>Vulnerabilities</SortHead><SortHead className="n wide" {...f.sort("places")}>Places</SortHead><SortHead className="n wide" {...f.sort("risk")}>Highest risk</SortHead><SortHead className="n wide" {...f.sort("seen")}>Newest</SortHead></tr></thead>
          <tbody>{cut(rows, page).map((fs) => {
            const { row, host } = fs[0]
            const pkgs = [...new Set(fs.map((x) => x.row.pkg_name))]
            return (
              <tr key={`${row.target_id}${row.location}`}>
                <td className="[overflow-wrap:anywhere]">{row.location ? <Link className="font-medium hover:underline" to={drill({ target_id: row.target_id, location: row.location })}>{absolute(row.location)}</Link> : <span className="text-muted-foreground">No path reported</span>}{fs.some((x) => x.adv.kev) && <Exploited className="ml-1.5" />}</td>
                <td><Link to={`/hosts/${host.id}`} className="hover:underline">{host.name}</Link>{row.target_name !== "/" && <span className="block text-xs text-muted-foreground [overflow-wrap:anywhere]">{row.target_name}</span>}</td>
                <td className="wide text-muted-foreground"><span className="block max-w-60 truncate" title={pkgs.join(", ")}>{pkgs.length > 3 ? `${pkgs.slice(0, 2).join(", ")} and ${pkgs.length - 2} more` : pkgs.join(", ")}</span></td>
                <SevCells c={countSeverity(fs)} /><td className="n wide">{num(vulnCount(fs))}</td><td className="n wide">{num(fs.length)}</td><td className="n wide">{maxRisk(fs).toFixed(1)}</td><td className="n wide whitespace-nowrap text-muted-foreground"><When t={newest(fs)} /></td>
              </tr>
            )
          })}</tbody>
        </table></div>
      )}
      <Pager total={rows.length} page={page} size={SIZE} onPage={(p) => f.set({ page: String(p) })} />
    </Workspace>
  )
}

const EX = ["q", "scope", "status", "expired", "group", "host_id"]
function Exceptions() {
  const f = useFilters({ sort: "updated" })
  const { vulnById, hosts } = useModel()
  const size = 50
  const query = usePaged<TriageRule>("/triage", { q: f.get("q"), scope: f.get("scope"), status: f.get("status"), expired: f.get("expired"), group: f.get("group"), host_id: f.get("host_id"), page: f.page, size, sort: f.get("sort"), order: f.get("order") || "desc" })
  const pick = (k: string, any: string, options: [string, string][], label: string) => <Pick label={label} value={f.get(k) || "any"} idle="any" onChange={(v) => f.set({ [k]: v === "any" ? "" : v })} options={[["any", any], ...options]} />
  return (
    <Workspace head={
      <Head title="Findings" note="Decisions that change how findings count: accepted risks, false positives, and work in progress">
        <Search value={f.get("q")} onChange={(q) => f.set({ q })} label="CVE, reason or host" />
        {pick("status", "Any decision", (["acknowledged", "ignored", "false_positive", "open"] as const).map((s) => [s, TRIAGE[s].label]), "Decision")}
        {pick("scope", "Any scope", [["global", "Every host"], ["group", "One group"], ["host", "One host"], ["target", "One image"]], "Scope")}
        {pick("expired", "Any end date", [["false", "In force"], ["soon", "Ends within 7 days"], ["true", "Ended"]], "End date")}
        <GroupPick value={f.get("group")} onChange={(group) => f.set({ group })} />
        {hosts.length > 1 && pick("host_id", "Any host", hosts.map((h) => [String(h.id), h.name]), "Host")}
        {f.any(EX) && <Button variant="ghost" className="text-muted-foreground" onClick={() => f.clear(EX)}><X /> Clear</Button>}
        <Views label="Views" items={[{ to: "/findings", label: "Vulnerabilities", on: false }, { to: "/findings?view=places", label: "Every place", on: false }, { to: "/findings?view=hosts", label: "By host", on: false }, { to: "/findings?view=locations", label: "By file", on: false }, { to: "/findings?view=exceptions", label: "Exceptions", count: query.data?.total, on: true }]} />
      </Head>
    }>
      <Paged query={query} page={f.page} size={size} onPage={(p) => f.set({ page: String(p) })} empty={f.any(EX) ? <Nothing onReset={() => f.clear(EX)}>No exception matches.</Nothing> : <Empty icon={<ShieldCheck />} title="No exceptions" action={<Button asChild variant="outline"><Link to="/findings">Go to the vulnerabilities</Link></Button>}>Everything counts. When you accept a risk or dismiss a false positive, the decision is listed here with its reason and end date.</Empty>}>
        {(rows) => (
          <table className="tbl max-md:[&_.wide]:hidden">
            <thead><tr><SortHead {...f.sort("vuln_id", "asc")}>Vulnerability</SortHead><SortHead className="wide" {...f.sort("severity")}>Severity</SortHead><SortHead {...f.sort("status", "asc")}>Decision</SortHead><SortHead className="wide" {...f.sort("scope", "asc")}>Applies to</SortHead><th className="wide">Reason</th><SortHead {...f.sort("expiry", "asc")}>Ends</SortHead><SortHead className="wide" {...f.sort("updated")}>Changed</SortHead><th><span className="sr-only">Remove</span></th></tr></thead>
            <tbody>{rows.map((r) => {
              const adv = vulnById.get(r.vuln_id)?.adv
              const soon = r.expires_at && !r.expired && Date.parse(r.expires_at) - Date.now() < 7 * DAY
              return (
                <tr key={r.id} className={cn(r.expired && "text-muted-foreground")}>
                  <td className="py-2!"><Link to={`/findings/${encodeURIComponent(r.vuln_id)}?status=all`} className="line-clamp-1 font-medium [overflow-wrap:anywhere] hover:underline">{adv?.title ?? r.vuln_id}</Link><span className="text-xs text-muted-foreground">{adv?.label ?? r.vuln_id}{r.kev && <Exploited className="ml-1.5" />}</span></td>
                  <td className="wide"><SevTag s={r.severity.toLowerCase() as Severity} className="w-18" /></td>
                  <td className="whitespace-nowrap">{TRIAGE[r.status].label}</td>
                  <td className="wide">{ruleScope(r)}</td>
                  <td className="wide"><span className="line-clamp-2 max-w-96 [overflow-wrap:anywhere]" title={r.note}>{r.note || <span className="text-muted-foreground">None given</span>}</span></td>
                  <td className={cn("whitespace-nowrap", soon && "font-medium text-critical")}>{r.expires_at ? `${r.expired ? "Ended " : ""}${date(r.expires_at)}` : "No end date"}</td>
                  <td className="wide whitespace-nowrap text-muted-foreground"><When t={r.updated_at} /></td>
                  <td className="n"><RemoveRule rule={r} /></td>
                </tr>
              )
            })}</tbody>
          </table>
        )}
      </Paged>
    </Workspace>
  )
}
