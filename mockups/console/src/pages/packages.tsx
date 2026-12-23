import { useEffect, useState } from "react"
import { Link } from "react-router"
import { useQuery } from "@tanstack/react-query"
import { PackageSearch, X } from "lucide-react"
import { Chip, CopyButton, Exploited, Facts, Head, Inspector, Nothing, Paged, Pick, Search, Section, SevCells, SevHeads, sevText, Workspace, Narrowed, SortHead } from "@/components/parts"
import { Button } from "@/components/ui/button"
import { Input } from "@/components/ui/input"
import { useFilters, useMedia, usePaged } from "@/hooks"
import { api, type PackageInventoryRow, type PackageList } from "@/lib/api"
import { absolute } from "@/lib/shell"
import { useModel } from "@/lib/model"
import { num, plural } from "@/lib/format"
import { Empty, GroupPick, SideSheet } from "@/pages/patch"

const KEYS = ["q", "name", "version", "type", "group", "host_id", "target_id", "vulnerable"]
const SIZE = 50
const keyOf = (p: PackageInventoryRow) => `${p.pkg_type}|${p.name}|${p.version}|${p.purl}`
const counts = (p: PackageInventoryRow) => ({ critical: p.critical, high: p.high, medium: p.medium, low: p.low, negligible: p.negligible, unknown: p.unknown })

export function PackagesPage() {
  const { hosts } = useModel()
  const f = useFilters({ sort: "name" })
  const [pending, setPending] = useState(0)
  const [name, setName] = useState("")
  const [sheet, setSheet] = useState(false)
  const wide = useMedia("(min-width: 1180px)")
  const types = useQuery({ queryKey: ["ecosystems"], queryFn: () => api.get<string[]>("/packages/ecosystems") })
  const q = usePaged<PackageInventoryRow>("/packages", { q: f.get("q"), name: f.get("name"), target_id: f.get("target_id"), sort: f.get("sort"), order: f.get("order") || (f.get("sort") === "name" ? "asc" : "desc"), version: f.get("version"), pkg_type: f.get("type"), group: f.get("group"), host_id: f.get("host_id"), vulnerable: f.get("vulnerable") ? "true" : "", page: f.page, size: SIZE }, { live: pending ? 5_000 : 60_000 })
  const index = (q.data as PackageList | undefined)?.index_status
  useEffect(() => setPending(index?.pending ?? 0), [index?.pending])
  const rows = q.data?.items ?? []
  const sel = rows.find((p) => keyOf(p) === name) ?? rows[0]
  const pick = (k: string, any: string, options: [string, string][], label: string) => <Pick label={label} value={f.get(k) || "any"} idle="any" onChange={(v) => f.set({ [k]: v === "any" ? "" : v })} options={[["any", any], ...options]} />
  const detail = sel && <Detail key={keyOf(sel)} p={sel} />
  const show = (p: PackageInventoryRow) => { setName(keyOf(p)); if (!wide) setSheet(true) }

  return (
    <Workspace
      label="Where it runs"
      panel={detail ?? <Nothing>Nothing to show.</Nothing>}
      head={
        <Head title="Packages" note={<>{q.data ? plural(q.data.total, "package") : "Packages"} on your hosts and in their images, with findings or without{index && index.pending > 0 && `. ${index.pending ? `${plural(index.pending, "list")} still being read` : ""}`}{index && index.failed > 0 && <>. <Link className="link font-medium text-critical" to="/activity/logs?level=error,warn">{plural(index.failed, "list")}</Link> could not be read</>}</>}>
          <Search value={f.get("q")} onChange={(v) => f.set({ q: v })} label="Name, version, PURL or host" />
          <Input value={f.get("version")} onChange={(e) => f.set({ version: e.target.value })} placeholder="Exact version" aria-label="Exact version" className="w-36" />
          {(types.data?.length ?? 0) > 1 && pick("type", "Any ecosystem", types.data!.map((t) => [t, t]), "Ecosystem")}
          <GroupPick value={f.get("group")} onChange={(group) => f.set({ group })} />
          {hosts.length > 1 && pick("host_id", "Any host", hosts.map((h) => [String(h.id), h.name]), "Host")}
          <Chip on={Boolean(f.get("vulnerable"))} onChange={(on) => f.set({ vulnerable: on ? "1" : "" })}>With findings</Chip>
          {f.get("name") && <Narrowed onClear={() => f.set({ name: "" })}>{f.get("name")}</Narrowed>}
          {f.get("target_id") && <Narrowed onClear={() => f.set({ target_id: "" })}>One package list</Narrowed>}
          {f.any(KEYS) && <Button variant="ghost" className="text-muted-foreground" onClick={() => f.clear(KEYS)}><X /> Clear</Button>}
        </Head>
      }
    >
      <Paged query={q} page={f.page} size={SIZE} onPage={(p) => f.set({ page: String(p) })} empty={f.any(KEYS) ? <Nothing onReset={() => f.clear(KEYS)}>No host runs a package like that.</Nothing> : <Empty icon={<PackageSearch />} title="No package lists yet">They arrive with the first report of each host.</Empty>}>
        {(rows) => (
          <table className="tbl max-md:[&_.wide]:hidden">
            <thead><tr><SortHead {...f.sort("name", "asc")}>Package</SortHead><SortHead {...f.sort("version")}>Version</SortHead><SortHead className="wide" {...f.sort("type", "asc")}>Type</SortHead><SortHead className="n wide" {...f.sort("hosts")}>Hosts</SortHead><th className="hidden desk:table-cell">On</th><SevHeads /><SortHead className="n wide" {...f.sort("vulns")}>All</SortHead></tr></thead>
            <tbody>{rows.map((p) => {
              const on = wide && sel && keyOf(sel) === keyOf(p)
              return (
                <tr key={keyOf(p)} data-on={on} onClick={() => show(p)} className="cursor-default">
                  <td><button type="button" aria-current={on || undefined} onClick={(e) => { e.stopPropagation(); show(p) }} className="rounded text-left font-medium [overflow-wrap:anywhere] outline-none focus-visible:ring-2 focus-visible:ring-ring/50">{p.name}</button>{p.kev > 0 && <Exploited className="ml-1.5" />}</td>
                  <td className="text-muted-foreground [overflow-wrap:anywhere]">{p.version}</td><td className="wide text-muted-foreground">{p.pkg_type}</td><td className="n wide" title={`${p.targets.length} ${p.targets.length === 1 ? "place" : "places"}`}>{num(p.hosts)}</td>
                  <td className="hidden text-muted-foreground desk:table-cell"><span className="block max-w-72 truncate">{[...new Set(p.targets.map((t) => t.host_name))].join(", ")}</span></td>
                  <SevCells c={counts(p)} /><td className="n wide">{num(p.total)}</td>
                </tr>
              )
            })}</tbody>
          </table>
        )}
      </Paged>
      <SideSheet open={sheet && !wide} onOpenChange={setSheet} title="Selected package">{detail}</SideSheet>
    </Workspace>
  )
}

function Detail({ p }: { p: PackageInventoryRow }) {
  return (
    <Inspector title={<span className="[overflow-wrap:anywhere]">{p.name}</span>} note={p.version} actions={p.vulns > 0 ? <Button asChild variant="outline"><Link to={`/findings?${new URLSearchParams({ pkg_name: p.name, pkg_version: p.version, pkg_type: p.pkg_type })}`}>See its findings</Link></Button> : undefined}>
      <Facts className="mt-3" rows={[["Type", p.pkg_type], ["Findings", p.total ? `${num(p.total)}: ${sevText(counts(p))}` : "None"]]} />
      <Section title={`In ${plural(p.targets.length, "place")}`}>
        <ul className="-mx-2">{p.targets.map((t) => <li key={t.id + t.location}><Link to={`/hosts/${t.host_id}`} className="block rounded-lg px-2 py-1.5 transition-colors outline-none hover:bg-hover focus-visible:ring-2 focus-visible:ring-ring/50"><span className="font-medium">{t.host_name}</span>{t.name !== "/" && <span className="text-muted-foreground [overflow-wrap:anywhere]"> in {t.name}</span>}{t.location && <span className="block text-xs text-muted-foreground [overflow-wrap:anywhere]">{absolute(t.location)}</span>}</Link></li>)}</ul>
      </Section>
      {p.purl && <Section title="Package URL" end={<CopyButton text={p.purl} label="Copy" variant="outline" size="sm" />}><p className="font-mono text-xs [overflow-wrap:anywhere]">{p.purl}</p></Section>}
    </Inspector>
  )
}
