import { useEffect, useState, type ReactNode } from "react"
import { useQueryClient } from "@tanstack/react-query"
import { Link } from "react-router"
import { Layers, RefreshCw, X } from "lucide-react"
import { advisories, Chip, CopyButton, Exploited, Facts, Head, Inspector, Nothing, Pick, Search, Section, SevCells, SevHeads, Workspace, PickSeverity, SortHead, When } from "@/components/parts"
import { Button } from "@/components/ui/button"
import { Checkbox } from "@/components/ui/checkbox"
import { useAction, useFilters, useMedia } from "@/hooks"
import { cn } from "@/lib/utils"
import { api, ApiError, type ImageRow, type ImageStatus } from "@/lib/api"
import { imageKey, imageNewest, useChosen, useModel, useSystem, type Finding, imageMajor, imageScanned } from "@/lib/model"
import { ago, plural } from "@/lib/format"
import { useStore } from "@/lib/store"
import { Capped, Empty, fixView, SideSheet } from "@/pages/patch"

export const IMAGE_STATUS: Record<ImageStatus, { label: string; help: string }> = {
  outdated: { label: "Newer image available", help: "The tag points at a newer build, or a newer version exists" },
  local: { label: "Built here", help: "No registry to compare with. Rebuild it to pick up newer packages" },
  error: { label: "Check failed", help: "The registry could not be asked. The next check tries again" },
  not_found: { label: "Not in its registry", help: "The registry does not know this image, or it needs credentials" },
  unchecked: { label: "Not compared yet", help: "Its registry has not been asked, or is not on the server's list" },
  pinned: { label: "Pinned to one build", help: "Started from a digest, so it stays on exactly that build" },
  current: { label: "Up to date", help: "You run the newest build of this tag, and there is no newer version" },
}
type Shown = { i: ImageRow; fs: Finding[]; key: string }
const BY: Record<string, (a: Shown, b: Shown) => number> = {
  score: (a, b) => b.i.score - a.i.score,
  name: (a, b) => b.i.name.localeCompare(a.i.name),
  hosts: (a, b) => b.i.hosts.length - a.i.hosts.length,
  built: (a, b) => b.i.image_created.localeCompare(a.i.image_created),
  seen: (a, b) => b.i.first_seen.localeCompare(a.i.first_seen),
}
const ORDER = Object.keys(IMAGE_STATUS) as ImageStatus[]
const KEYS = ["q", "status", "registry", "host", "severity", "exploited", "vulnerable"]

export function ImagesPage() {
  const { images, active } = useModel()
  const system = useSystem()
  const fixes = useChosen()
  const { plan, togglePlan } = useStore()
  const f = useFilters({ sort: "score" })
  const qc = useQueryClient()
  const [name, setName] = useState("")
  const [sheet, setSheet] = useState(false)
  const wide = useMedia("(min-width: 1180px)")
  const [q, status, registry, host, severity, exploited, vulnerable] = KEYS.map(f.get)
  const of = (i: ImageRow) => { const ids = new Set(i.hosts.map((h) => h.target_id)); return active.filter((x) => ids.has(x.row.target_id)) }
  const all = images.map((i) => ({ i, fs: of(i), key: imageKey(i) }))
  const shown = all.filter(({ i, fs }) =>
    (!q || `${i.name} ${i.repository} ${i.tag} ${i.hosts.map((h) => `${h.name} ${h.containers.join(" ")}`).join(" ")}`.toLowerCase().includes(q.toLowerCase())) && (!status || i.status === status) && (!registry || i.registry === registry) && (!host || i.hosts.some((h) => h.name === host)) &&
    (!severity || fs.some((x) => severity.split(",").includes(x.adv.severity))) && (!exploited || fs.some((x) => x.adv.kev)) && (!vulnerable || fs.length > 0))
  const compare = BY[f.get("sort")] ?? BY.score
  shown.sort((a, b) => ((f.get("order") || (f.get("sort") === "name" ? "asc" : "desc")) === "asc" ? -1 : 1) * compare(a, b) || a.i.name.localeCompare(b.i.name))
  const sel = shown.find((x) => x.key === (name || f.get("image"))) ?? shown[0]
  const check = useAction(() => api.post("/images/check").catch((e) => { if (e instanceof ApiError && e.status === 409) return "busy"; throw e }), (r) => (r === "busy" ? "A check is already running" : "Check started. Results come in image by image"), "The check did not start")
  const ic = system.data?.image_check
  const checking = (system.data?.queue.image_checks ?? 0) > 0
  // Results come in image by image: follow them, and look once more at the end.
  useEffect(() => {
    const load = () => void qc.invalidateQueries({ queryKey: ["model"] })
    if (!checking) return
    const t = setInterval(load, 5_000)
    return () => { clearInterval(t); load() }
  }, [checking, qc])
  const uniq = (xs: string[]) => [...new Set(xs)].sort()
  const pick = (k: string, any: string, options: [string, string][], label: string) => <Pick label={label} value={f.get(k) || "any"} idle="any" onChange={(v) => f.set({ [k]: v === "any" ? "" : v })} options={[["any", any], ...options]} />
  const detail = sel && <ImageDetail key={sel.key} image={sel.i} findings={sel.fs} />

  return (
    <Workspace
      label="Selected image"
      panel={images.length ? (detail ?? <Nothing>Nothing to show.</Nothing>) : undefined}
      head={
        <Head title="Images" note={`${plural(images.length, "image")} in ${plural(images.reduce((n, i) => n + i.containers, 0), "running container")}`} end={ic && (ic.enabled ? (
          <div className="flex items-center gap-3"><span className="text-xs text-muted-foreground max-sm:hidden">{checking ? "Checking the registries" : ic.last_checked ? `Checked ${ago(ic.last_checked)}` : "Not checked yet"}</span><Button variant="outline" disabled={checking || check.isPending} onClick={() => check.mutate()}><RefreshCw className={cn(checking && "animate-spin")} /> Check registries</Button></div>
        ) : <span className="text-xs text-muted-foreground">Registry checks are off on the server</span>)}>
          {images.length > 0 && <>
            <Search value={q} onChange={(v) => f.set({ q: v })} label="Image, tag, container or host" />
            {pick("status", "Any state", ORDER.filter((s) => images.some((i) => i.status === s)).map((s) => [s, IMAGE_STATUS[s].label]), "State")}
            {uniq(images.map((i) => i.registry)).length > 1 && pick("registry", "Any registry", uniq(images.map((i) => i.registry)).map((r) => [r, r]), "Registry")}
            {uniq(images.flatMap((i) => i.hosts.map((h) => h.name))).length > 1 && pick("host", "Any host", uniq(images.flatMap((i) => i.hosts.map((h) => h.name))).map((h) => [h, h]), "Host")}
            <PickSeverity value={severity} onChange={(v) => f.set({ severity: v })} />
            <Chip on={Boolean(exploited)} onChange={(on) => f.set({ exploited: on ? "1" : "" })}><Exploited label={null} /> Exploited only</Chip>
            <Chip on={Boolean(vulnerable)} onChange={(on) => f.set({ vulnerable: on ? "1" : "" })}>With findings</Chip>
            {f.any(KEYS) && <Button variant="ghost" className="text-muted-foreground" onClick={() => f.clear(KEYS)}><X /> Clear</Button>}
          </>}
        </Head>
      }
    >
      {!images.length ? <Empty icon={<Layers />} title="No containers reported">Docker agents list their running containers at the end of each run.</Empty> : !shown.length ? <Nothing onReset={() => f.clear(KEYS)}>No image matches.</Nothing> : (
        <div className="max-lg:overflow-x-auto">
          <table className="tbl min-w-[48rem]">
            <thead><tr><th className="w-12"><span className="sr-only">Select</span></th><SortHead {...f.sort("name", "asc")}>Image</SortHead><th>Running</th><th>Newest</th><SortHead {...f.sort("hosts")}>On</SortHead><SevHeads sort={f.sort("score")} /><SortHead className="n max-2xl:hidden" {...f.sort("built")}>Built</SortHead><SortHead className="n hidden desk:table-cell" {...f.sort("seen")}>First seen</SortHead></tr></thead>
            {ORDER.map((s) => {
              const rows = shown.filter((x) => x.i.status === s)
              return rows.length ? (
                <tbody key={s}>
                  <tr><th colSpan={11}>{IMAGE_STATUS[s].label} <span className="ml-1 font-normal text-muted-foreground">{rows.length}</span><span className="block text-xs font-normal text-muted-foreground">{IMAGE_STATUS[s].help}</span></th></tr>
                  {rows.map(({ i, fs, key }) => {
                    const fix = fixes.find((x) => x.id === `image:${key}`)
                    const current = wide && sel?.key === key
                    return (
                      <tr key={key} data-on={current} onClick={() => { setName(key); if (!wide) setSheet(true) }} className="cursor-default">
                        <td onClick={(e) => e.stopPropagation()}>{fix && <Checkbox checked={plan.includes(fix.id)} onCheckedChange={() => togglePlan(fix.id)} aria-label={`Select ${i.name}`} />}</td>
                        <td><button type="button" aria-current={current || undefined} onClick={(e) => { e.stopPropagation(); setName(key); if (!wide) setSheet(true) }} className="rounded text-left font-medium [overflow-wrap:anywhere] outline-none focus-visible:ring-2 focus-visible:ring-ring/50">{i.name}</button>{fs.some((x) => x.adv.kev) && <Exploited className="ml-1.5" />}<span className="block text-xs text-muted-foreground">{plural(i.containers, "container")}</span></td>
                        <td className="text-muted-foreground">{i.tag || "no tag"}</td>
                        <td className={cn(imageNewest(i) && "font-medium")}>{imageNewest(i) || (i.drift ? "same tag, newer build" : "")}{imageMajor(i) && <span className="block text-xs font-normal text-muted-foreground">{imageMajor(i)} is a new major</span>}{i.check_error && <span className="block max-w-48 truncate text-xs font-normal text-critical" title={i.check_error}>{i.check_error}</span>}</td>
                        <td>{i.hosts.map((h, n) => <span key={h.id}>{n > 0 && ", "}<Link to={`/hosts/${h.id}?tab=images`} onClick={(e) => e.stopPropagation()} className="hover:underline">{h.name}</Link></span>)}</td>
                        {imageScanned(i) ? <SevCells c={{ critical: i.critical, high: i.high, medium: i.medium, low: i.low, negligible: i.negligible, unknown: i.unknown }} /> : <td colSpan={4} className="n text-muted-foreground">Not scanned yet</td>}
                        <td className="n whitespace-nowrap text-muted-foreground max-2xl:hidden">{i.image_created ? <When t={i.image_created} /> : "not known"}</td>
                        <td className="n hidden whitespace-nowrap text-muted-foreground desk:table-cell"><When t={i.first_seen} /></td>
                      </tr>
                    )
                  })}
                </tbody>
              ) : null
            })}
          </table>
        </div>
      )}
      <SideSheet open={sheet && !wide} onOpenChange={setSheet} title="Selected image">{detail}</SideSheet>
    </Workspace>
  )
}

function ImageDetail({ image: i, findings }: { image: ImageRow; findings: Finding[] }) {
  const fixes = useChosen()
  const { plan, togglePlan, setStay } = useStore()
  const fix = fixes.find((x) => x.id === `image:${imageKey(i)}`)
  const cleared = new Set(fix?.clears)
  const rest = advisories(findings.filter((x) => !cleared.has(x)))
  const digest = i.digest || i.image_id
  const rows: [ReactNode, ReactNode][] = [
    ["State", <>{IMAGE_STATUS[i.status].label}<span className="block text-muted-foreground">{i.check_error || IMAGE_STATUS[i.status].help}</span></>],
    ["Registry", i.status === "local" ? "None" : i.registry],
    ["Containers", <ul>{i.hosts.map((h) => <li key={h.id}><Link className="link" to={`/hosts/${h.id}?tab=images`}>{h.name}</Link>: {h.containers.join(", ")}</li>)}</ul>],
    ["Built", i.image_created ? <When t={i.image_created} /> : "Not known"],
    ["First seen", <When t={i.first_seen} />],
    ...(imageMajor(i) ? [["New major", `${imageMajor(i)}, needs a closer look`] as [ReactNode, ReactNode]] : []),
    ...(i.drift ? [["Newer build", <span className="font-mono text-xs [overflow-wrap:anywhere]">{i.upstream_digest}</span>] as [ReactNode, ReactNode]] : []),
    ["Findings", imageScanned(i) ? <Link className="link" to={i.hosts.length === 1 && i.hosts[0].target_id ? `/findings?target_id=${i.hosts[0].target_id}` : `/findings?view=places&q=${encodeURIComponent(i.ref || i.name)}`}>{plural(findings.length, "finding")}</Link> : "Not scanned yet"],
    ...(i.update_since ? [["Newer since", <When t={i.update_since} />] as [ReactNode, ReactNode]] : []),
    ...(i.checked_at ? [["Compared", <When t={i.checked_at} />] as [ReactNode, ReactNode]] : []),
    [i.digest ? "Digest" : "Image ID", <span className="font-mono text-xs [overflow-wrap:anywhere]">{digest}</span>],
  ]
  const more = (
    <>
      <Section title="Image" end={digest && <CopyButton text={digest} label={i.digest ? "Copy digest" : "Copy ID"} variant="outline" size="sm" />}><Facts rows={rows} /></Section>
      {rest.length > 0 && <Section title={fix ? `${rest.length} that stay open` : `${rest.length} without a fix to install`} end={<Link className="link" to={`/?view=wait&q=${encodeURIComponent(i.name)}`}>See why</Link>}><Capped vulns={rest} /></Section>}
    </>
  )
  return fix ? <Inspector {...fixView({ fix, chosen: plan.includes(fix.id), onTick: () => togglePlan(fix.id), onStay: (s) => setStay(fix.id, s), more })} /> : <Inspector title={<span className="[overflow-wrap:anywhere]">{i.name}</span>} note={i.tag || "no tag"}>{more}</Inspector>
}
