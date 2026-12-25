import { useEffect, useMemo, useRef, useState, type ReactNode } from "react"
import { useQuery, useQueryClient } from "@tanstack/react-query"
import { Link } from "react-router"
import { Layers, RefreshCw } from "lucide-react"
import {
  Capped,
  CopyButton,
  csvList,
  Empty,
  Exploited,
  Facts,
  Failed,
  FilterTrigger,
  Inspector,
  Nothing,
  Pick,
  Rail,
  RailFacet,
  RailQueues,
  RailReset,
  Rows,
  Search,
  Section,
  SEV,
  SevBars,
  SideSheet,
  When,
  Workspace,
} from "@/components/parts"
import { Button } from "@/components/ui/button"
import { Checkbox } from "@/components/ui/checkbox"
import { useAction, useFilters, useMedia } from "@/hooks"
import { cn } from "@/lib/utils"
import { api, ApiError, type HostRow, type ImageRow, type ImageStatus } from "@/lib/api"
import { imageKey, imageMajor, imageNewest, imageScanned, useSystem, type Severity } from "@/lib/model"
import { patchQuery, toAdvisory, useChosenPatchFixes, useHosts, useImages, usePatchAdvisories, type ChosenPatchFix } from "@/lib/queries"
import { ago, num, plural } from "@/lib/format"
import { useStore } from "@/lib/store"
import { fixView } from "@/pages/patch"

export const IMAGE_STATUS: Record<ImageStatus, { label: string; help: string }> = {
  outdated: { label: "Newer image available", help: "The tag points at a newer build, or a newer version exists" },
  local: { label: "Built here", help: "No registry to compare with. Rebuild it to pick up newer packages" },
  error: { label: "Check failed", help: "The registry could not be asked. The next check tries again" },
  not_found: { label: "Not in its registry", help: "The registry does not know this image, or it needs credentials" },
  unchecked: { label: "Not compared yet", help: "Its registry has not been asked, or is not on the server's list" },
  pinned: { label: "Pinned to one build", help: "Started from a digest, so it stays on exactly that build" },
  current: { label: "Up to date", help: "You run the newest build of this tag, and there is no newer version" },
}

type Shown = { i: ImageRow; key: string; kev: boolean; topSev: Severity | null }

const BY: Record<string, (a: Shown, b: Shown) => number> = {
  score: (a, b) => b.i.score - a.i.score,
  name: (a, b) => a.i.name.localeCompare(b.i.name),
  hosts: (a, b) => b.i.hosts.length - a.i.hosts.length,
  built: (a, b) => b.i.image_created.localeCompare(a.i.image_created),
  seen: (a, b) => b.i.first_seen.localeCompare(a.i.first_seen),
}
const SORT_OPTIONS: [string, string][] = [
  ["score", "Priority"],
  ["name", "Name"],
  ["hosts", "Most hosts"],
  ["built", "Newest build"],
  ["seen", "First seen"],
]
const ORDER = Object.keys(IMAGE_STATUS) as ImageStatus[]
const SEVS: Severity[] = ["critical", "high", "medium", "low", "negligible"]
const KEYS = ["q", "status", "registry", "host", "severity", "exploited", "vulnerable"]
const FACET_KEYS = ["status", "registry", "host", "severity", "exploited", "vulnerable"]

const topSeverity = (i: ImageRow): Severity | null => {
  if (i.critical > 0) return "critical"
  if (i.high > 0) return "high"
  if (i.medium > 0) return "medium"
  if (i.low > 0) return "low"
  if (i.negligible > 0) return "negligible"
  if (i.unknown > 0) return "unknown"
  return null
}

const hasSev = (i: ImageRow, s: string) => {
  switch (s) {
    case "critical": return i.critical > 0
    case "high": return i.high > 0
    case "medium": return i.medium > 0
    case "low": return i.low > 0
    case "negligible": return i.negligible > 0
    case "unknown": return i.unknown > 0
    default: return false
  }
}

export function ImagesPage() {
  const { images, imageByKey } = useImages()
  const { hostById } = useHosts()
  const system = useSystem()
  const patchData = useQuery(patchQuery()).data
  const fixes = useChosenPatchFixes(patchData?.fixes ?? [])
  const { plan, togglePlan } = useStore()
  const f = useFilters({ sort: "score" })
  const qc = useQueryClient()
  const [name, setName] = useState("")
  const [sheet, setSheet] = useState(false)
  const [filtersOpen, setFiltersOpen] = useState(false)
  const desktop = useMedia("(min-width: 1024px)")
  const [q, status, registry, host, severity, exploited, vulnerable] = KEYS.map(f.get)
  const sortKey = f.get("sort")
  const sortOrder = f.get("order")

  const all: Shown[] = useMemo(
    () => images.map((i) => ({ i, key: imageKey(i), kev: i.kev > 0, topSev: topSeverity(i) })),
    [images],
  )

  const statuses = csvList(status)
  const registries = csvList(registry)
  const hostsSel = csvList(host)
  const sevs = csvList(severity)

  const shown = useMemo(() => {
    const words = q.trim().toLowerCase()
    const stSel = csvList(status)
    const regSel = csvList(registry)
    const hSel = csvList(host)
    const sSel = csvList(severity)
    const list = all.filter(({ i, kev }) =>
      (!words || `${i.name} ${i.repository} ${i.tag} ${i.hosts.map((h) => `${h.name} ${h.containers.join(" ")}`).join(" ")}`.toLowerCase().includes(words)) &&
      (!stSel.length || stSel.includes(i.status)) &&
      (!regSel.length || regSel.includes(i.registry)) &&
      (!hSel.length || i.hosts.some((h) => hSel.includes(h.name))) &&
      (!sSel.length || sSel.some((s) => hasSev(i, s))) &&
      (!exploited || kev) &&
      (!vulnerable || i.total > 0))
    const compare = BY[sortKey] ?? BY.score
    const dir = sortOrder === "asc" && sortKey !== "name" ? -1 : sortOrder === "desc" && sortKey === "name" ? -1 : 1
    return [...list].sort((a, b) => dir * compare(a, b) || a.i.name.localeCompare(b.i.name))
  }, [all, q, status, registry, host, severity, exploited, vulnerable, sortKey, sortOrder])

  const stats = useMemo(() => {
    const statusCounts = new Map<ImageStatus, number>()
    const sevCounts = new Map<Severity, number>()
    const regCounts = new Map<string, number>()
    const hostCounts = new Map<string, number>()
    let kevCount = 0
    let vulnCount = 0
    for (const { i, kev } of all) {
      statusCounts.set(i.status, (statusCounts.get(i.status) ?? 0) + 1)
      if (kev) kevCount++
      if (i.total > 0) vulnCount++
      for (const s of SEVS) {
        if (hasSev(i, s)) sevCounts.set(s, (sevCounts.get(s) ?? 0) + 1)
      }
      if (i.registry) regCounts.set(i.registry, (regCounts.get(i.registry) ?? 0) + 1)
      for (const h of i.hosts) hostCounts.set(h.name, (hostCounts.get(h.name) ?? 0) + 1)
    }
    return {
      statusCounts,
      sevCounts,
      regs: [...regCounts.entries()].sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0])),
      hosts: [...hostCounts.entries()].sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0])),
      kevCount,
      vulnCount,
    }
  }, [all])

  const sel = shown.find((x) => x.key === (name || f.get("image"))) ?? shown[0]
  const check = useAction(() => api.post("/images/check").catch((e) => { if (e instanceof ApiError && e.status === 409) return "busy"; throw e }), (r) => (r === "busy" ? "A check is already running" : "Check started. Results come in image by image"), "The check did not start", undefined, [["system"]])
  const ic = system.data?.image_check
  const checking = (system.data?.queue.image_checks ?? 0) > 0
  const wasChecking = useRef(false)
  // Refresh images & patch once when a batch of registry checks finishes; data_version handles in-between updates.
  useEffect(() => {
    if (wasChecking.current && !checking) {
      void qc.invalidateQueries({ queryKey: ["images"] })
      void qc.invalidateQueries({ queryKey: ["patch"] })
    }
    wasChecking.current = checking
  }, [checking, qc])

  if (!images.length) {
    return (
      <Workspace bodyClass="grid place-items-center">
        <h1 className="sr-only">Images</h1>
        <Empty icon={<Layers />} title="No containers reported">Docker agents list their running containers at the end of each run.</Empty>
      </Workspace>
    )
  }

  const setQueue = (patch: Record<string, string>, close?: () => void) => {
    f.set({ status: "", exploited: "", vulnerable: "", ...patch })
    close?.()
  }

  const filterCount = FACET_KEYS.reduce((n, k) => n + csvList(f.get(k)).length, 0)
  const buildRail = (close?: () => void) => {
    const queues = [
      { id: "all", label: "All images", count: all.length, active: !status && !exploited && !vulnerable, onClick: () => setQueue({}, close) },
      { id: "outdated", label: "Newer available", count: stats.statusCounts.get("outdated") ?? 0, active: status === "outdated" && !exploited && !vulnerable, onClick: () => setQueue({ status: "outdated" }, close) },
      { id: "kev", label: <span className="inline-flex items-center gap-1.5">Known exploited <Exploited label={null} /></span>, count: stats.kevCount, active: Boolean(exploited) && !status && !vulnerable, onClick: () => setQueue({ exploited: "1" }, close) },
      { id: "vuln", label: "With findings", count: stats.vulnCount, active: Boolean(vulnerable) && !status && !exploited, onClick: () => setQueue({ vulnerable: "1" }, close) },
      ...((stats.statusCounts.get("error") ?? 0) > 0 ? [{ id: "error", label: "Check failed", count: stats.statusCounts.get("error") ?? 0, active: status === "error" && !exploited && !vulnerable, onClick: () => setQueue({ status: "error" }, close) }] : []),
    ]
    return (
      <Rail>
        <RailQueues items={queues} />
        <RailFacet
          title="State"
          items={ORDER.filter((s) => stats.statusCounts.has(s) || statuses.includes(s)).map((s) => ({
            value: s,
            label: IMAGE_STATUS[s].label,
            count: stats.statusCounts.get(s) ?? 0,
            checked: statuses.includes(s),
          }))}
          onToggle={(s) => f.toggle("status", s)}
        />
        <RailFacet
          title="Severity"
          items={SEVS.map((s) => ({
            value: s,
            label: SEV[s],
            count: stats.sevCounts.get(s) ?? 0,
            checked: sevs.includes(s),
          }))}
          onToggle={(s) => f.toggle("severity", s)}
        />
        {(stats.regs.length > 1 || registries.length > 0) && (
          <RailFacet
            title="Registry"
            items={stats.regs.map(([r, c]) => ({ value: r, label: r, count: c, checked: registries.includes(r) }))}
            onToggle={(r) => f.toggle("registry", r)}
          />
        )}
        {(stats.hosts.length > 1 || hostsSel.length > 0) && (
          <RailFacet
            title="Host"
            items={stats.hosts.map(([h, c]) => ({ value: h, label: h, count: c, checked: hostsSel.includes(h) }))}
            onToggle={(h) => f.toggle("host", h)}
          />
        )}
        {f.any(KEYS) && <RailReset onClick={() => { f.clear(KEYS); close?.() }} />}
      </Rail>
    )
  }

  const detail = sel ? <ImageDetail key={sel.key} image={sel.i} fixes={fixes} hostById={hostById} imageByKey={imageByKey} /> : <Nothing>Nothing to show.</Nothing>
  const containers = shown.reduce((n, x) => n + x.i.containers, 0)
  const checkNote = ic ? (ic.enabled ? (checking ? "Checking registries" : ic.last_checked ? `Checked ${ago(ic.last_checked)}` : "Not checked yet") : "Registry checks off") : null

  return (
    <Workspace
      rail={buildRail()}
      railLabel="Image filters"
      label="Selected image"
      panel={detail}
      panelClass="border-l lg:block lg:w-[25rem] xl:w-[27rem] 2xl:w-[28.5rem] wall:w-[32%]"
      head={
        <div className="shrink-0 border-b bg-background px-4 py-2.5 lg:px-5">
          <h1 className="sr-only">Images</h1>
          <div className="flex flex-wrap items-center gap-2">
            <FilterTrigger count={filterCount} onClick={() => setFiltersOpen(true)} />
            <Search icon value={q} onChange={(v) => f.set({ q: v })} label="Image, tag, container or host" className="min-w-44 flex-1" />
            <Pick label="Sort" value={f.get("sort")} idle="score" onChange={(v) => f.set({ sort: v, order: "" })} options={SORT_OPTIONS} />
            {ic?.enabled && (
              <Button variant="outline" className="shrink-0" disabled={checking || check.isPending} onClick={() => check.mutate()} title={checkNote ?? undefined}>
                <RefreshCw className={cn(checking && "animate-spin")} aria-hidden="true" />
                <span className="max-sm:sr-only">Check registries</span>
              </Button>
            )}
          </div>
        </div>
      }
    >
      {!shown.length ? <Nothing onReset={() => f.clear(KEYS)}>No image matches.</Nothing> : (
        <div>
          <div className="flex items-center justify-between gap-3 border-b bg-background px-4 py-2 text-xs text-muted-foreground lg:px-5">
            <span className="truncate">
              {plural(shown.length, "image")} in {plural(containers, "container")}
              {checkNote && <span className="max-sm:hidden"> · {checkNote}</span>}
            </span>
            <div className="flex shrink-0 items-center gap-4">
              <span className="w-14 text-right">Critical</span>
              <span className="w-12 text-right">Open</span>
            </div>
          </div>
          {ORDER.map((s) => {
            const rows = shown.filter((x) => x.i.status === s)
            if (!rows.length) return null
            return (
              <section key={s} aria-label={IMAGE_STATUS[s].label}>
                <div className="sticky top-0 z-[2] flex items-baseline justify-between gap-3 border-b bg-muted/65 px-4 py-1.5 backdrop-blur-[2px] lg:px-5">
                  <span className="text-xs font-semibold text-foreground">{IMAGE_STATUS[s].label} <span className="ml-1 font-normal text-muted-foreground">{rows.length}</span></span>
                  <span className="truncate text-xs text-muted-foreground max-sm:hidden">{IMAGE_STATUS[s].help}</span>
                </div>
                <ul className="divide-y">
                  {rows.map(({ i, key, kev, topSev }) => {
                    const fix = fixes.find((x) => x.id === `image:${key}`)
                    const current = desktop && sel?.key === key
                    const newest = imageNewest(i)
                    const major = imageMajor(i)
                    const scanned = imageScanned(i)
                    return (
                      <li
                        key={key}
                        data-on={current}
                        onClick={() => { setName(key); if (!desktop) setSheet(true) }}
                        className={cn(
                          "group flex cursor-pointer items-center gap-3 border-l-2 border-l-transparent px-4 py-2.5 transition-colors hover:bg-hover lg:px-5",
                          current && "border-l-primary bg-chosen hover:bg-chosen",
                        )}
                      >
                        <div className="flex w-4 shrink-0 items-center justify-center" onClick={(e) => e.stopPropagation()}>
                          {fix && <Checkbox checked={plan.includes(fix.id)} onCheckedChange={() => togglePlan(fix.id)} aria-label={`Select ${i.name}`} />}
                        </div>
                        <div className="flex w-4 shrink-0 items-center justify-center">
                          {topSev ? <SevBars s={topSev} /> : <span className="size-1.5 rounded-full bg-border" aria-hidden="true" />}
                        </div>
                        <div className="min-w-0 flex-1">
                          <div className="flex items-center gap-1.5">
                            <button
                              type="button"
                              aria-current={current || undefined}
                              onClick={(e) => { e.stopPropagation(); setName(key); if (!desktop) setSheet(true) }}
                              className="truncate rounded text-left font-medium text-foreground outline-none focus-visible:ring-2 focus-visible:ring-ring/50"
                            >
                              {i.name}
                            </button>
                            <span className="shrink-0 font-mono text-xs text-muted-foreground">{i.tag || "no tag"}</span>
                            {kev && <Exploited />}
                            {newest && <span className="shrink-0 font-mono text-xs font-medium text-primary">→ {newest}</span>}
                            {!newest && i.drift && <span className="shrink-0 text-xs font-medium text-primary">newer build</span>}
                          </div>
                          <p className="mt-0.5 truncate text-xs text-muted-foreground">
                            {plural(i.containers, "container")} on{" "}
                            {i.hosts.map((h, n) => (
                              <span key={h.id}>
                                {n > 0 && ", "}
                                <Link to={`/hosts/${h.id}?tab=images`} onClick={(e) => e.stopPropagation()} className="hover:text-foreground hover:underline">{h.name}</Link>
                              </span>
                            ))}
                            {major && ` · ${major} is a new major`}
                            {i.check_error && <span className="text-critical"> · {i.check_error}</span>}
                          </p>
                        </div>
                        <div className="flex shrink-0 items-center gap-4 tabular-nums">
                          {scanned ? (
                            <>
                              <span className={cn("w-14 text-right text-xs", i.critical > 0 ? "font-semibold text-critical" : "text-muted-foreground")}>{i.critical > 0 ? num(i.critical) : "—"}</span>
                              <span className={cn("w-12 text-right font-medium", i.total > 0 ? "text-foreground" : "text-muted-foreground")}>{num(i.total)}</span>
                            </>
                          ) : (
                            <span className="text-xs text-muted-foreground">Not scanned</span>
                          )}
                        </div>
                      </li>
                    )
                  })}
                </ul>
              </section>
            )
          })}
        </div>
      )}
      <SideSheet side="left" open={filtersOpen} onOpenChange={setFiltersOpen} title="Image filters">
        <div className="h-full overflow-y-auto pt-10">{buildRail(() => setFiltersOpen(false))}</div>
      </SideSheet>
      <SideSheet open={sheet && !desktop} onOpenChange={setSheet} title="Selected image">{detail}</SideSheet>
    </Workspace>
  )
}

function ImageDetail({ image: i, fixes, hostById, imageByKey }: { image: ImageRow; fixes: ChosenPatchFix[]; hostById: Map<number, HostRow>; imageByKey: Map<string, ImageRow> }) {
  const { plan, togglePlan, setStay } = useStore()
  const key = imageKey(i)
  const fix = fixes.find((x) => x.id === `image:${key}`)
  const advsQuery = usePatchAdvisories({ imageKey: key, enabled: imageScanned(i) && i.total > 0 })
  const rest = (advsQuery.data?.remaining ?? []).map(toAdvisory)
  const digest = i.digest || i.image_id
  const rows: [ReactNode, ReactNode][] = [
    ["State", <>{IMAGE_STATUS[i.status].label}<span className="block text-muted-foreground">{i.check_error || IMAGE_STATUS[i.status].help}</span></>],
    ["Registry", i.status === "local" ? "None" : i.registry],
    ["Containers", <ul key="ctrs">{i.hosts.map((h) => <li key={h.id}><Link className="link" to={`/hosts/${h.id}?tab=images`}>{h.name}</Link>: {h.containers.join(", ")}</li>)}</ul>],
    ["Built", i.image_created ? <When key="built" t={i.image_created} /> : "Not known"],
    ["First seen", <When key="seen" t={i.first_seen} />],
    ...(imageMajor(i) ? [["New major", `${imageMajor(i)}, needs a closer look`] as [ReactNode, ReactNode]] : []),
    ...(i.drift ? [["Newer build", <span key="drift" className="font-mono text-xs [overflow-wrap:anywhere]">{i.upstream_digest}</span>] as [ReactNode, ReactNode]] : []),
    ["Findings", imageScanned(i) ? <Link key="find" className="link" to={i.hosts.length === 1 && i.hosts[0].target_id ? `/findings?target_id=${i.hosts[0].target_id}` : `/findings?view=places&q=${encodeURIComponent(i.ref || i.name)}`}>{plural(i.total, "finding")}</Link> : "Not scanned yet"],
    ...(i.update_since ? [["Newer since", <When key="since" t={i.update_since} />] as [ReactNode, ReactNode]] : []),
    ...(i.checked_at ? [["Compared", <When key="cmp" t={i.checked_at} />] as [ReactNode, ReactNode]] : []),
    [i.digest ? "Digest" : "Image ID", <span key="dig" className="font-mono text-xs [overflow-wrap:anywhere]">{digest}</span>],
  ]
  const more = (
    <>
      <Section title="Image" end={digest && <CopyButton text={digest} label={i.digest ? "Copy digest" : "Copy ID"} variant="outline" size="sm" />}><Facts rows={rows} /></Section>
      {advsQuery.isPending && imageScanned(i) && i.total > 0 ? (
        <Section title="Findings"><Rows rows={3} /></Section>
      ) : advsQuery.error ? (
        <Section title="Findings"><Failed what="The vulnerabilities" error={advsQuery.error} onRetry={() => void advsQuery.refetch()} /></Section>
      ) : rest.length > 0 && (
        <Section title={fix ? `${rest.length} that stay open` : `${rest.length} without a fix to install`} end={<Link className="link" to={`/?view=wait&q=${encodeURIComponent(i.name)}`}>See why</Link>}><Capped vulns={rest} /></Section>
      )}
    </>
  )
  return fix ? <Inspector {...fixView({ fix, hostById, imageByKey, chosen: plan.includes(fix.id), onTick: () => togglePlan(fix.id), onStay: (s) => setStay(fix.id, s), more })} /> : <Inspector title={<span className="[overflow-wrap:anywhere]">{i.name}</span>} note={i.tag || "no tag"}>{more}</Inspector>
}
