import { useMemo } from "react"
import { keepPreviousData, queryOptions, useQuery, useSuspenseQuery } from "@tanstack/react-query"
import {
  api,
  ApiError,
  type FindingRow,
  type FindingsFacets,
  type HostRow,
  type ImageRow,
  type List,
  type PatchAdvisory,
  type PatchAdvisoriesResponse,
  type PatchCounts,
  type PatchFix,
  type PatchHostCell,
  type PatchItem,
  type PatchPiece,
  type PatchResponse,
  type TargetRow,
  type VulnDetailResponse,
  type VulnScopes,
} from "@/lib/api"
import { imageKey, imageNewest, type Advisory } from "@/lib/model"
import { absolute, command, libraryLine, remark } from "@/lib/shell"
import { useStore } from "@/lib/store"

export const vulnLabel = (id: string, aliases?: string) => {
  if (id.startsWith("CVE-")) return id
  return /CVE-\d{4}-\d+/.exec(aliases ?? "")?.[0] ?? id
}

export const findingsFacetsQuery = (status = "active") =>
  queryOptions({
    queryKey: ["findings-facets", status || "active"] as const,
    queryFn: ({ signal }) => api.get<FindingsFacets>("/findings/facets", { status: status || "active" }, signal),
    placeholderData: keepPreviousData,
    staleTime: 30_000,
  })

/** What a scan target is called, read from any finding of it; "" if it has none. */
export const targetNameQuery = (id: string) =>
  queryOptions({
    queryKey: ["target-name", id] as const,
    queryFn: async ({ signal }) => {
      const [f] = (await api.get<List<FindingRow>>("/findings", { target_id: id, status: "all", size: 1 }, signal)).items
      return f ? `${f.target_name === "/" ? "The whole system" : f.target_name.replace(/^docker\.io\/(library\/)?/, "")} on ${f.host_name}` : ""
    },
    enabled: id !== "",
    staleTime: Infinity,
  })

export const vulnDetailQuery = (id: string) =>
  queryOptions({
    queryKey: ["vuln", id] as const,
    queryFn: ({ signal }) => api.get<VulnDetailResponse>(`/vulnerabilities/${encodeURIComponent(id)}`, undefined, signal),
    retry: (n, err) => !(err instanceof ApiError && err.status === 404) && n < 2,
  })

export const toAdvisory = (a: PatchAdvisory): Advisory => ({
  id: a.id,
  label: a.label,
  title: a.title,
  severity: a.severity,
  cvss: a.cvss,
  epss: a.epss,
  epssPct: a.epss_pct,
  risk: a.risk,
  kev: a.kev,
  aliases: a.aliases ?? [],
})

const uniq = <T,>(xs: T[]) => [...new Set(xs)]

async function fetchPages<T>(
  path: string,
  params: Record<string, string | number | undefined>,
  signal?: AbortSignal,
): Promise<T[]> {
  const size = 500
  const all: T[] = []
  for (let page = 1; ; page++) {
    const r = await api.get<List<T>>(path, { ...params, page, size }, signal)
    all.push(...r.items)
    if (all.length >= r.total || r.items.length === 0) break
  }
  return all
}

export const hostsQuery = queryOptions({
  queryKey: ["hosts"] as const,
  queryFn: ({ signal }) => fetchPages<HostRow>("/hosts", { sort: "name", order: "asc" }, signal),
  staleTime: 30_000,
})

export const hostDetailQuery = (id: number) =>
  queryOptions({
    queryKey: ["host", id] as const,
    queryFn: ({ signal }) => api.get<{ host: HostRow; targets: TargetRow[] }>(`/hosts/${id}`, undefined, signal),
    retry: (n, err) => !(err instanceof ApiError && err.status === 404) && n < 2,
    staleTime: 30_000,
  })

export const imagesQuery = queryOptions({
  queryKey: ["images"] as const,
  queryFn: ({ signal }) => fetchPages<ImageRow>("/images", {}, signal),
  staleTime: 30_000,
})

export const hostImagesQuery = (hostId: number) =>
  queryOptions({
    queryKey: ["images", "host", hostId] as const,
    queryFn: ({ signal }) => fetchPages<ImageRow>("/images", { host: hostId }, signal),
    staleTime: 30_000,
  })

const SCOPE_BATCH = 100

export function vulnScopesQuery(ids: string[]) {
  const sorted = [...new Set(ids)].sort()
  return queryOptions({
    queryKey: ["vuln-scopes", ...sorted] as const,
    queryFn: async ({ signal }): Promise<VulnScopes> => {
      if (!sorted.length) return { hosts: [], targets: [] }
      const hostMap = new Map<number, VulnScopes["hosts"][number]>()
      const targetMap = new Map<number, VulnScopes["targets"][number]>()
      for (let i = 0; i < sorted.length; i += SCOPE_BATCH) {
        const res = await api.get<VulnScopes>("/vulnerabilities/scopes", { id: sorted.slice(i, i + SCOPE_BATCH) }, signal)
        for (const h of res.hosts) hostMap.set(h.id, h)
        for (const t of res.targets) targetMap.set(t.id, t)
      }
      return {
        hosts: [...hostMap.values()].sort((a, b) => a.name.localeCompare(b.name) || a.id - b.id),
        targets: [...targetMap.values()].sort((a, b) => a.host_name.localeCompare(b.host_name) || a.name.localeCompare(b.name) || a.id - b.id),
      }
    },
    staleTime: 30_000,
  })
}

export function patchQuery(params?: { hostId?: number; q?: string }) {
  const hostId = params?.hostId ?? 0
  const q = params?.q?.trim() ?? ""
  return queryOptions({
    queryKey: ["patch", hostId, q] as const,
    queryFn: ({ signal }) =>
      api.get<PatchResponse>(
        "/patch",
        { ...(hostId > 0 ? { host_id: hostId } : {}), ...(q ? { q } : {}) },
        signal,
      ),
    staleTime: 30_000,
  })
}

export function useHosts() {
  const hosts = useSuspenseQuery(hostsQuery).data
  const groups = useMemo(() => uniq(hosts.map((h) => h.group).filter(Boolean)).sort(), [hosts])
  const hostById = useMemo(() => new Map(hosts.map((h) => [h.id, h])), [hosts])
  return { hosts, groups, hostById }
}

export function useImages() {
  const images = useSuspenseQuery(imagesQuery).data
  const imageByKey = useMemo(() => new Map(images.map((i) => [imageKey(i), i])), [images])
  return { images, imageByKey }
}

export function usePatch(params?: { hostId?: number; q?: string }) {
  return useSuspenseQuery(patchQuery(params)).data
}

export function usePatchFiltered(params?: { hostId?: number; q?: string }) {
  const base = useSuspenseQuery(patchQuery({ hostId: params?.hostId })).data
  const q = params?.q?.trim() ?? ""
  const filtered = useQuery({
    ...patchQuery({ hostId: params?.hostId, q }),
    enabled: Boolean(q),
    placeholderData: keepPreviousData,
  })
  return q ? (filtered.data ?? base) : base
}

export function usePatchAdvisories(params: { id?: string; stay?: boolean; imageKey?: string; enabled?: boolean }) {
  const id = params.id ?? ""
  const stay = Boolean(params.stay)
  const imgKey = params.imageKey ?? ""
  const enabled = (params.enabled ?? true) && Boolean(id || imgKey)
  return useQuery({
    queryKey: ["patch-advisories", id, stay, imgKey] as const,
    queryFn: ({ signal }) =>
      api.get<PatchAdvisoriesResponse>(
        "/patch/advisories",
        imgKey ? { image_key: imgKey } : { id, ...(stay ? { stay: "true" } : {}) },
        signal,
      ),
    enabled,
    staleTime: 30_000,
  })
}

export interface ChosenPatchFix extends PatchFix {
  staying: boolean
  target: string
  activeCount: number
  activeCounts: PatchCounts
  activeByHost: Record<number, PatchHostCell>
  activeKEVClears: Record<string, number>
  activeVulnCount: number
}

export function useChosenPatchFixes(fixes: PatchFix[]): ChosenPatchFix[] {
  const stay = useStore((s) => s.stay)
  return useMemo(
    () =>
      fixes.map((f) => {
        const staying = Boolean(f.stay) && stay.includes(f.id)
        return {
          ...f,
          staying,
          target: staying ? f.stay! : f.to,
          activeCount: staying ? f.stay_count : f.count,
          activeCounts: staying ? f.stay_counts : f.counts,
          activeByHost: staying && f.stay_by_host ? f.stay_by_host : f.by_host,
          activeKEVClears: (staying ? f.stay_kev_clears : f.kev_clears) ?? {},
          activeVulnCount: staying ? f.stay_vuln_count : f.vuln_count,
        }
      }),
    [fixes, stay],
  )
}

const ON_HOLD = "On hold on this host, and this upgrades it anyway"

export function patchLinesFor(fix: ChosenPatchFix, item: PatchItem, image?: ImageRow): string[] {
  const version = (p: PatchPiece) => (fix.staying && p.stay ? p.stay : p.to)
  if (fix.kind === "image" || fix.kind === "rebuild") {
    const i = image
    const imgName = i?.name ?? fix.name
    const imgTag = i?.tag ?? fix.from
    const containers = i ? uniq(i.hosts.filter((h) => h.id === item.host_id).flatMap((h) => h.containers)).join(", ") : ""
    const newest = i ? imageNewest(i) : (fix.to !== "Newer build" && fix.to !== "Rebuild" ? fix.to : "")
    const ref = newest ? `${imgName}:${newest}` : ""
    if (fix.kind === "rebuild") {
      return [remark(`Rebuild ${imgName}:${imgTag} on a current base image, then recreate its containers.`)]
    }
    return [
      ref ? remark(`In the Compose file set image: ${ref}`)
        : i?.pinned_digest && i.drift ? remark(`${imgName}:${imgTag} has a newer build. In the Compose file set image: ${imgName}:${imgTag}@${i.upstream_digest}`)
        : remark(`${imgName}:${imgTag} has a newer build under the same tag.`),
      remark(`Then, in the Compose folder of ${containers || imgName}:`),
      "docker compose pull",
      "docker compose up -d",
    ]
  }
  const names = uniq(item.pieces.map((p) => p.name))
  const onHold = uniq(item.pieces.filter((p) => p.held).map((p) => p.name))
  const held = onHold.length ? [remark(`${ON_HOLD}: ${onHold.join(", ")}`)] : []
  switch (fix.type) {
    case "deb":
      return [...held, command(names, `sudo apt-get install --only-upgrade ${names.join(" ")}`)]
    case "apk":
      return [command(names, `sudo apk upgrade ${names.join(" ")}`)]
    case "rpm":
      return [command(names, `sudo dnf upgrade ${names.join(" ")}`)]
    case "python":
    case "npm":
      return item.pieces.map((p) => libraryLine(fix.type, p.name, version(p), p.path))
    case "go-module":
      return [remark(`Update ${absolute(item.pieces[0].path)}. A newer build of it may bring the fixed Go modules.`)]
    default:
      return item.pieces.map((p) => remark(`Replace ${absolute(p.path)} (${p.installed}) with version ${version(p)}, then restart what uses it.`))
  }
}

export function patchRunbook(
  fixes: ChosenPatchFix[],
  hostById: Map<number, HostRow>,
  imageByKey?: Map<string, ImageRow>,
): { host: HostRow; lines: string[] }[] {
  const by = new Map<number, { host: HostRow; held: string[]; apt: string[]; rest: string[] }>()
  for (const f of fixes) {
    const img = f.image_key ? imageByKey?.get(f.image_key) : undefined
    for (const item of f.items) {
      const host = hostById.get(item.host_id)
      if (!host) continue
      const e = by.get(host.id) ?? { host, held: [], apt: [], rest: [] }
      for (const l of patchLinesFor(f, item, img)) {
        ;(l.startsWith("sudo apt-get install --only-upgrade ") ? e.apt : l.startsWith(`# ${ON_HOLD}`) ? e.held : e.rest).push(l)
      }
      by.set(host.id, e)
    }
  }
  const head = "sudo apt-get install --only-upgrade "
  return [...by.values()].map(({ host, held, apt, rest }) => ({
    host,
    lines: [
      ...(apt.length ? ["sudo apt-get update", ...uniq(held), head + apt.map((l) => l.slice(head.length)).join(" ")] : []),
      ...uniq(rest),
    ],
  }))
}
