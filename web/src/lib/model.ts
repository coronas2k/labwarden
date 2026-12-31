// Shared domain types, display helpers, and data-version sync across pages.

import { useEffect, useRef } from "react"
import { queryOptions, useQuery, useQueryClient } from "@tanstack/react-query"
import { api, type EOLInfo, type ImageRow, type ImageStatus, type PatchBlockReason, type SystemInfo } from "@/lib/api"

export type Severity = "critical" | "high" | "medium" | "low" | "negligible" | "unknown"
export type Counts = Record<Severity, number>
export const DAY = 86_400_000

export const insecure = typeof window !== "undefined" && window.location.protocol === "http:" && !["localhost", "127.0.0.1", "[::1]"].includes(window.location.hostname)

const SEVERITIES: readonly Severity[] = ["critical", "high", "medium", "low", "negligible", "unknown"]
export const topSeverity = (c: Counts): Severity | null => SEVERITIES.find((s) => c[s] > 0) ?? null

export const IMAGE_STATUS: Record<ImageStatus, { label: string; help: string }> = {
  outdated: { label: "Newer image available", help: "The tag points at a newer build, or a newer version exists" },
  local: { label: "Built here", help: "No registry to compare with. Rebuild it to pick up newer packages" },
  error: { label: "Check failed", help: "The registry gave no full answer. The next check tries again" },
  not_found: { label: "Not in its registry", help: "The registry does not know this image, or it needs credentials" },
  unchecked: { label: "Not compared yet", help: "Its registry has not been asked, or is not on the server's list" },
  pinned: { label: "Pinned to one build", help: "Started from a digest without a tag, so there is nothing to compare it with" },
  current: { label: "Up to date", help: "You run the newest build of this tag, and there is no newer version" },
}

export interface EolOverview {
  targets: { id: number; name: string; host_id: number; host_name: string; distro: string; eol: EOLInfo }[]
}

export interface Advisory {
  id: string
  label: string
  title: string
  severity: Severity
  cvss: number
  epss: number
  epssPct: number
  risk: number
  kev: boolean
  aliases: string[]
}

// Why an open finding has no fix to install.
export const NO_FIX_REASON: Record<PatchBlockReason, string> = {
  eol: "System no longer supported",
  image: "Waiting for a newer image",
  unchecked: "Newer image not checked",
  inexact: "Version not exact",
  owned: "Comes with a system package",
  unavailable: "Not in the host’s repositories",
  vendor: "Built by another publisher",
  waiting: "No fix released yet",
  wontfix: "No fix scheduled",
  unknown: "No information",
}

// Advisory text, first sentence, cleaned up for a table row.
export function titleOf(description: string, fallback: string) {
  const s = description
    .replace(/^(Issue summary|Impact summary|Description|Summary):\s*/i, "")
    .replace(/\s+/g, " ")
    .trim()
  if (!s) return fallback
  const end = s.search(/\.(?:\s|$)/)
  const first = (end > 0 && end < 140 ? s.slice(0, end) : s).replace(/\.$/, "")
  return first.length > 130 ? `${first.slice(0, 127).trimEnd()}…` : first
}

export const splitList = (raw: string): string[] => {
  if (!raw) return []
  try {
    const v = JSON.parse(raw)
    if (Array.isArray(v)) return v.map(String).filter(Boolean)
  } catch { /* comma-separated */ }
  return raw.split(",").map((s) => s.trim()).filter(Boolean)
}

export const imageKey = (i: Pick<ImageRow, "repository" | "tag" | "pinned_digest" | "digest" | "image_id">) =>
  `${i.repository}|${i.tag}|${i.pinned_digest}|${i.digest || i.image_id}`
export const imageNewest = (i: Pick<ImageRow, "newest_tag" | "newest_in_major">) => i.newest_in_major || i.newest_tag || ""
export const imageMajor = (i: Pick<ImageRow, "newest_tag" | "newest_in_major">) =>
  i.newest_in_major && i.newest_tag && i.newest_tag !== i.newest_in_major ? i.newest_tag : ""
// What the agent calls the scan of an image: a container started from a bare
// ID has no reference, so its first 12 characters stand in.
export const imageScanName = (i: Pick<ImageRow, "ref" | "name">) =>
  i.ref.startsWith("sha256:") ? i.ref.slice(7, 19) : i.ref || i.name
export const imageScanned = (i: Pick<ImageRow, "total" | "target_id" | "hosts">) =>
  i.total > 0 || i.target_id > 0 || i.hosts.some((h) => Boolean(h.target_id))

const DISTRO_NAME: Record<string, string> = {
  debian: "Debian",
  ubuntu: "Ubuntu",
  alpine: "Alpine",
  rhel: "RHEL",
  centos: "CentOS",
  rocky: "Rocky Linux",
  almalinux: "AlmaLinux",
  fedora: "Fedora",
  sles: "SLES",
  opensuse: "openSUSE",
  amazon: "Amazon Linux",
  oracle: "Oracle Linux",
  photon: "Photon OS",
  wolfi: "Wolfi",
  chainguard: "Chainguard",
}

// "debian 10" -> "Debian 10". Keeps the version untouched.
export function distroName(raw: string): string {
  const s = raw.trim()
  if (!s) return ""
  const i = s.indexOf(" ")
  const id = (i < 0 ? s : s.slice(0, i)).toLowerCase()
  const rest = i < 0 ? "" : s.slice(i)
  return (DISTRO_NAME[id] ?? id[0].toUpperCase() + id.slice(1)) + rest
}

export const osName = (os: string) => os.replace(/ GNU\/Linux/, "").replace(/ \([^)]*\)/g, "").replace(/\.\d+ LTS/, " LTS")

export const systemQuery = queryOptions({
  queryKey: ["system"],
  queryFn: ({ signal }) => api.get<SystemInfo>("/system", undefined, signal),
  refetchInterval: 30_000,
})
export const useSystem = () => useQuery(systemQuery)

// Invalidate active views only when the server's store generation advances.
export function useDataSync() {
  const qc = useQueryClient()
  const version = useSystem().data?.data_version
  const prev = useRef<number | undefined>(undefined)
  useEffect(() => {
    if (version === undefined) return
    if (prev.current !== undefined && prev.current !== version) {
      for (const key of [["hosts"], ["host"], ["images"], ["patch"], ["patch-advisories"], ["eol"], ["findings"], ["findings-facets"], ["target-name"], ["vuln"], ["vuln-scopes"], ["page"]] as const) {
        void qc.invalidateQueries({ queryKey: key })
      }
    }
    prev.current = version
  }, [version, qc])
}

// Agents up to v0.3.0 numbered themselves 3.x; later ones carry the release.
export function agentOutdated(host: string | undefined, current: string | undefined): boolean {
  const parse = (v?: string) => /^v?(\d+)\.(\d+)\.(\d+)/.exec(v?.trim() ?? "")?.slice(1).map(Number)
  const [h, c] = [parse(host), parse(current)]
  if (!h || !c) return false
  if (h[0] >= 3 && c[0] < 3) return true
  const i = h.findIndex((n, k) => n !== c[k])
  return i >= 0 && h[i] < c[i]
}
