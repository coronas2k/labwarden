// Typed client for the LabWarden REST API (/api/v1).

export type Severity = "Critical" | "High" | "Medium" | "Low" | "Negligible" | "Unknown"
export type TriageStatus = "open" | "acknowledged" | "ignored" | "false_positive"
export type TriageScopeKind = "global" | "group" | "host" | "target"

export interface TriageRule {
  id: number
  vuln_id: string
  description?: string
  aliases?: string
  severity: Severity
  kev: boolean
  scope: TriageScopeKind
  host_id: number
  target_id: number
  group: string
  scope_label: string
  status: TriageStatus
  note: string
  expires_at: string
  expired: boolean
  created_at: string
  updated_at: string
}

export interface Counts {
  critical: number
  high: number
  medium: number
  low: number
  negligible: number
  unknown: number
  total: number
  fixable: number
}

export interface List<T> {
  items: T[]
  total: number
  page: number
  size: number
}

export interface EOLInfo {
  state: "eol" | "approaching" | "ok"
  product: string
  cycle: string
  eol_from?: string
  days_left?: number
}

export interface DailyStat extends Counts {
  day: string
  hosts: number
  /** Absent in the history of one host or group. */
  kev?: number
}

export interface VulnRow {
  id: string
  severity: Severity
  description: string
  aliases: string
  cvss: number
  epss: number
  epss_pct: number
  kev: boolean
  risk: number
  hosts: number
  host_names?: string
  instances: number
  open?: number
  packages: string
  fixable: boolean
  first_seen: string
  status: TriageStatus
}

export interface FindingRow {
  id: number
  vuln_id: string
  aliases?: string
  description?: string
  severity: Severity
  pkg_name: string
  pkg_version: string
  pkg_type: string
  purl: string
  location: string
  fix_state: string
  fix_versions: string
  risk: number
  epss: number
  kev: boolean
  cvss: number
  first_seen: string
  target_id: number
  target_name: string
  host_id: number
  host_name: string
  group: string
  status: TriageStatus
}

export interface HostVulnRow extends Counts {
  host_id: number
  host_name: string
  group: string
  kind: string
  vulns: number
  kev: number
  max_risk: number
  first_seen: string
  last_seen?: string
}

export interface LocationRow extends Counts {
  location: string
  host_id: number
  host_name: string
  target_id: number
  target_name: string
  packages: string
  vulns: number
  kev: number
  max_risk: number
  first_seen: string
  last_seen?: string
}

export interface PackageRemediationRow extends Counts {
  target_id: number
  target_name: string
  host_id: number
  host_name: string
  group: string
  pkg_name: string
  pkg_version: string
  pkg_type: string
  fix_versions: string
  vulns: number
  findings: number
  kev: number
  max_risk: number
  score: number
}

export interface PackageTarget {
  id: number
  name: string
  host_id: number
  host_name: string
  group: string
  location: string
}

export interface PackageIndexStats {
  indexed: number
  pending: number
  failed: number
}

export interface PackageInventoryRow extends Counts {
  name: string
  version: string
  pkg_type: string
  purl: string
  hosts: number
  targets: PackageTarget[]
  vulns: number
  kev: number
}

export interface PackageList extends List<PackageInventoryRow> {
  index_status: PackageIndexStats
}

export interface VulnDetail {
  id: string
  severity: Severity
  description: string
  data_source: string
  namespace: string
  urls: string
  cvss: number
  cvss_vector: string
  epss: number
  epss_pct: number
  kev: boolean
  cwes: string
  aliases: string
  risk: number
  first_seen: string
  updated_at: string
  status: TriageStatus
  note: string
  expires_at: string
}

export interface VulnScopeHost {
  id: number
  name: string
  group: string
}

export interface VulnScopeTarget {
  id: number
  name: string
  host_name: string
}

export interface VulnScopes {
  hosts: VulnScopeHost[]
  targets: VulnScopeTarget[]
}

export interface VulnDetailResponse {
  vulnerability: VulnDetail
  affected?: FindingRow[]
  affected_total?: number
  hosts?: VulnScopeHost[]
  targets?: VulnScopeTarget[]
  active_count?: number
  effective_status?: TriageStatus
  triage_rules: TriageRule[] | null
  fix_ids?: string[]
  stay_fix_ids?: string[]
  stuck_count?: number
  stuck_packages?: string[]
}

export interface FacetBucket {
  name: string
  count: number
}

export interface FindingsQueues {
  needs: number
  kev: number
  fresh_7d: number
  fixable: number
  no_fix: number
}

export interface FindingsFacets {
  data_version: number
  total_vulns: number
  queues: FindingsQueues
  severity: Record<string, number>
  fix_state: Record<string, number>
  pkg_type: FacetBucket[]
  group: FacetBucket[]
}

export type HostStatus = "ok" | "stale" | "failing"

export interface HostRow extends Counts {
  id: number
  name: string
  kind: string
  group: string
  os: string
  arch: string
  ip: string
  agent_version: string
  notes: string
  interval_sec: number
  first_seen: string
  last_seen: string
  last_run_status: string
  status: HostStatus
  targets: number
  score: number
  kev?: number
  eol?: EOLInfo
  eol_targets?: number
  eol_approaching_targets?: number
}

// One image running somewhere: a repository and tag at one digest, across
// every host that runs it (GET /images).
export type ImageStatus = "current" | "outdated" | "unchecked" | "not_found" | "error" | "pinned" | "local"

export interface ImageHost {
  id: number
  name: string
  containers: string[]
  target_id?: number
  target_ids?: number[]
}

export interface ImageRow extends Counts {
  name: string
  repository: string
  registry: string
  tag: string
  ref: string
  pinned_digest: string
  digest: string // "" = built locally
  image_id: string
  image_created: string // "" = unknown
  status: ImageStatus
  hosts: ImageHost[]
  containers: number
  first_seen: string
  last_seen: string
  target_id: number
  vulns: number
  kev: number
  score: number
  // The last upstream check; empty for local and pinned images.
  upstream_digest: string
  drift: boolean // the tag points at another build upstream
  newest_tag: string
  newest_in_major: string
  checked_at: string
  check_error: string // why the last check did not finish
  update_since: string // since when an update is available
}

export interface TargetRow extends Counts {
  id: number
  name: string
  type: string
  distro: string
  first_seen: string
  last_scanned: string
  retired_at: string
  has_sbom?: boolean
  eol?: EOLInfo
}

export interface PatchCounts {
  critical: number
  high: number
  medium: number
  low: number
  negligible: number
  unknown: number
}

export interface PatchHostCell {
  count: number
  critical: number
  kev: boolean
  counts: PatchCounts
}

export interface PatchPiece {
  name: string
  installed: string
  to: string
  stay?: string
  path: string
  held?: boolean
}

export interface PatchItem {
  host_id: number
  target_id: number
  target: string
  count: number
  pieces: PatchPiece[]
}

export type PatchFixKind = "os" | "app" | "binary" | "image" | "rebuild"
export type PatchBlockReason = "eol" | "image" | "unchecked" | "inexact" | "owned" | "unavailable" | "vendor" | "waiting" | "wontfix" | "unknown"

export interface PatchFix {
  id: string
  kind: PatchFixKind
  name: string
  type: string
  from: string
  to: string
  stay?: string
  unconfirmed: boolean
  image_key?: string
  host_ids: number[]
  packages: string[]
  count: number
  stay_count: number
  kev: number
  vuln_count: number
  stay_vuln_count: number
  counts: PatchCounts
  stay_counts: PatchCounts
  by_host: Record<number, PatchHostCell>
  stay_by_host?: Record<number, PatchHostCell>
  kev_clears?: Record<string, number>
  stay_kev_clears?: Record<string, number>
  items: PatchItem[]
  effect?: { now: number; after: number; added: number } // vulnerabilities before and after; only when the newer image was scanned
  effect_error?: string // why it could not be scanned
}

export interface PatchBlock {
  id: string
  reason: PatchBlockReason
  name: string
  detail: string
  host_ids: number[]
  packages: string[]
  count: number
  kev: number
  vuln_count: number
  counts: PatchCounts
  by_host: Record<number, PatchHostCell>
  eol?: EOLInfo
  origin?: string // vendor blocks only
  image_status?: ImageStatus // unchecked blocks only; absent when the image's references differ
  newer_tag?: string // image blocks only: a newer image that was scanned and still has these
}

export interface PatchSummary {
  active: number
  fixable: number
  waiting: number
  kev: number
  fresh_7d: number
  by_host: Record<number, number>
  fixable_by_host: Record<number, number>
  waiting_by_host: Record<number, number>
  /** Only the groups with open findings. */
  by_group: Record<string, PatchGroupSummary>
}

export type PatchGroupSummary = Pick<PatchSummary, "active" | "fixable" | "waiting" | "kev" | "fresh_7d">

export interface PatchWaitingVuln {
  id: string
  label: string
  title: string
  severity: "critical" | "high" | "medium" | "low" | "negligible" | "unknown"
  cvss: number
  kev: boolean
  reason: PatchBlockReason
  packages: string[]
}

export interface PatchResponse {
  data_version: number
  summary: PatchSummary
  kev_totals: Record<string, number>
  fixes: PatchFix[]
  blocks: PatchBlock[]
  waiting_vulns?: PatchWaitingVuln[]
}

export interface PatchAdvisoryTarget {
  id: number
  name: string
  host_name: string
}

export interface PatchAdvisory {
  id: string
  label: string
  title: string
  severity: "critical" | "high" | "medium" | "low" | "negligible" | "unknown"
  cvss: number
  epss: number
  epss_pct: number
  risk: number
  kev: boolean
  aliases?: string[]
  host_ids?: number[]
  targets?: PatchAdvisoryTarget[]
}

export interface PatchAdvisoriesResponse {
  advisories: PatchAdvisory[]
  remaining?: PatchAdvisory[]
}

export interface GroupRow extends Counts {
  name: string
  hosts: number
  stale: number
}

export interface ScanRow extends Counts {
  id: number
  host_id: number
  host_name: string
  target_id: number
  target_name: string
  target_type: string
  source: string
  run_id?: string
  grype_version: string
  db_built: string
  scanned_at: string
  received_at: string
  duration_ms: number
  new: number
  fixed: number
}

export interface DiffFinding {
  vuln_id: string
  severity: Severity
  pkg_name: string
  pkg_version: string
  pkg_type: string
  location: string
  fix_state: string
  fix_versions: string
  kev: boolean
  cvss: number
  epss: number
  risk: number
  first_seen: string
}

export interface ScanDiff {
  scan: ScanRow
  previous_scan_id: number
  available: boolean
  reason?: string
  added: DiffFinding[]
  resolved: DiffFinding[]
}

export interface EventRow {
  id: number
  ts: string
  level: "debug" | "info" | "warn" | "error"
  source: string
  host: string
  run_id: string
  message: string
}

export interface Token {
  id: number
  name: string
  prefix: string
  created_at: string
  last_used: string
  expires_at: string // "" = never
  max_uses: number // 0 = no limit
  uses: number
  revoked_at: string
}

export interface APIToken {
  id: number
  name: string
  prefix: string
  created_at: string
  last_used: string
  last_ip: string
  expires_at: string
  revoked_at: string
}

export interface AgentCredential {
  id: number
  host: string
  prefix: string
  created_at: string
  last_used: string
  last_ip: string
  enrolled_by: string
}

export interface CentralTarget {
  id: number
  ref: string
  host_name: string
  group: string
  interval_min: number
  enabled: boolean
  last_run: string
  last_status: string
  created_at: string
}

export interface SystemInfo {
  version: string
  auth_enabled: boolean
  max_report_mb: number
  install_sha256: string
  agent_version: string // AGENT_VERSION of the agent script this server hands out
  data_version?: number
  notify: {
    enabled: boolean
    format: string
    min_severity: string
    kev: boolean
    fixable_only?: boolean
    groups?: string[]
    window_sec?: number
    operational?: boolean
    digest?: string // "off" | "daily" | "weekly"
    digest_at?: string // "HH:MM"
  }
  scanner: {
    available: boolean
    grype_version: string
    db_built: string
    db_schema: string
    db_checked: string
    db_error?: string
    running?: string
  }
  queue: {
    queued: number
    running: number
    failed_24h: number
    rematching: number
    last_rematch?: string
    next_db_update: string
    image_checks: number
  }
  image_check: {
    enabled: boolean
    interval_hours: number
    registries: string[]
    with_credentials: string[] // registry host names only
    last_checked: string
    scan_newer: boolean
  }
  metrics?: {
    enabled: boolean
    mode: string // "off" | "bearer"
    dedicated_token: boolean
  }
  eol?: {
    enabled: boolean
    fetched_at: string
    cycles: number
  }
}

export type NotifyEvent = "scan" | "rematch" | "op" | "digest"

/** A webhook. The server never returns its address, only the scheme and host. */
export interface NotifyChannel {
  id: number
  name: string
  enabled: boolean
  format: string
  min_severity: string
  kev: boolean
  fixable_only: boolean
  groups: string[]
  events: NotifyEvent[]
  target: string
  has_secret: boolean
  read_only: boolean // set by LABWARDEN_NOTIFY_*
  error?: string // why it cannot send
}

export interface Me {
  authenticated: boolean
  auth_enabled: boolean
  password_login: boolean
  oidc_url?: string // starts a login at the identity provider
  oidc_issuer?: string // these three only when authenticated
  user?: string // who signed in, unknown for the password
  version?: string
}

export class ApiError extends Error {
  status: number
  constructor(status: number, message: string) {
    super(message)
    this.status = status
  }
}

type Params = Record<string, string | number | boolean | string[] | undefined | null>

export function qs(params: Params = {}): string {
  const u = new URLSearchParams()
  for (const [k, v] of Object.entries(params)) {
    if (v === undefined || v === null || v === "" || v === false) continue
    if (Array.isArray(v)) {
      for (const item of v) if (item !== "") u.append(k, item)
    } else {
      u.set(k, String(v))
    }
  }
  const s = u.toString()
  return s ? `?${s}` : ""
}

let onUnauthorized: () => void = () => {}
export function setUnauthorizedHandler(fn: () => void) {
  onUnauthorized = fn
}

async function request<T>(method: string, path: string, body?: unknown, signal?: AbortSignal): Promise<T> {
  const init: RequestInit = {
    method,
    credentials: "same-origin",
    headers: body !== undefined ? { "Content-Type": "application/json" } : undefined,
    body: body !== undefined ? JSON.stringify(body) : undefined,
  }
  if (signal) init.signal = signal
  const res = await fetch(`/api/v1${path}`, init)
  if (res.status === 401 && !path.startsWith("/auth/")) onUnauthorized()
  if (!res.ok) {
    let msg = res.statusText
    try {
      const j = await res.json()
      msg = j.error ?? msg
    } catch {
      /* not JSON */
    }
    throw new ApiError(res.status, msg)
  }
  return (await res.json()) as T
}

export const api = {
  get: <T>(path: string, params?: Params, signal?: AbortSignal) => request<T>("GET", path + qs(params), undefined, signal),
  post: <T>(path: string, body: unknown = {}) => request<T>("POST", path, body),
  put: <T>(path: string, body: unknown) => request<T>("PUT", path, body),
  patch: <T>(path: string, body: unknown) => request<T>("PATCH", path, body),
  del: <T>(path: string) => request<T>("DELETE", path),
}
