import { useState, type ReactNode } from "react"
import { Link, Navigate, useParams, useSearchParams } from "react-router"
import { useMutation, useQuery, useQueryClient, type UseQueryResult } from "@tanstack/react-query"
import { Bell, CloudCog, Cpu, KeyRound, LogOut, Play, Plus, RefreshCw, Server, type LucideIcon } from "lucide-react"
import { toast } from "sonner"
import { Commands, CopyButton, Empty, Failed, Health, Inspector, Nothing, Notice, Rows, SideSheet, When, Workspace } from "@/components/parts"
import { readScanner } from "@/components/scanner"
import { useSignOut } from "@/components/shell"
import { Button } from "@/components/ui/button"
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from "@/components/ui/dialog"
import { Input } from "@/components/ui/input"
import { Label } from "@/components/ui/label"
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select"
import { Switch } from "@/components/ui/switch"
import { useAction } from "@/hooks"
import { cn } from "@/lib/utils"
import { agentSnippets, agentUpdateSnippet, TTL_OPTIONS } from "@/lib/agent"
import { api, type AgentCredential, type APIToken, type CentralTarget, type Me, type SystemInfo, type Token } from "@/lib/api"
import { useSystem } from "@/lib/model"
import { hostsQuery } from "@/lib/queries"
import { ago, exact, num, plural, span, until } from "@/lib/format"
import { useSheet } from "@/lib/useSheet"
import { Confirm } from "@/pages/host"
import { insecure } from "@/pages/login"

const SECTIONS: { id: string; label: string; icon: LucideIcon; note: string; wide?: boolean; body: () => ReactNode }[] = [
  { id: "enrollment", label: "Enrollment", icon: Server, wide: true, note: "An agent uses a token once, then keeps its own credential. Revoking a token only stops new enrollments.", body: () => <Enrollment /> },
  { id: "api", label: "API tokens", icon: KeyRound, note: "Read-only access for scripts and dashboards. A token cannot change anything or read secrets.", body: () => <ApiTokens /> },
  { id: "registry", label: "Registry scans", icon: CloudCog, note: "Images the server pulls and scans itself. They need no agent.", body: () => <Registry /> },
  { id: "notifications", label: "Notifications", icon: Bell, note: "Set on the server through its environment, so they show here but do not change here.", body: () => <Notifications /> },
  { id: "system", label: "Scanner and system", icon: Cpu, note: "One vulnerability database on the server. Each new one is matched against every stored package list.", body: () => <System /> },
]

export function SettingsPage() {
  const { section } = useParams()
  const [sp] = useSearchParams()
  if (!section && sp.get("sheet") === "add-image") {
    return <Navigate to={`/settings/registry?${sp.toString()}`} replace />
  }
  const active = section ?? "enrollment"
  const s = SECTIONS.find((x) => x.id === active)
  return (
    <Workspace bodyClass="md:grid md:grid-cols-[14.25rem_minmax(0,1fr)]">
      <nav aria-label="Settings" className="flex gap-1 border-b bg-muted px-2.5 py-2.5 text-[0.8125rem] max-md:overflow-x-auto md:flex-col md:gap-0.5 md:border-r md:border-b-0 md:py-3">
        <h1 className="sr-only">Settings</h1>
        {SECTIONS.map((x) => {
          const Icon = x.icon
          return (
            <Link
              key={x.id}
              to={`/settings/${x.id}`}
              replace
              aria-current={x.id === active ? "page" : undefined}
              className="group flex shrink-0 items-center gap-2 rounded px-2.5 py-1.5 whitespace-nowrap text-foreground/85 transition-colors outline-none hover:bg-hover hover:text-foreground focus-visible:ring-2 focus-visible:ring-ring/50 aria-[current=page]:bg-foreground/8 aria-[current=page]:font-semibold aria-[current=page]:text-foreground dark:aria-[current=page]:bg-foreground/10"
            >
              <Icon className="size-3.5 shrink-0 text-muted-foreground transition-colors group-hover:text-foreground group-aria-[current=page]:text-primary" aria-hidden="true" />
              <span>{x.label}</span>
            </Link>
          )
        })}
      </nav>
      <div key={active} className="min-w-0 p-6 pb-12 md:pt-6 lg:overflow-y-auto">
        {insecure && <div className="mb-6 max-w-[44rem]"><Notice title="This page is not encrypted">Your password and new tokens cross the network readable by others on it. Set LABWARDEN_TLS_CERT and LABWARDEN_TLS_KEY, or put an HTTPS proxy in front.</Notice></div>}
        {s ? <div className={s.wide ? "max-w-[44rem] xl:max-w-[92rem]" : "max-w-[44rem]"}><h2 className="text-lg">{s.label}</h2><p className="mt-0.5 mb-5 text-muted-foreground">{s.note}</p>{s.body()}</div> : <Nothing>There is no such setting.</Nothing>}
      </div>
    </Workspace>
  )
}

/** Flat editorial section container — no floating card frame. */
const Group = ({ children, className }: { children: ReactNode; className?: string }) => <div className={cn("overflow-x-auto [&_.tbl_:is(th,td):first-child]:pl-0 [&_.tbl_:is(th,td):last-child]:pr-0", className)}>{children}</div>
const Title = ({ children, end, id }: { children: ReactNode; end?: ReactNode; id?: string }) => <div id={id} className="mt-9 mb-3 flex min-h-8 scroll-mt-4 items-center justify-between gap-4 first:mt-0"><h3>{children}</h3>{end}</div>
const Definition = ({ rows }: { rows: [string, ReactNode][] }) => <Group><dl className="divide-y border-y">{rows.map(([k, v]) => <div key={k} className="grid gap-x-4 py-2.5 sm:grid-cols-[12rem_minmax(0,1fr)]"><dt className="text-muted-foreground">{k}</dt><dd className="min-w-0 [overflow-wrap:anywhere]">{v}</dd></div>)}</dl></Group>
function Loaded<T>({ q, what, children }: { q: UseQueryResult<T>; what: string; children: (d: T) => ReactNode }) {
  return q.data ? children(q.data) : q.isPending ? <Rows rows={3} /> : <Failed what={what} error={q.error!} onRetry={() => void q.refetch()} />
}

const state = (t: { revoked_at: string; expires_at: string; max_uses?: number; uses?: number }) => t.revoked_at ? "Revoked" : t.expires_at && Date.parse(t.expires_at) < Date.now() ? "Ended" : t.max_uses && (t.uses ?? 0) >= t.max_uses ? "Used up" : "Active"

/** The value of a new token, shown once and kept nowhere. */
function Reveal({ value, note, onClose }: { value: { name: string; value: string } | null; note?: ReactNode; onClose: () => void }) {
  return (
    <Dialog open={Boolean(value)} onOpenChange={(o) => !o && onClose()}>
      <DialogContent onInteractOutside={(e) => e.preventDefault()}>
        <DialogHeader><DialogTitle>{value?.name} is ready</DialogTitle><DialogDescription>Copy the token now. LabWarden stores only a fingerprint of it, so it cannot be shown again.</DialogDescription></DialogHeader>
        <code className="rounded-lg bg-code px-3 py-2.5 font-mono text-xs text-code-foreground select-all [overflow-wrap:anywhere]">{value?.value}</code>
        {note && <p className="text-xs text-muted-foreground">{note}</p>}
        <DialogFooter><Button variant="outline" onClick={onClose}>Done</Button><CopyButton text={value?.value ?? ""} label="Copy token" /></DialogFooter>
      </DialogContent>
    </Dialog>
  )
}

function TokenForm({ path, ttls, ttl: first, uses, invalidate, revealNote }: { path: string; ttls: [string, string][]; ttl: string; uses?: boolean; invalidate: string; revealNote?: ReactNode }) {
  const qc = useQueryClient()
  const [name, setName] = useState("")
  const [ttl, setTtl] = useState(first)
  const [max, setMax] = useState("")
  const [made, setMade] = useState<{ name: string; value: string } | null>(null)
  const create = useMutation({
    mutationFn: () => api.post<{ token: { name: string }; value: string }>(path, { name: name.trim(), ttl_hours: Number(ttl), ...(uses ? { max_uses: Number(max) || 0 } : {}) }),
    onSuccess: async (r) => { setMade({ name: r.token.name, value: r.value }); setName(""); setMax(""); await qc.invalidateQueries({ queryKey: [invalidate] }) },
    onError: (e) => toast.error("The token was not created", { description: e.message }),
  })
  return (
    <>
      <form className="mb-4 flex flex-wrap items-end gap-2" onSubmit={(e) => { e.preventDefault(); if (name.trim()) create.mutate() }}>
        <div className="grid min-w-40 flex-1 gap-1.5"><Label htmlFor="t-name">Name</Label><Input id="t-name" maxLength={64} value={name} onChange={(e) => setName(e.target.value)} /></div>
        {uses && <div className="grid w-24 gap-1.5"><Label htmlFor="t-max">Hosts</Label><Input id="t-max" type="number" min={1} value={max} onChange={(e) => setMax(e.target.value)} placeholder="No limit" /></div>}
        <div className="grid gap-1.5"><Label htmlFor="t-ttl">Valid for</Label><Select value={ttl} onValueChange={setTtl}><SelectTrigger id="t-ttl" className="w-28"><SelectValue /></SelectTrigger><SelectContent position="popper">{ttls.map(([v, l]) => <SelectItem key={v} value={v}>{l}</SelectItem>)}</SelectContent></Select></div>
        <Button type="submit" disabled={!name.trim() || create.isPending}>{create.isPending ? "Creating" : "Create token"}</Button>
      </form>
      <Reveal value={made} note={revealNote} onClose={() => { setMade(null); create.reset() }} />
    </>
  )
}

function Enrollment() {
  const addHost = useSheet("add-host")
  const system = useSystem()
  const tokens = useQuery({ queryKey: ["tokens"], queryFn: () => api.get<Token[]>("/tokens") })
  const creds = useQuery({ queryKey: ["credentials"], queryFn: () => api.get<AgentCredential[]>("/agent-credentials") })
  const hostIds = useQuery({ ...hostsQuery, select: (hs) => new Map(hs.map((h) => [h.name, h.id])) }).data
  const update = agentUpdateSnippet(system.data?.install_sha256).split("\n")
  const docker = agentSnippets({ sha256: system.data?.install_sha256 }).docker.replace(" -e LABWARDEN_TOKEN=<token>", "").split("\n")
  return (
    <div className="items-start gap-x-14 xl:grid xl:grid-cols-2">
      <div>
        <p className="mb-4 text-muted-foreground"><button type="button" onClick={addHost.show} className="link text-foreground">Add one host</button> to get a token and the install command together.</p>
        <Group>
          <TokenForm path="/tokens" ttls={TTL_OPTIONS} ttl="24" uses invalidate="tokens" />
          <Loaded q={tokens} what="The tokens">{(ts) => ts.length ? (
            <table className="tbl"><thead><tr><th>Name</th><th>State</th><th>Hosts</th><th>Ends</th><th>Last used</th><th><span className="sr-only">Revoke</span></th></tr></thead>
              <tbody>{ts.map((t) => { const s = state(t); return <tr key={t.id} className={s === "Active" ? undefined : "text-muted-foreground"}><td><span className="font-medium [overflow-wrap:anywhere]">{t.name}</span><span className="block font-mono text-xs text-muted-foreground">{t.prefix}…</span></td><td>{s}</td><td>{num(t.uses)}{t.max_uses ? ` of ${num(t.max_uses)}` : ""}</td><td className="whitespace-nowrap"><span title={t.expires_at && exact(t.expires_at)}>{until(t.expires_at)}</span></td><td className="whitespace-nowrap"><When t={t.last_used} /></td><td className="n">{s === "Active" && <Confirm quiet danger label="Revoke" title={`Revoke ${t.name}?`} body="No new host can enroll with it. Hosts that already did keep reporting." run={() => api.del(`/tokens/${t.id}`)} done={`${t.name} revoked`} invalidate={[["tokens"]]} />}</td></tr> })}</tbody>
            </table>
          ) : <Empty icon={<KeyRound />} title="No tokens">Create one to enroll your first host.</Empty>}</Loaded>
        </Group>
        <Title id="update">Update an agent</Title>
        <p className="mb-3 text-muted-foreground">This server hands out agent {system.data?.agent_version ?? ""}. On a Linux machine, run the installer again. It keeps the settings and needs no token.</p>
        <Commands lines={update} title="On the machine" />
        <p className="mt-3 mb-3 text-muted-foreground">To change a setting while you are at it, put it in front: <Env>sudo LABWARDEN_GROUP=media sh lw-install.sh</Env>. On a Docker host, remove the agent's container and start it again with this. It needs no token: the volume <Env>labwarden-agent-db</Env> holds the credential, so keep it — and only point an existing agent at the same server that enrolled it, because another server will reject and clear the stored credential.</p>
        <Commands lines={docker} title="On the Docker host" />
        <Title>Options of the installer</Title>
        <Definition rows={[
          ["LABWARDEN_SCAN_PATHS", "Which folders to scan"],
          ["LABWARDEN_SCHEDULE", "When to scan. Without it every 6 hours, catching up after downtime"],
          ["LABWARDEN_SCAN_DOCKER", "Scan the images of running containers too"],
          ["LABWARDEN_CA_FILE", <>The authority behind a self-signed certificate of this server. Pass <Env>--cacert</Env> to the download as well</>],
          ["Watch a run", <><Env>journalctl -u labwarden-agent -f</Env>, or without systemd <Env>tail -f /var/log/labwarden-agent.log</Env></>],
          ["Remove the agent", <Env key="rm">sudo sh lw-install.sh --uninstall</Env>],
        ]} />
        <Title>How it works</Title>
        <div className="space-y-3 text-muted-foreground">
          <p><b className="font-medium text-foreground">Schedule.</b> Each run reports its interval. A host that stays quiet for more than 2.5 intervals counts as silent, and one whose run ends in an error as failing.</p>
          <p><b className="font-medium text-foreground">Package lists.</b> The agent sends a list of installed packages, never files. If the server is away, it keeps the list and sends it with the next run.</p>
          <p><b className="font-medium text-foreground">Matching.</b> Only the server downloads the vulnerability database, once a day. It then matches every stored list again, so new vulnerabilities show up without waiting for the agents.</p>
        </div>
      </div>
      <div>
        <div className="xl:[&>div]:mt-0"><div className="mt-9 mb-3 flex min-h-8 items-center"><h3>Enrolled hosts</h3></div></div>
        <Group><Loaded q={creds} what="The enrolled hosts">{(cs) => cs.length ? (
          <table className="tbl"><thead><tr><th>Host</th><th>From</th><th>Enrolled</th><th>With token</th><th className="n">Credential used</th></tr></thead><tbody>{cs.map((c) => <tr key={c.id}><td>{hostIds?.has(c.host) ? <Link to={`/hosts/${hostIds.get(c.host)}`} className="font-medium hover:underline">{c.host}</Link> : <span className="font-medium">{c.host}</span>}<span className="block font-mono text-xs text-muted-foreground">{c.prefix}…</span></td><td className="text-muted-foreground">{c.last_ip || "Not known"}</td><td className="whitespace-nowrap text-muted-foreground"><When t={c.created_at} /></td><td className="text-muted-foreground [overflow-wrap:anywhere]">{c.enrolled_by}</td><td className="n whitespace-nowrap"><When t={c.last_used} /></td></tr>)}</tbody></table>
        ) : <Empty icon={<Server />} title="No enrolled hosts">A host shows up here after its agent's first run.</Empty>}</Loaded></Group>
      </div>
    </div>
  )
}

const API_TTL: [string, string][] = [["24", "24 hours"], ["168", "7 days"], ["720", "30 days"], ["2160", "90 days"], ["0", "No end"]]
function ApiTokens() {
  const q = useQuery({ queryKey: ["api-tokens"], queryFn: () => api.get<APIToken[]>("/api-tokens") })
  return (
    <Group>
      <TokenForm path="/api-tokens" ttls={API_TTL} ttl="2160" invalidate="api-tokens" revealNote={<>Send it with requests as <Env>Authorization: Bearer &lt;token&gt;</Env>.</>} />
      <Loaded q={q} what="The tokens">{(ts) => ts.length ? (
        <table className="tbl"><thead><tr><th>Name</th><th>State</th><th>Ends</th><th>Last used</th><th><span className="sr-only">Revoke</span></th></tr></thead><tbody>{ts.map((t) => { const s = state(t); return <tr key={t.id} className={s === "Active" ? undefined : "text-muted-foreground"}><td><span className="font-medium">{t.name}</span><span className="block font-mono text-xs text-muted-foreground">{t.prefix}…</span></td><td>{s}</td><td><span title={t.expires_at && exact(t.expires_at)}>{until(t.expires_at)}</span></td><td><When t={t.last_used} />{t.last_ip && <span className="block text-xs text-muted-foreground">from {t.last_ip}</span>}</td><td className="n">{s === "Active" && <Confirm quiet danger label="Revoke" title={`Revoke ${t.name}?`} body="Whatever uses it loses access at once." run={() => api.del(`/api-tokens/${t.id}`)} done={`${t.name} revoked`} invalidate={[["api-tokens"]]} />}</td></tr> })}</tbody></table>
      ) : <Empty icon={<KeyRound />} title="No API tokens">Create one for a script, a dashboard widget or Prometheus.</Empty>}</Loaded>
    </Group>
  )
}

function Registry() {
  const q = useQuery({ queryKey: ["central"], queryFn: () => api.get<CentralTarget[]>("/central-targets"), refetchInterval: 15_000 })
  const addImage = useSheet("add-image")
  const toggle = useAction((t: CentralTarget) => api.patch(`/central-targets/${t.id}`, { enabled: !t.enabled }), (_, t) => `${t.ref} ${t.enabled ? "paused" : "resumed"}`, "That did not work", undefined, [["central"]])
  const scan = useAction((t: CentralTarget) => api.post(`/central-targets/${t.id}/scan`), (_, t) => `Scan of ${t.ref} is in the queue`, "The scan did not start", undefined, [["central"], ["system"]])
  return (
    <>
      <Title end={<Button variant="outline" onClick={addImage.show}><Plus /> Add image</Button>}>Images</Title>
      <Group><Loaded q={q} what="The images">{(ts) => ts.length ? (
        <table className="tbl"><thead><tr><th>Image</th><th>Every</th><th>Last scan</th><th>On</th><th><span className="sr-only">Actions</span></th></tr></thead><tbody>{ts.map((t) => {
          const failed = Boolean(t.last_status && t.last_status !== "ok")
          const errText = failed ? t.last_status.replace(/^error:\s*/i, "") : ""
          return (
            <tr key={t.id}>
              <td><span className="font-medium [overflow-wrap:anywhere]">{t.ref}</span><span className="block text-xs text-muted-foreground">Listed as {t.host_name}, group {t.group}</span></td>
              <td className="whitespace-nowrap">{span(t.interval_min * 60)}</td>
              <td>
                {t.last_run ? (
                  <>
                    <span className="whitespace-nowrap"><Health health={failed ? "failing" : "ok"}>{failed ? "Failed " : ""}{ago(t.last_run)}</Health></span>
                    {errText && <span className="block max-w-60 truncate text-xs text-critical" title={t.last_status}>{errText}</span>}
                  </>
                ) : <span className="text-muted-foreground">Not yet</span>}
              </td>
              <td><Switch checked={t.enabled} disabled={toggle.isPending} aria-label={`Scan ${t.ref} on schedule`} onCheckedChange={() => toggle.mutate(t)} /></td>
              <td className="n whitespace-nowrap"><Button size="sm" variant="ghost" className="align-middle" disabled={scan.isPending} onClick={() => scan.mutate(t)}><Play /> Scan now</Button><Confirm quiet danger label="Remove" title={`Remove ${t.ref}?`} body="It is no longer scanned. Its findings go with the host it is listed under." run={() => api.del(`/central-targets/${t.id}`)} done={`${t.ref} removed`} invalidate={[["central"]]} /></td>
            </tr>
          )
        })}</tbody></table>
      ) : <Empty icon={<CloudCog />} title="No registry images">Add an image to scan it on a schedule, even when no host with an agent runs it.</Empty>}</Loaded></Group>
      <SideSheet open={addImage.open} onOpenChange={(o) => !o && addImage.hide()} title="Add a registry image">{addImage.open && <AddImage onDone={addImage.hide} />}</SideSheet>
    </>
  )
}
const EVERY: [string, string][] = [["360", "6 hours"], ["720", "12 hours"], ["1440", "Day"], ["10080", "Week"], ["custom", "Custom (minutes)"]]
function AddImage({ onDone }: { onDone: () => void }) {
  const [form, setForm] = useState({ ref: "", host_name: "registry", group: "images", every: "1440", customEvery: "60" })
  const intervalMin = form.every === "custom" ? Number(form.customEvery) : Number(form.every)
  const validInterval = Number.isInteger(intervalMin) && intervalMin >= 15
  const add = useAction(() => api.post("/central-targets", { ref: form.ref.trim(), host_name: form.host_name.trim(), group: form.group.trim(), interval_min: intervalMin }), "Image added. Its first scan is in the queue", "The image was not added", undefined, [["central"], ["system"]])
  const field = (k: "ref" | "host_name" | "group", label: string, help: ReactNode, placeholder?: string) => <div className="grid gap-1.5"><Label htmlFor={`ai-${k}`}>{label}</Label><Input id={`ai-${k}`} autoFocus={k === "ref"} required maxLength={k === "ref" ? 512 : 64} value={form[k]} onChange={(e) => setForm({ ...form, [k]: e.target.value })} placeholder={placeholder} aria-describedby={`ai-${k}-h`} /><p id={`ai-${k}-h`} className="text-xs text-muted-foreground">{help}</p></div>
  return (
    <form className="h-full" onSubmit={(e) => { e.preventDefault(); if (form.ref.trim() && validInterval) add.mutate(undefined, { onSuccess: onDone }) }}>
      <Inspector title="Add a registry image" note="The server pulls it and scans it on a schedule." actions={<><Button type="submit" disabled={!form.ref.trim() || !validInterval || add.isPending}>{add.isPending ? "Adding" : "Add image"}</Button><Button type="button" variant="outline" onClick={onDone}>Cancel</Button></>}>
        <div className="mt-5 space-y-5">
          {field("ref", "Image", <>For a private registry, mount Docker credentials into the server (see <a className="link" href="https://github.com/coronas2k/labwarden/blob/main/docs/setup/server-docker-compose.md#private-registries" target="_blank" rel="noopener noreferrer">Private registries</a>).</>, "ghcr.io/org/app:tag")}
          {field("host_name", "List under", "Images with the same name here show up together under Hosts.")}
          {field("group", "Group", "Used by filters and decisions.")}
          <div className="grid gap-1.5">
            <Label htmlFor="ai-every">Scan every</Label>
            <Select value={form.every} onValueChange={(every) => setForm({ ...form, every })}><SelectTrigger id="ai-every" className="w-full"><SelectValue /></SelectTrigger><SelectContent position="popper">{EVERY.map(([v, l]) => <SelectItem key={v} value={v}>{l}</SelectItem>)}</SelectContent></Select>
            {form.every === "custom" && (
              <>
                <Input id="ai-custom-every" type="number" min={15} step={1} required aria-label="Custom scan interval in minutes" aria-describedby="ai-custom-every-h" value={form.customEvery} onChange={(e) => setForm({ ...form, customEvery: e.target.value })} />
                <p id="ai-custom-every-h" className="text-xs text-muted-foreground">At least 15 minutes. 1440 is once a day.</p>
              </>
            )}
          </div>
        </div>
      </Inspector>
    </form>
  )
}

const Env = ({ children }: { children: string }) => <code className="rounded bg-muted px-1 py-0.5 font-mono text-xs">{children}</code>
const useSys = (body: (s: SystemInfo) => ReactNode) => { const q = useSystem(); return <Loaded q={q} what="The settings">{body}</Loaded> }

function Notifications() {
  const test = useAction(() => api.post("/notify/test"), "Test message sent", "The test message was not sent", undefined, [])
  return useSys(({ notify: n }) => n.enabled ? (
    <>
      <Definition rows={[
        ["Sent to", `A ${n.format} webhook`],
        ["New findings", `${n.min_severity} and worse${n.kev ? ", and everything known to be exploited" : ""}${n.fixable_only ? ", only when a fix exists" : ""}`],
        ["Groups", n.groups?.length ? n.groups.join(", ") : "All"],
        ["Bundled", n.window_sec ? `At most one message every ${span(n.window_sec).replace(/^1 /, "")}` : "No"],
        ["Hosts and server", n.operational ? "On: silent hosts, failed scans, database trouble" : <>Off. <Env>LABWARDEN_NOTIFY_OP=true</Env> turns it on</>],
        ["Summary", n.digest === "daily" ? `Every day at ${n.digest_at}` : n.digest === "weekly" ? `Mondays at ${n.digest_at}` : <>Off. Set <Env>LABWARDEN_NOTIFY_DIGEST</Env> to daily or weekly</>],
      ]} />
      <Button variant="outline" className="mt-4" disabled={test.isPending} onClick={() => test.mutate()}><Bell /> Send a test message</Button>
    </>
  ) : <Group><Empty icon={<Bell />} title="Notifications are off">Set <Env>LABWARDEN_NOTIFY_URL</Env> on the server to a webhook address and restart it. New critical and exploited findings are then sent there.</Empty></Group>)
}

function System() {
  const update = useAction(() => api.post("/db/update"), "Database update is in the queue", "The update did not start", undefined, [["system"]])
  const rematch = useAction(() => api.post("/rematch"), "Every package list is in the queue", "Matching did not start", undefined, [["system"]])
  const signOut = useSignOut()
  const me = useQuery<Me>({ queryKey: ["me"], enabled: false }).data
  const everywhere = useMutation({ mutationFn: () => signOut(true), onError: (e) => toast.error("Could not sign out", { description: e.message }) })
  return useSys((s) => {
    const { level, text } = readScanner(s)
    return (
      <>
        <Title end={<div className="flex gap-2"><Button variant="outline" disabled={update.isPending} onClick={() => update.mutate()}>Update database</Button><Button variant="outline" disabled={rematch.isPending} onClick={() => rematch.mutate()}><RefreshCw /> Match again</Button></div>}>Scanner</Title>
        {s.scanner.db_error && <div className="mb-3"><Notice title="The last database update failed"><p className="max-h-40 overflow-y-auto [overflow-wrap:anywhere]">{s.scanner.db_error}</p></Notice></div>}
        <Definition rows={[
          ["State", <Health key="state" health={level === "error" ? "failing" : "ok"}>{text}</Health>],
          ["Scanner", s.scanner.available ? `Grype ${s.scanner.grype_version}` : "Not found on the server"],
          ["Database", s.scanner.db_built ? `Built ${ago(s.scanner.db_built)}, schema ${s.scanner.db_schema}` : "Not downloaded yet"],
          ["Last look for a newer one", <When key="checked" t={s.scanner.db_checked} />],
          ["Next update", <span key="next" title={exact(s.queue.next_db_update)}>{until(s.queue.next_db_update)}</span>],
          ["Queue", `${s.queue.running} running, ${s.queue.queued} waiting, ${s.queue.failed_24h} failed in 24 hours${s.queue.rematching ? `. ${plural(s.queue.rematching, "list")} still to match with the newest database` : ""}`],
          ...(s.scanner.running ? [["Scanning now", s.scanner.running] as [string, ReactNode]] : []),
          ["Last full match", <When key="rematch" t={s.queue.last_rematch} />],
        ]} />
        <Title>Server</Title>
        <Definition rows={[
          ["LabWarden", s.version],
          ["Sign-in", s.auth_enabled ? "Password required" : <span className="font-medium text-critical">Off: LABWARDEN_AUTH_DISABLED is set</span>],
          ["Agent it hands out", s.agent_version],
          ["Largest report", `${s.max_report_mb} MB`],
          ["Image checks", s.image_check.enabled ? <>Every {span(s.image_check.interval_hours * 3600).replace(/^1 /, "")}, last {ago(s.image_check.last_checked)}<span className="block text-muted-foreground">{s.image_check.registries.join(", ")}</span><span className="block text-muted-foreground">{s.image_check.with_credentials.length ? `Signed in to ${s.image_check.with_credentials.join(", ")}` : "No registry credentials"}</span></> : <>Off. <Env>LABWARDEN_IMAGE_CHECK=true</Env> turns them on</>],
          ["End-of-life data", s.eol?.enabled ? `${plural(s.eol.cycles, "release")} from endoflife.date, updated ${ago(s.eol.fetched_at)}` : `${plural(s.eol?.cycles ?? 0, "release")}, not refreshed`],
          ["Prometheus metrics", s.metrics?.enabled ? <>On at <Env>/metrics</Env>, with a bearer{s.metrics.dedicated_token ? " or dedicated" : ""} token</> : <>Off. <Env>LABWARDEN_METRICS=bearer</Env> turns them on</>],
        ]} />
        <Title>Access</Title>
        {me?.auth_enabled === false ? <Notice title="Sign-in is off">Anyone who can reach this address can read and change everything. Remove LABWARDEN_AUTH_DISABLED to require the password.</Notice> : (
          <Group><div className="flex flex-wrap items-center justify-between gap-4 px-5 py-3"><div><p className="font-medium">Sign out everywhere</p><p className="text-muted-foreground">Ends every session, this one included. Agents and API tokens keep working.</p></div><Button variant="outline" disabled={everywhere.isPending} onClick={() => everywhere.mutate()}><LogOut /> Sign out everywhere</Button></div></Group>
        )}
      </>
    )
  })
}
