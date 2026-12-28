import { useState, type ReactNode } from "react"
import { Link, useSearchParams } from "react-router"
import { useQuery } from "@tanstack/react-query"
import { Bell, Plus } from "lucide-react"
import { Confirm } from "@/components/confirm"
import { Empty, Health, Inspector, Nothing, SideSheet } from "@/components/parts"
import { Definition, Env, Group, Loaded, Title } from "@/components/settings"
import { Button } from "@/components/ui/button"
import { Checkbox } from "@/components/ui/checkbox"
import { Input } from "@/components/ui/input"
import { Label } from "@/components/ui/label"
import { RadioGroup, RadioGroupItem } from "@/components/ui/radio-group"
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select"
import { Switch } from "@/components/ui/switch"
import { useAction } from "@/hooks"
import { api, type NotifyChannel, type NotifyEvent, type SystemInfo } from "@/lib/api"
import { span } from "@/lib/format"
import { useSystem } from "@/lib/model"
import { hostsQuery } from "@/lib/queries"
import { useSheet } from "@/lib/useSheet"

const KEY = ["notify-channels"] as const
const EVENTS: { id: NotifyEvent; label: string; help: string }[] = [
  { id: "scan", label: "New findings from scans", help: "From agents and registry scans." },
  { id: "rematch", label: "New findings from database updates", help: "When a newer vulnerability database matches packages you already have." },
  { id: "op", label: "Host and server problems", help: "Silent hosts, failed scans, outdated images with serious findings, database trouble." },
  { id: "digest", label: "Summary", help: "A regular overview of new, fixed and open findings." },
]
const SEVERITIES = ["Critical", "High", "Medium", "Low"]
const FORMATS: [string, string][] = [["json", "JSON (Slack, Discord, Mattermost, Gotify, others)"], ["ntfy", "ntfy"]]

const digestTime = (n: SystemInfo["notify"]) => `${n.digest === "weekly" ? "Mondays" : "Every day"} at ${n.digest_at}`
/** The scheme and host, without the "/…" that stands for the hidden rest. */
const host = (c: NotifyChannel) => c.target.replace(/\/…$/, "")
const sendsFindings = (events: NotifyEvent[]) => events.includes("scan") || events.includes("rematch")

function what(c: NotifyChannel): string[] {
  const has = (e: NotifyEvent) => c.events.includes(e)
  const from = has("scan") && has("rematch") ? "" : has("scan") ? ", from scans only" : ", from database updates only"
  return [
    ...(sendsFindings(c.events) ? [`New findings: ${c.min_severity}${c.min_severity === "Critical" ? "" : " and worse"}${c.kev ? ", and known exploited" : ""}${c.fixable_only ? ", only with a fix" : ""}${from}`] : []),
    ...(has("op") ? ["Host and server problems"] : []),
    ...(has("digest") ? ["Summary"] : []),
  ]
}

export function Notifications() {
  const system = useSystem()
  const channels = useQuery({ queryKey: KEY, queryFn: () => api.get<{ channels: NotifyChannel[] }>("/notify/channels"), select: (r) => r.channels })
  return <Loaded q={system} what="The settings">{(s) => <Loaded q={channels} what="The channels">{(cs) => <Channels channels={cs} notify={s.notify} locked={!s.auth_enabled} />}</Loaded>}</Loaded>
}

function Channels({ channels, notify, locked }: { channels: NotifyChannel[]; notify: SystemInfo["notify"]; locked: boolean }) {
  // The sheet's URL holds only the id of the channel, never its address.
  const sheet = useSheet("notify-channel", ["channel"])
  const [sp] = useSearchParams()
  const id = sp.get("channel")
  const editing = channels.find((c) => String(c.id) === id && !c.read_only)
  const test = useAction((c: NotifyChannel) => api.post(c.read_only ? "/notify/test" : `/notify/channels/${c.id}/test`), (_, c) => `Test message sent to ${c.name}`, "The test message was not sent", undefined, [])
  const toggle = useAction((c: NotifyChannel) => api.patch(`/notify/channels/${c.id}`, { enabled: !c.enabled }), (_, c) => `${c.name} turned ${c.enabled ? "off" : "on"}`, "That did not work", undefined, [KEY])
  return (
    <>
      <Title end={!locked && <Button variant="outline" onClick={() => sheet.show()}><Plus /> Add channel</Button>}>Channels</Title>
      {locked && <p className="mb-4 text-muted-foreground">Channels can only be added, changed or tested here while sign-in is on. Without it, use the <Env>LABWARDEN_NOTIFY_*</Env> variables. Channels added earlier keep sending.</p>}
      <Group>
        {channels.length ? (
          <table className="tbl"><thead><tr><th>Channel</th><th>Sends</th><th>On</th><th><span className="sr-only">Actions</span></th></tr></thead><tbody>{channels.map((c) => {
            // The server refuses changes to a channel whose settings it cannot read.
            const damaged = !c.events.length
            return (
              <tr key={c.id}>
                <td className="min-w-44">
                  <span className="font-medium [overflow-wrap:anywhere]">{c.name}</span>
                  <span className="block text-xs text-muted-foreground [overflow-wrap:anywhere]">{host(c)}</span>
                  {c.error && <span className="block max-w-72 text-xs [&>span]:whitespace-normal"><Health health="failing">Cannot send: {c.error}</Health></span>}
                </td>
                <td className="min-w-52">{what(c).map((line) => <span key={line} className="block">{line}</span>)}{!damaged && <span className="block text-xs text-muted-foreground [overflow-wrap:anywhere]">{c.groups.length ? `Groups: ${c.groups.join(", ")}` : "All groups"}</span>}</td>
                <td>{c.read_only ? <span className="text-xs whitespace-nowrap text-muted-foreground">Set in .env</span> : <Switch checked={c.enabled} disabled={locked || damaged || toggle.isPending} aria-label={`Send to ${c.name}`} onCheckedChange={() => toggle.mutate(c)} />}</td>
                <td className="n whitespace-nowrap">
                  {(c.read_only || !locked) && <Button size="sm" variant="ghost" className="align-middle" disabled={Boolean(c.error) || test.isPending} aria-label={`Send a test message to ${c.name}`} onClick={() => test.mutate(c)}>Test</Button>}
                  {!c.read_only && !locked && <>
                    {!damaged && <Button size="sm" variant="ghost" className="align-middle" aria-label={`Edit ${c.name}`} onClick={() => sheet.showWith({ channel: c.id })}>Edit</Button>}
                    <Confirm quiet danger label="Delete" title={`Delete ${c.name}?`} body="Nothing more is sent there, and alerts still waiting for it are dropped. To use it again you need its address." run={() => api.del(`/notify/channels/${c.id}`)} done={`${c.name} deleted`} invalidate={[KEY]} />
                  </>}
                </td>
              </tr>
            )
          })}</tbody></table>
        ) : <Empty icon={<Bell />} title="Notifications are off">{locked ? <>Set <Env>LABWARDEN_NOTIFY_URL</Env> on the server to a webhook address and restart it.</> : "Add a channel to hear about new critical and exploited findings."}</Empty>}
      </Group>
      <p className="mt-3 text-muted-foreground">Failed deliveries are listed in the <Link className="link text-foreground" to="/activity/logs">log</Link>.</p>
      <Title>For every channel</Title>
      <Definition rows={[
        ["New findings", notify.window_sec ? `At most one message every ${span(notify.window_sec).replace(/^1 /, "")}` : "Sent at once"],
        ["Summary", <>{digestTime(notify)}. <Env>LABWARDEN_NOTIFY_DIGEST</Env> and <Env>LABWARDEN_NOTIFY_DIGEST_AT</Env> change it</>],
      ]} />
      <SideSheet open={sheet.open} onOpenChange={(o) => !o && sheet.hide()} title={id ? "Edit channel" : "Add a channel"}>
        {sheet.open && (locked ? <Nothing>Channels can only be changed while sign-in is on.</Nothing>
          : id && !editing ? <Nothing>There is no such channel. It may have been deleted.</Nothing>
          : <ChannelForm key={id ?? "new"} channel={editing} digest={digestTime(notify)} onDone={sheet.hide} />)}
      </SideSheet>
    </>
  )
}

const Tick = ({ checked, onChange, label, help }: { checked: boolean; onChange: (on: boolean) => void; label: string; help?: ReactNode }) => (
  <Label className="flex items-start gap-2.5 leading-5 font-normal"><Checkbox className="mt-[0.1875rem]" checked={checked} onCheckedChange={(v) => onChange(v === true)} /><span className="min-w-0 [overflow-wrap:anywhere]">{label}{help && <span className="block text-xs text-muted-foreground">{help}</span>}</span></Label>
)

function ChannelForm({ channel, digest, onDone }: { channel?: NotifyChannel; digest: string; onDone: () => void }) {
  const [form, setForm] = useState(() => ({
    name: channel?.name ?? "",
    format: channel?.format ?? "json",
    min_severity: channel?.min_severity ?? "Critical",
    kev: channel?.kev ?? true,
    fixable_only: channel?.fixable_only ?? false,
    events: channel?.events ?? (["scan", "rematch"] as NotifyEvent[]),
    groups: channel?.groups ?? [],
  }))
  const [url, setUrl] = useState("")
  const [some, setSome] = useState(form.groups.length > 0)
  const known = useQuery({ ...hostsQuery, select: (hs) => hs.map((h) => h.group).filter(Boolean) }).data ?? []
  // A chosen group stays listed even when no host is in it now.
  const groups = [...new Set([...known, ...(channel?.groups ?? [])])].sort()
  const flip = <T,>(list: T[], v: T, on: boolean) => on ? [...list, v] : list.filter((x) => x !== v)
  const ready = Boolean(form.name.trim() && (channel || url.trim()) && form.events.length && (!some || form.groups.length))
  const save = useAction(
    () => {
      const body = { ...form, name: form.name.trim(), groups: some ? form.groups : [], ...(url.trim() ? { url: url.trim() } : {}) }
      return channel ? api.patch(`/notify/channels/${channel.id}`, body) : api.post("/notify/channels", body)
    },
    channel ? "Channel saved" : "Channel added. Send it a test message to check the address",
    channel ? "The channel was not saved" : "The channel was not added",
    onDone,
    [KEY],
  )
  return (
    <form className="h-full" onSubmit={(e) => { e.preventDefault(); if (ready && !save.isPending) save.mutate() }}>
      <Inspector title={channel ? `Edit ${channel.name}` : "Add a channel"} note={channel ? undefined : "It gets what happens from now on, not older findings."} actions={<><Button type="submit" disabled={!ready || save.isPending}>{save.isPending ? "Saving" : channel ? "Save" : "Add channel"}</Button><Button type="button" variant="outline" onClick={onDone}>Cancel</Button></>}>
        <div className="mt-5 space-y-5">
          <div className="grid gap-1.5"><Label htmlFor="nc-name">Name</Label><Input id="nc-name" autoFocus={!channel} required maxLength={64} value={form.name} onChange={(e) => setForm({ ...form, name: e.target.value })} placeholder="Phone" /></div>
          <div className="grid gap-1.5">
            <Label htmlFor="nc-url">Webhook address</Label>
            <Input id="nc-url" type="url" required={!channel} maxLength={2048} autoComplete="off" spellCheck={false} value={url} onChange={(e) => setUrl(e.target.value)} placeholder={channel ? "Leave empty to keep the current one" : "https://ntfy.sh/your-topic"} aria-describedby="nc-url-h" />
            <p id="nc-url-h" className="text-xs text-muted-foreground [overflow-wrap:anywhere]">{channel ? `Now at ${host(channel)}. The full address is never shown.` : "Stored encrypted. Only the server name is shown afterwards."}</p>
          </div>
          <div className="grid gap-1.5"><Label htmlFor="nc-format">Format</Label><Select value={form.format} onValueChange={(format) => setForm({ ...form, format })}><SelectTrigger id="nc-format" className="w-full"><SelectValue /></SelectTrigger><SelectContent position="popper">{FORMATS.map(([v, l]) => <SelectItem key={v} value={v}>{l}</SelectItem>)}</SelectContent></Select></div>
          <fieldset className="space-y-2.5"><legend className="mb-2 font-medium">Send</legend>{EVENTS.map((e) => <Tick key={e.id} label={e.label} help={e.id === "digest" ? `${e.help} ${digest}.` : e.help} checked={form.events.includes(e.id)} onChange={(on) => setForm({ ...form, events: flip(form.events, e.id, on) })} />)}</fieldset>
          {sendsFindings(form.events) && (
            <fieldset className="space-y-2.5"><legend className="mb-2 font-medium">Which findings</legend>
              <div className="grid gap-1.5"><Label htmlFor="nc-sev" className="font-normal">Lowest severity</Label><Select value={form.min_severity} onValueChange={(min_severity) => setForm({ ...form, min_severity })}><SelectTrigger id="nc-sev" className="w-full"><SelectValue /></SelectTrigger><SelectContent position="popper">{SEVERITIES.map((s) => <SelectItem key={s} value={s}>{s}</SelectItem>)}</SelectContent></Select></div>
              <Tick label="Known exploited ones at any severity" checked={form.kev} onChange={(kev) => setForm({ ...form, kev })} />
              <Tick label="Only when a fix exists" checked={form.fixable_only} onChange={(fixable_only) => setForm({ ...form, fixable_only })} />
            </fieldset>
          )}
          <fieldset className="space-y-2.5"><legend className="mb-2 font-medium">Which hosts</legend>
            <RadioGroup value={some ? "some" : "all"} onValueChange={(v) => setSome(v === "some")} aria-label="Which hosts" className="gap-2.5">
              <Label className="flex items-center gap-2.5 font-normal"><RadioGroupItem value="all" /> All groups</Label>
              <Label className="flex items-center gap-2.5 font-normal"><RadioGroupItem value="some" disabled={!groups.length} /> Only some groups</Label>
            </RadioGroup>
            {some && <div className="space-y-2.5 pl-6">{groups.map((g) => <Tick key={g} label={g} checked={form.groups.includes(g)} onChange={(on) => setForm({ ...form, groups: flip(form.groups, g, on) })} />)}</div>}
          </fieldset>
        </div>
      </Inspector>
    </form>
  )
}
