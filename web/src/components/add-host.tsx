import { useEffect, useRef, useState, type ReactNode } from "react"
import { Link } from "react-router"
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query"
import { Commands, CopyButton, Failed } from "@/components/parts"
import { Button } from "@/components/ui/button"
import { Input } from "@/components/ui/input"
import { Label } from "@/components/ui/label"
import { RadioGroup, RadioGroupItem } from "@/components/ui/radio-group"
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select"
import { Sheet, SheetContent, SheetDescription, SheetFooter, SheetHeader, SheetTitle } from "@/components/ui/sheet"
import { agentSnippets, AGENT_KINDS, TTL_OPTIONS, type AgentKind } from "@/lib/agent"
import { api, type HostRow, type List, type Token } from "@/lib/api"
import { useSystem } from "@/lib/model"
import { useSheet } from "@/lib/useSheet"

export function AddHost() {
  const sheet = useSheet("add-host")
  const [busy, setBusy] = useState(false)
  return (
    <Sheet open={sheet.open} onOpenChange={(o) => { if (!o && !busy) sheet.hide() }}>
      <SheetContent className="gap-0 overflow-hidden data-[side=right]:w-full data-[side=right]:sm:max-w-lg">{sheet.open && <Form close={sheet.hide} onBusy={setBusy} />}</SheetContent>
    </Sheet>
  )
}

const NOTE: Record<AgentKind, ReactNode> = {
  vm: "The second line checks the installer against this server, and the installer checks what it downloads. The first scan starts right away, then every 6 hours.",
  docker: "The Docker socket gives full control of the host, even when mounted read-only. The Docker Compose kind puts a read-only proxy in between.",
  podman: <>Root&apos;s Podman socket gives full control of the host, even when mounted read-only. This covers root&apos;s containers only. For one user&apos;s, see the <a className="link text-foreground" href="https://github.com/coronas2k/labwarden/blob/main/docs/setup/agent-podman.md" target="_blank" rel="noopener noreferrer">Podman guide</a>. For everyone&apos;s, choose Linux machine.</>,
  compose: "Save it on the Docker host, set LABWARDEN_HOST to its name and run docker compose up -d.",
}

let nextOpening = 0

function Form({ close, onBusy }: { close: () => void; onBusy: (busy: boolean) => void }) {
  const qc = useQueryClient()
  const system = useSystem()
  const [opening] = useState(() => ++nextOpening)
  const [kind, setKind] = useState<AgentKind>("vm")
  const [name, setName] = useState("New host")
  const [ttl, setTtl] = useState("24")
  const [max, setMax] = useState("1")
  // The value is shown once and lives only in this component.
  const create = useMutation({ mutationFn: () => api.post<{ token: Token; value: string }>("/tokens", { name: name.trim(), ttl_hours: Number(ttl), max_uses: Number(max) || 0 }), onSuccess: () => qc.invalidateQueries({ queryKey: ["tokens"] }) })
  useEffect(() => { onBusy(create.isPending); return () => onBusy(false) }, [create.isPending, onBusy])
  const [own, setOwn] = useState(false)
  const token = create.data?.value
  const ready = Boolean(token) || own
  const lines = agentSnippets({ sha256: system.data?.install_sha256, token })[kind].split("\n")

  // Capture the current hosts as soon as the sheet opens, then poll once the command is shown.
  const knownRef = useRef<Set<number> | null>(null)
  const hosts = useQuery({
    queryKey: ["add-host", opening],
    queryFn: async () => {
      const list = await api.get<List<HostRow>>("/hosts", { size: 500, sort: "name", order: "asc" })
      if (knownRef.current === null) knownRef.current = new Set(list.items.map((h) => h.id))
      return { items: list.items, fresh: list.items.find((h) => !knownRef.current!.has(h.id)) }
    },
    staleTime: 0,
    gcTime: 0,
    refetchInterval: ready ? 5_000 : false,
  })
  const fresh = ready ? hosts.data?.fresh : undefined
  const freshId = fresh?.id
  useEffect(() => { if (freshId) void qc.invalidateQueries({ queryKey: ["model"] }) }, [freshId, qc])

  return (
    <>
      <SheetHeader className="p-5 pb-2">
        <SheetTitle>Add host</SheetTitle>
        <SheetDescription className="text-[0.8125rem]">The agent lists installed packages and sends them here. It never opens a port.</SheetDescription>
      </SheetHeader>
      <div className="flex-1 space-y-6 overflow-y-auto p-5">
        {create.error && <Failed what="The token" error={create.error} onRetry={() => create.mutate()} />}
        {!ready ? (
          <form id="add-host" className="space-y-6" onSubmit={(e) => { e.preventDefault(); create.mutate() }}>
            <RadioGroup value={kind} onValueChange={(v) => setKind(v as AgentKind)} className="gap-0 divide-y overflow-hidden rounded border bg-background" aria-label="Kind of host">
              {AGENT_KINDS.map((k) => (
                <Label key={k.value} className="flex items-start gap-3 px-3 py-2.5 leading-5 font-normal transition-colors hover:bg-hover has-data-checked:bg-chosen">
                  <RadioGroupItem value={k.value} className="mt-0.5" />
                  <span><span className="block font-medium">{k.label}</span><span className="text-muted-foreground">{k.help}</span></span>
                </Label>
              ))}
            </RadioGroup>
            <div className="grid grid-cols-2 gap-4">
              <div className="col-span-2 grid gap-1.5"><Label htmlFor="ah-name">Token name</Label><Input id="ah-name" required maxLength={64} value={name} onChange={(e) => setName(e.target.value)} /></div>
              <div className="grid gap-1.5">
                <Label htmlFor="ah-ttl">Valid for</Label>
                <Select value={ttl} onValueChange={setTtl}><SelectTrigger id="ah-ttl" className="w-full"><SelectValue /></SelectTrigger><SelectContent position="popper">{TTL_OPTIONS.map(([v, l]) => <SelectItem key={v} value={v}>{l}</SelectItem>)}</SelectContent></Select>
              </div>
              <div className="grid gap-1.5"><Label htmlFor="ah-max">Hosts it may enroll</Label><Input id="ah-max" type="number" min={1} max={1000} value={max} onChange={(e) => setMax(e.target.value)} placeholder="No limit" /></div>
            </div>
            <p className="text-muted-foreground"><button type="button" className="link text-foreground" onClick={() => setOwn(true)}>Use a token you already have</button>, or <Link className="link text-foreground" to="/settings/registry" onClick={close}>scan an image from a registry</Link> when there is no machine to install on.</p>
          </form>
        ) : (
          <>
            <div>
              <Commands lines={lines} title={kind === "compose" ? "compose.yaml" : "Run on the new host"} />
              <div className="mt-3"><CopyButton text={lines.join("\n")} label={kind === "compose" ? "Copy file" : "Copy commands"} /></div>
              <p className="mt-4 text-muted-foreground">{token ? "The token is in there and is shown only now. The agent trades it for its own credential on the first run." : <>Put your enrollment token in place of <code className="font-mono text-xs">&lt;token&gt;</code>.</>}</p>
              <p className="mt-2 text-muted-foreground">{NOTE[kind]}</p>
              {kind === "vm" && <div className="mt-4"><Commands lines={["journalctl -u labwarden-agent -f", "# Without systemd:", "tail -f /var/log/labwarden-agent.log"]} title="Watch the first run" /></div>}
            </div>
            <div role="status" className="flex gap-3 rounded border p-3">
              <span className={fresh ? "mt-1.5 size-2 shrink-0 rounded-full bg-cleared" : "mt-1.5 size-2 shrink-0 animate-pulse rounded-full bg-muted-foreground"} />
              <div><p className="font-medium">{fresh ? `${fresh.name} is connected` : "Waiting for the first report"}</p><p className="text-muted-foreground">{fresh ? "Its packages are being matched. Findings show up in a few seconds." : "You can close this. The host shows up under Hosts once it reports."}</p></div>
            </div>
          </>
        )}
      </div>
      <SheetFooter className="flex-row border-t px-5 py-3">
        {ready ? <Button onClick={close}>Close</Button> : <><Button type="submit" form="add-host" disabled={create.isPending || !name.trim()}>{create.isPending ? "Creating" : "Create install command"}</Button><Button variant="outline" disabled={create.isPending} onClick={close}>Cancel</Button></>}
      </SheetFooter>
    </>
  )
}
