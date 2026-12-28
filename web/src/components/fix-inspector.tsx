import { useState, type ReactNode } from "react"
import { Link } from "react-router"
import { Capped, Commands, CopyButton, Facts, Failed, Rows, Section, sevText } from "@/components/parts"
import { useSystem } from "@/lib/model"
import { Button } from "@/components/ui/button"
import { Label } from "@/components/ui/label"
import { RadioGroup, RadioGroupItem } from "@/components/ui/radio-group"
import type { HostRow, ImageRow } from "@/lib/api"
import { patchRunbook, toAdvisory, usePatchAdvisories, type ChosenPatchFix } from "@/lib/queries"
import { plural } from "@/lib/format"

export type InspectorView = { title?: ReactNode; note?: ReactNode; children: ReactNode; actions?: ReactNode }

export function HostLinks({ hosts }: { hosts: { id: number; name: string }[] }) {
  const [all, setAll] = useState(false)
  const cut = !all && hosts.length > 8
  return <span className="flex flex-wrap gap-x-2.5">{(cut ? hosts.slice(0, 6) : hosts).map((h) => <Link key={h.id} className="link" to={`/hosts/${h.id}`}>{h.name}</Link>)}{cut && <button type="button" className="text-muted-foreground hover:text-foreground" onClick={() => setAll(true)}>and {hosts.length - 6} more</button>}</span>
}

function FixAdvisories({ id, staying, count, unconfirmed }: { id: string; staying: boolean; count: number; unconfirmed: boolean }) {
  const q = usePatchAdvisories({ id, stay: staying })
  const vulns = (q.data?.advisories ?? []).map(toAdvisory)
  return (
    <Section title={`${unconfirmed ? "May clear" : "Clears"} ${plural(q.data ? vulns.length : count, "vulnerability", "vulnerabilities")}`}>
      {q.isPending ? (
        <Rows rows={Math.min(count || 3, 5)} />
      ) : q.error || !q.data ? (
        <Failed what="The vulnerabilities" error={q.error ?? new Error("Could not load")} onRetry={() => void q.refetch()} />
      ) : (
        <Capped vulns={vulns} />
      )}
    </Section>
  )
}

const newer = (to: string) => (to === "Newer build" ? "the newer build" : to)

// Why an image update is only a guess.
function ImageUnconfirmed({ fix: f }: { fix: ChosenPatchFix }) {
  const checks = useSystem().data?.image_check
  if (f.kind === "rebuild") return "Unconfirmed until the new image is scanned"
  if (f.effect) return "Another tag on the same host runs this image too. Update both to clear them"
  if (f.effect_error) return `The newer image could not be scanned: ${f.effect_error}`
  if (checks?.scan_newer) return "Unconfirmed until LabWarden has scanned the newer image"
  return "Newer image, effect not checked"
}

export function fixView({ fix: f, hostById, imageByKey, chosen, onTick, onStay, more }: {
  fix: ChosenPatchFix
  hostById: Map<number, HostRow>
  imageByKey?: Map<string, ImageRow>
  chosen: boolean
  onTick: () => void
  onStay: (stay: boolean) => void
  more?: ReactNode
}): InspectorView {
  const book = patchRunbook([f], hostById, imageByKey)
  const same = book.length > 0 && book.every((b) => b.lines.join("\n") === book[0].lines.join("\n"))
  const lines = book.length ? (same ? book[0].lines : book.flatMap((b) => [`# ${b.host.name}`, ...b.lines])) : []
  const fixHosts = f.host_ids.map((id) => hostById.get(id)).filter((h): h is HostRow => Boolean(h))
  return {
    title: <span className="[overflow-wrap:anywhere]">{f.name}</span>,
    note: f.packages.length > 1 ? `${plural(f.packages.length, "package")}: ${f.packages.slice(0, 4).join(", ")}${f.packages.length > 4 ? ` and ${f.packages.length - 4} more` : ""}` : undefined,
    children: (
      <>
        <Facts className="mt-3" rows={[
          ["Installed", f.from],
          ...(f.stay ? [] : [["Upgrade to", <span key="to" className="font-medium">{f.to}</span>] as [ReactNode, ReactNode]]),
          ["On", <HostLinks key="on" hosts={fixHosts} />],
          ...(f.effect ? [["Vulnerabilities", <><span className="font-medium">{f.effect.now} now, {f.effect.after} in {newer(f.to)}</span>{f.effect.added > 0 && <span className="block text-xs text-muted-foreground">{f.effect.added} of them {f.effect.added === 1 ? "is" : "are"} not in the image you run now</span>}</>] as [ReactNode, ReactNode]] : []),
          ...(f.unconfirmed ? [["May clear", <>{plural(f.activeCount, "finding")}: {sevText(f.activeCounts)}<span className="block text-xs text-muted-foreground">{f.kind === "os" ? "At least one host did not confirm that its repositories have this version" : f.kind === "binary" ? "Unconfirmed until the new binary is scanned" : <ImageUnconfirmed fix={f} />}</span></>]] as [ReactNode, ReactNode][] : []),
        ]} />
        {f.stay && (
          <Section title="Upgrade to">
            <RadioGroup value={f.staying ? "stay" : "full"} onValueChange={(v) => onStay(v === "stay")} aria-label="Upgrade to" className="gap-0 divide-y overflow-hidden rounded border bg-background">
              {([["full", f.to, `Clears all ${f.count}. A new major version, so test it first.`], ["stay", f.stay, `Clears ${f.stay_count} of ${f.count} and keeps the major version.`]] as const).map(([v, version, text]) => (
                <Label key={v} className="flex items-start gap-3 px-3 py-2.5 leading-5 font-normal transition-colors hover:bg-hover has-data-checked:bg-chosen">
                  <RadioGroupItem value={v} className="mt-0.5" /><span><span className="block font-medium">{version}</span><span className="text-muted-foreground">{text}</span></span>
                </Label>
              ))}
            </RadioGroup>
          </Section>
        )}
        <div className="mt-5"><Commands lines={lines} title={book.length === 1 ? `Run on ${book[0].host.name}` : same ? `Run on each of ${book.length} hosts` : `Run on ${book.length} hosts`} /></div>
        <div className="mt-3 flex flex-wrap items-center gap-2">
          <Button variant={chosen ? "outline" : "default"} onClick={onTick}>{chosen ? "Untick this fix" : "Tick this fix"}</Button>
          <CopyButton text={lines.join("\n")} label="Copy commands" variant="outline" />
        </div>
        <FixAdvisories id={f.id} staying={f.staying} count={f.activeVulnCount} unconfirmed={f.unconfirmed} />
        {more}
      </>
    ),
  }
}
