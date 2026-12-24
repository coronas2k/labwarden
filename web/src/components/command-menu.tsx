import { useState } from "react"
import { useQuery } from "@tanstack/react-query"
import { useNavigate } from "react-router"
import { useTheme } from "next-themes"
import { Command, CommandDialog, CommandEmpty, CommandGroup, CommandInput, CommandItem, CommandList } from "@/components/ui/command"
import { KeyRound, Layers, Moon, Package, Plus, ShieldAlert, Sun } from "lucide-react"
import { Exploited, KindIcon } from "@/components/parts"
import { NAV } from "@/components/shell"
import { api, type PackageList } from "@/lib/api"
import { imageKey, osName, useModel } from "@/lib/model"
import { useStore } from "@/lib/store"
import { useSheet } from "@/lib/useSheet"

export function CommandMenu() {
  const open = useStore((s) => s.commandOpen)
  const setOpen = useStore((s) => s.setCommand)
  return (
    <CommandDialog open={open} onOpenChange={setOpen} title="Search" description="Find a CVE, host, image or package, or jump to a page" className="top-[14vh] sm:max-w-xl">
      {open && <Results close={() => setOpen(false)} />}
    </CommandDialog>
  )
}

function Results({ close }: { close: () => void }) {
  const navigate = useNavigate()
  const { vulns, hosts, images } = useModel()
  const addHost = useSheet("add-host")
  const { resolvedTheme, setTheme } = useTheme()
  const [q, setQ] = useState("")
  const go = (to: string) => () => {
    close()
    navigate(to)
  }
  const pkgQuery = useQuery({
    queryKey: ["cmd-packages", q.trim()],
    queryFn: () => api.get<PackageList>("/packages", { q: q.trim(), size: 8 }),
    enabled: Boolean(q.trim()),
  })
  const packages = [...new Set([
    ...(pkgQuery.data?.items.map((p) => p.name) ?? []),
    ...vulns.flatMap((v) => v.packages),
  ])]
  // Without a query, only the few things worth opening right now.
  const words = q.toLowerCase().split(/\s+/)
  const hit = (text: string) => words.every((w) => text.toLowerCase().includes(w))
  const shownVulns = q ? vulns.filter((v) => hit(`${v.adv.id} ${v.adv.label} ${v.adv.title} ${v.packages.join(" ")}`)).slice(0, 12) : vulns.filter((v) => v.adv.kev && v.open > 0).slice(0, 4)

  return (
    // Every typed word has to occur; fuzzy matching turns up unrelated CVEs.
    <Command filter={(value, search) => (search.toLowerCase().split(/\s+/).every((w) => value.toLowerCase().includes(w)) ? 1 : 0)}>
      <CommandInput placeholder="CVE, host, image, package or page" value={q} onValueChange={setQ} />
      <CommandList className="max-h-[52vh]">
        <CommandEmpty>Nothing matches “{q}”.</CommandEmpty>
        <CommandGroup heading={q ? "Findings" : "Known exploited"}>
          {shownVulns.map((v) => (
            <CommandItem key={v.adv.id} value={`${v.adv.id} ${v.adv.label} ${v.adv.title} ${v.packages.join(" ")}`} onSelect={go(`/findings/${encodeURIComponent(v.adv.id)}`)}>
              <ShieldAlert /><span className="font-medium whitespace-nowrap">{v.adv.label}</span>
              <span className="truncate text-muted-foreground">{v.adv.title}</span>
              {v.adv.kev && <Exploited />}
            </CommandItem>
          ))}
        </CommandGroup>
        {q && (
          <>
            <CommandGroup heading="Hosts">
              {hosts.map((h) => (
                <CommandItem key={h.id} value={`host ${h.name} ${h.ip} ${h.os}`} onSelect={go(`/hosts/${h.id}`)}>
                  <KindIcon kind={h.kind} /> {h.name} <span className="text-muted-foreground">{osName(h.os)}{h.ip && `, ${h.ip}`}</span>
                </CommandItem>
              ))}
            </CommandGroup>
            <CommandGroup heading="Images">
              {images.map((i) => (
                <CommandItem key={imageKey(i)} value={`image ${i.name} ${i.tag}`} onSelect={go(`/images?image=${encodeURIComponent(imageKey(i))}`)}>
                  <Layers /> {i.name} <span className="text-muted-foreground">{i.tag}</span>
                </CommandItem>
              ))}
            </CommandGroup>
            <CommandGroup heading="Packages">
              {packages.filter(hit).slice(0, 8).map((p) => (
                <CommandItem key={p} value={`package ${p}`} onSelect={go(`/packages?q=${encodeURIComponent(p)}`)}>
                  <Package /> {p}
                </CommandItem>
              ))}
            </CommandGroup>
          </>
        )}
        <CommandGroup heading="Go to">
          {NAV.map((n) => {
            const Icon = n.icon
            return (
              <CommandItem key={n.to} value={`go ${n.label}`} onSelect={go(n.to)}>
                <Icon /> {n.label}
              </CommandItem>
            )
          })}
        </CommandGroup>
        <CommandGroup heading="Do">
          <CommandItem value="add host enroll agent" onSelect={() => { close(); addHost.show() }}>
            <Plus /> Add host
          </CommandItem>
          <CommandItem value="create api token" onSelect={go("/settings/api")}>
            <KeyRound /> Create an API token
          </CommandItem>
          <CommandItem value="switch theme dark light" onSelect={() => setTheme(resolvedTheme === "dark" ? "light" : "dark")}>
            {resolvedTheme === "dark" ? <Sun /> : <Moon />} Switch theme
          </CommandItem>
        </CommandGroup>
      </CommandList>
    </Command>
  )
}
