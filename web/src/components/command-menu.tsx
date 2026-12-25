import { useState } from "react"
import { keepPreviousData, queryOptions, usePrefetchQuery, useQuery } from "@tanstack/react-query"
import { useNavigate } from "react-router"
import { useTheme } from "next-themes"
import { Command, CommandDialog, CommandEmpty, CommandGroup, CommandInput, CommandItem, CommandList } from "@/components/ui/command"
import { KeyRound, Layers, Moon, Package, Plus, ShieldAlert, Sun } from "lucide-react"
import { Exploited, KindIcon } from "@/components/parts"
import { NAV } from "@/components/shell"
import { useSettled } from "@/hooks"
import { api, type List, type PackageList, type VulnRow } from "@/lib/api"
import { imageKey, osName, splitList, titleOf } from "@/lib/model"
import { imagesQuery, useHosts, useImages, vulnLabel } from "@/lib/queries"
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
  const addHost = useSheet("add-host")
  const { resolvedTheme, setTheme } = useTheme()
  const [q, setQ] = useState("")
  const trimmed = q.trim()
  const settledQ = useSettled(trimmed, 150)
  const go = (to: string) => () => {
    close()
    navigate(to)
  }

  const vulnOptions = queryOptions({
    queryKey: ["cmd-vulns", settledQ],
    queryFn: ({ signal }) =>
      settledQ
        ? api.get<List<VulnRow>>("/vulnerabilities", { q: settledQ, status: "all", size: 12 }, signal)
        : api.get<List<VulnRow>>("/vulnerabilities", { kev: "true", status: "active", size: 4 }, signal),
    placeholderData: keepPreviousData,
  })
  usePrefetchQuery(vulnOptions)
  usePrefetchQuery(imagesQuery)
  const { hosts } = useHosts()
  const { images } = useImages()
  const vulnQuery = useQuery(vulnOptions)
  const pkgQuery = useQuery({
    queryKey: ["cmd-packages", settledQ],
    queryFn: ({ signal }) => api.get<PackageList>("/packages", { q: settledQ, size: 8 }, signal),
    enabled: Boolean(settledQ),
    placeholderData: keepPreviousData,
  })

  const shownVulns = (vulnQuery.data?.items ?? []).map((v) => ({
    id: v.id,
    label: vulnLabel(v.id, v.aliases),
    title: titleOf(v.description, v.id),
    kev: v.kev,
    packages: splitList(v.packages),
  }))
  const packages = [...new Set([
    ...(pkgQuery.data?.items.map((p) => p.name) ?? []),
    ...shownVulns.flatMap((v) => v.packages),
  ])]
  const words = q.toLowerCase().split(/\s+/).filter(Boolean)
  const hit = (text: string) => words.every((w) => text.toLowerCase().includes(w))

  // Every typed word has to occur; exact/prefix matches on page names or primary
  // labels outrank incidental substring matches inside CVE descriptions.
  const rank = (value: string, search: string) => {
    const query = search.trim().toLowerCase()
    if (!query) return 1
    const v = value.toLowerCase()
    const terms = query.split(/\s+/)
    if (!terms.every((w) => v.includes(w))) return 0
    const [head, ...rest] = v.split(" | ")
    const [kind, primary = ""] = head.includes(":") ? head.split(":", 2) : ["", head]
    const navBoost = kind === "go" || kind === "do" ? 0.05 : 0
    if (primary === query) return Math.min(1, 0.95 + navBoost)
    if (primary.startsWith(query)) return Math.min(1, 0.8 + navBoost)
    if (terms.every((w) => primary.includes(w))) return 0.6 + navBoost
    if (rest.length && terms.every((w) => rest.join(" ").includes(w))) return 0.3
    return 0.2
  }

  return (
    <Command filter={rank}>
      <CommandInput placeholder="CVE, host, image, package or page" value={q} onValueChange={setQ} />
      <CommandList className="max-h-[52vh]">
        <CommandEmpty>Nothing matches “{q}”.</CommandEmpty>
        <CommandGroup heading="Go to">
          {NAV.map((n) => {
            const Icon = n.icon
            return (
              <CommandItem key={n.to} value={`go:${n.label} | go ${n.label}`} onSelect={go(n.to)}>
                <Icon /> {n.label}
              </CommandItem>
            )
          })}
        </CommandGroup>
        <CommandGroup heading={q ? "Findings" : "Known exploited"}>
          {shownVulns.map((v) => (
            <CommandItem key={v.id} value={`vuln:${v.label} | ${v.id} ${v.title} ${v.packages.join(" ")}`} onSelect={go(`/findings/${encodeURIComponent(v.id)}`)}>
              <ShieldAlert /><span className="font-medium whitespace-nowrap">{v.label}</span>
              <span className="truncate text-muted-foreground">{v.title}</span>
              {v.kev && <Exploited />}
            </CommandItem>
          ))}
        </CommandGroup>
        {q && (
          <>
            <CommandGroup heading="Hosts">
              {hosts.map((h) => (
                <CommandItem key={h.id} value={`host:${h.name} | host ${h.ip} ${h.os}`} onSelect={go(`/hosts/${h.id}`)}>
                  <KindIcon kind={h.kind} /> {h.name} <span className="text-muted-foreground">{osName(h.os)}{h.ip && `, ${h.ip}`}</span>
                </CommandItem>
              ))}
            </CommandGroup>
            <CommandGroup heading="Images">
              {images.map((i) => (
                <CommandItem key={imageKey(i)} value={`image:${i.name} | image ${i.tag}`} onSelect={go(`/images?image=${encodeURIComponent(imageKey(i))}`)}>
                  <Layers /> {i.name} <span className="text-muted-foreground">{i.tag}</span>
                </CommandItem>
              ))}
            </CommandGroup>
            <CommandGroup heading="Packages">
              {packages.filter(hit).slice(0, 8).map((p) => (
                <CommandItem key={p} value={`pkg:${p} | package ${p}`} onSelect={go(`/packages?q=${encodeURIComponent(p)}`)}>
                  <Package /> {p}
                </CommandItem>
              ))}
            </CommandGroup>
          </>
        )}
        <CommandGroup heading="Do">
          <CommandItem value="do:add host | enroll agent" onSelect={() => { close(); addHost.show() }}>
            <Plus /> Add host
          </CommandItem>
          <CommandItem value="do:create api token | api token" onSelect={go("/settings/api")}>
            <KeyRound /> Create an API token
          </CommandItem>
          <CommandItem value="do:switch theme | dark light" onSelect={() => setTheme(resolvedTheme === "dark" ? "light" : "dark")}>
            {resolvedTheme === "dark" ? <Sun /> : <Moon />} Switch theme
          </CommandItem>
        </CommandGroup>
      </CommandList>
    </Command>
  )
}
