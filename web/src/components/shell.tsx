import { Component, lazy, Suspense, useEffect, useState, type ReactNode } from "react"
import { Link, NavLink, Outlet, useLocation, useRouteError } from "react-router"
import { useTheme } from "next-themes"
import { toast } from "sonner"
import { QueryErrorResetBoundary, useQuery, useQueryClient } from "@tanstack/react-query"
import {
  Activity,
  Layers,
  LogOut,
  Menu,
  Moon,
  Package,
  Plus,
  Search,
  Server,
  Settings,
  ShieldAlert,
  Sun,
  Wrench,
  type LucideIcon,
} from "lucide-react"
import { Lockup } from "@/components/brand"
import { Failed, PageSkeleton, Workspace } from "@/components/parts"
import { ScannerStatus } from "@/components/scanner"
import { Button } from "@/components/ui/button"
import { Sheet, SheetContent, SheetDescription, SheetHeader, SheetTitle } from "@/components/ui/sheet"
import { Tooltip, TooltipContent, TooltipTrigger } from "@/components/ui/tooltip"
import { api, type Me } from "@/lib/api"
import { useDataSync } from "@/lib/model"
import { hostsQuery, patchQuery } from "@/lib/queries"
import { useStore } from "@/lib/store"
import { useSheet } from "@/lib/useSheet"

// Opened on demand, so they stay out of the first load.
const CommandMenu = lazy(async () => ({ default: (await import("@/components/command-menu")).CommandMenu }))
const AddHost = lazy(async () => ({ default: (await import("@/components/add-host")).AddHost }))

export const NAV: { to: string; label: string; icon: LucideIcon; end?: boolean }[] = [
  { to: "/", label: "Patch", icon: Wrench, end: true },
  { to: "/findings", label: "Findings", icon: ShieldAlert },
  { to: "/hosts", label: "Hosts", icon: Server },
  { to: "/images", label: "Images", icon: Layers },
  { to: "/packages", label: "Packages", icon: Package },
  { to: "/activity", label: "Activity", icon: Activity },
  { to: "/settings", label: "Settings", icon: Settings },
]

const IS_MAC = typeof navigator !== "undefined" && /Mac|iPhone|iPad/i.test(navigator.platform || navigator.userAgent)
const SEARCH_KEY = IS_MAC ? "⌘K" : "Ctrl K"

/** A page that fails takes only its own pane down. */
class Boundary extends Component<{ children: ReactNode; onReset: () => void }, { error: Error | null }> {
  state = { error: null as Error | null }
  static getDerivedStateFromError(error: Error) {
    return { error }
  }
  render() {
    if (!this.state.error) return this.props.children
    return <Workspace><Failed error={this.state.error} onRetry={() => { this.props.onReset(); this.setState({ error: null }) }} /></Workspace>
  }
}

export function useSignOut() {
  const qc = useQueryClient()
  return async (everywhere = false) => {
    try {
      await api.post(everywhere ? "/auth/logout-all" : "/auth/logout")
    } catch (e) {
      toast.error("Could not sign out", { description: e instanceof Error ? e.message : String(e) })
      return
    }
    useStore.setState({ plan: [], stay: [] })
    // Nothing of the last session stays in memory.
    qc.clear()
    window.location.assign("/")
  }
}

export function Shell() {
  const section = useLocation().pathname.split("/")[1]
  const { commandOpen, setCommand } = useStore()
  const addHost = useSheet("add-host")
  const plan = useStore((s) => s.plan)
  const { resolvedTheme, setTheme } = useTheme()
  const [menuSection, setMenuSection] = useState<string | null>(null)
  const menu = menuSection === section
  const setMenu = (open: boolean) => setMenuSection(open ? section : null)
  const signOut = useSignOut()
  const me = useQueryClient().getQueryData<Me>(["me"])
  const flip = () => setTheme(resolvedTheme === "dark" ? "light" : "dark")
  useDataSync()

  useEffect(() => {
    window.scrollTo(0, 0)
  }, [section])

  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if (e.key.toLowerCase() === "k" && (e.metaKey || e.ctrlKey)) {
        e.preventDefault()
        setCommand(true)
      }
    }
    window.addEventListener("keydown", onKey)
    return () => window.removeEventListener("keydown", onKey)
  }, [setCommand])

  const quiet = useQuery({ ...hostsQuery, select: (hs) => hs.filter((h) => h.status !== "ok").length }).data ?? 0
  const fixIds = useQuery({ ...patchQuery(), select: (p) => new Set(p.fixes.map((x) => x.id)) }).data
  const selected = fixIds ? plan.filter((id) => fixIds.has(id)).length : plan.length
  const alarm = quiet > 0 && (
    <span
      className="inline-flex h-4 min-w-4 items-center justify-center rounded-full bg-critical-1 px-1 text-[0.6875rem] leading-none font-semibold text-critical tabular-nums"
      title={`${quiet} not reporting as expected`}
    >
      {quiet}
    </span>
  )
  const count = selected > 0 && (
    <span
      className="inline-flex h-4 min-w-4 items-center justify-center rounded-full bg-cleared-tile px-1 text-[0.6875rem] leading-none font-semibold text-cleared tabular-nums"
      title={`${selected} queued in patch plan`}
    >
      {selected}
    </span>
  )
  const themeLabel = resolvedTheme === "dark" ? "Switch to light theme" : "Switch to dark theme"

  return (
    <div className="flex min-h-dvh flex-col bg-background lg:h-dvh">
      <a href="#main" className="sr-only focus:not-sr-only focus:fixed focus:top-2 focus:left-2 focus:z-50 focus:rounded focus:bg-background focus:px-3 focus:py-2 focus:shadow-float">Skip to content</a>
      <header className="flex h-13 shrink-0 items-center border-b bg-background px-4 xl:px-6">
        <Link to="/" aria-label="LabWarden, start" className="shrink-0 rounded outline-none focus-visible:ring-2 focus-visible:ring-ring/50 focus-visible:ring-offset-4 focus-visible:ring-offset-background">
          <Lockup />
        </Link>
        <span aria-hidden="true" className="hidden h-5 w-px shrink-0 bg-border lg:mx-3 lg:block xl:mx-4" />
        <nav aria-label="Main" className="hidden h-full items-center gap-0.5 lg:flex xl:gap-1">
          {NAV.map((n) => (
            <NavLink
              key={n.to}
              to={n.to}
              end={n.end}
              className="group relative inline-flex h-full items-center text-[0.8125rem] font-medium text-muted-foreground transition-colors duration-150 outline-none hover:text-foreground focus-visible:text-foreground aria-[current=page]:font-semibold aria-[current=page]:text-foreground after:pointer-events-none after:absolute after:inset-x-1.5 after:bottom-0 after:h-[2px] after:bg-primary after:opacity-0 after:transition-opacity after:duration-150 aria-[current=page]:after:opacity-100"
            >
              <span className="inline-flex items-center gap-1.5 rounded px-2 py-1 transition-colors duration-150 group-hover:bg-hover group-focus-visible:ring-2 group-focus-visible:ring-ring/50 xl:px-2.5">
                {n.label}
                {n.to === "/" && count}
                {n.to === "/hosts" && alarm}
              </span>
            </NavLink>
          ))}
        </nav>
        <div className="ml-auto flex items-center gap-1.5 xl:gap-2">
          <button
            type="button"
            onClick={() => setCommand(true)}
            aria-label="Search everything"
            aria-keyshortcuts="Control+K Meta+K"
            className="hidden h-8 w-40 items-center gap-2 rounded border border-border bg-muted/70 px-2.5 text-xs text-muted-foreground transition-colors duration-150 outline-none hover:border-input hover:bg-muted hover:text-foreground focus-visible:border-ring focus-visible:ring-2 focus-visible:ring-ring/50 lg:inline-flex xl:w-56 2xl:w-64"
          >
            <Search className="size-3.5 shrink-0" aria-hidden="true" />
            <span className="truncate xl:hidden">Search…</span>
            <span className="hidden truncate xl:inline">Search CVEs, hosts…</span>
            <kbd className="ml-auto shrink-0 rounded-sm border border-border bg-background px-1.5 py-0.5 font-mono text-[0.625rem] leading-none font-medium text-muted-foreground">
              {SEARCH_KEY}
            </kbd>
          </button>
          <Button variant="ghost" size="icon" className="text-muted-foreground hover:text-foreground lg:hidden" aria-label="Search everything" onClick={() => setCommand(true)}>
            <Search className="size-4" aria-hidden="true" />
          </Button>
          <ScannerStatus />
          <span aria-hidden="true" className="mx-0.5 hidden h-4 w-px bg-border lg:block" />
          <Tooltip>
            <TooltipTrigger asChild>
              <Button variant="ghost" size="icon" onClick={flip} aria-label={themeLabel} className="text-muted-foreground hover:text-foreground">
                <Sun className="hidden size-4 dark:block" aria-hidden="true" />
                <Moon className="size-4 dark:hidden" aria-hidden="true" />
              </Button>
            </TooltipTrigger>
            <TooltipContent side="bottom">{themeLabel}</TooltipContent>
          </Tooltip>
          {me?.user && <span className="hidden max-w-36 truncate text-muted-foreground xl:block" title={`Signed in as ${me.user}`}>{me.user}</span>}
          {me?.auth_enabled && (
            <Tooltip>
              <TooltipTrigger asChild>
                <Button variant="ghost" size="icon" onClick={() => void signOut()} aria-label="Sign out" className="hidden text-muted-foreground hover:text-foreground lg:inline-flex">
                  <LogOut className="size-4" aria-hidden="true" />
                </Button>
              </TooltipTrigger>
              <TooltipContent side="bottom">Sign out</TooltipContent>
            </Tooltip>
          )}
          <Button variant="outline" className="hidden lg:inline-flex" onClick={addHost.show}>
            <Plus data-icon="inline-start" aria-hidden="true" />
            Add host
          </Button>
          <Button variant="ghost" size="icon" className="text-muted-foreground hover:text-foreground lg:hidden" aria-label="Menu" onClick={() => setMenu(true)}>
            <Menu className="size-4" aria-hidden="true" />
          </Button>
        </div>
      </header>

      <main id="main" className="flex min-h-0 flex-1 flex-col">
        <QueryErrorResetBoundary>
          {({ reset }) => <Boundary key={section} onReset={reset}><Suspense fallback={<PageSkeleton />}><Outlet /></Suspense></Boundary>}
        </QueryErrorResetBoundary>
      </main>

      <Sheet open={menu} onOpenChange={setMenu}>
        <SheetContent className="data-[side=right]:w-72">
          <SheetHeader className="border-b px-4 py-3.5 text-left">
            <Lockup />
            <SheetTitle className="sr-only">Menu</SheetTitle>
            <SheetDescription className="sr-only">Pages and settings</SheetDescription>
          </SheetHeader>
          <nav aria-label="Main" className="grid gap-0.5 px-3 py-3 text-sm">
            {NAV.map((n) => {
              const Icon = n.icon
              return (
                <NavLink
                  key={n.to}
                  to={n.to}
                  end={n.end}
                  onClick={() => setMenu(false)}
                  className="group flex h-10 items-center gap-2.5 rounded px-3 font-medium text-muted-foreground transition-colors hover:bg-hover hover:text-foreground aria-[current=page]:bg-chosen aria-[current=page]:font-semibold aria-[current=page]:text-foreground"
                >
                  <Icon className="size-4 shrink-0 text-muted-foreground transition-colors group-hover:text-foreground group-aria-[current=page]:text-primary" aria-hidden="true" />
                  <span>{n.label}</span>
                  <span className="ml-auto flex items-center gap-1">
                    {n.to === "/" && count}
                    {n.to === "/hosts" && alarm}
                  </span>
                </NavLink>
              )
            })}
          </nav>
          <div className="mt-auto grid gap-2 border-t p-4">
            {me?.user && <p className="truncate text-muted-foreground">Signed in as {me.user}</p>}
            <Button variant="outline" size="lg" className="justify-start" onClick={() => { setMenu(false); setCommand(true) }}>
              <Search className="size-4" aria-hidden="true" />
              Search everything
            </Button>
            <Button variant="outline" size="lg" className="justify-start" onClick={flip}>
              <Sun className="hidden size-4 dark:block" aria-hidden="true" />
              <Moon className="size-4 dark:hidden" aria-hidden="true" />
              {resolvedTheme === "dark" ? "Light theme" : "Dark theme"}
            </Button>
            {me?.auth_enabled && (
              <Button variant="outline" size="lg" className="justify-start" onClick={() => void signOut()}>
                <LogOut className="size-4" aria-hidden="true" />
                Sign out
              </Button>
            )}
            <Button size="lg" onClick={() => { setMenu(false); addHost.show() }}>
              <Plus className="size-4" aria-hidden="true" />
              Add host
            </Button>
          </div>
        </SheetContent>
      </Sheet>
      <Suspense>
        {commandOpen && <CommandMenu />}
        {addHost.open && <AddHost />}
      </Suspense>
    </div>
  )
}

/** A page whose code did not load, mostly after an update of the server. */
export function RouteFailed() {
  const e = useRouteError()
  return <div className="flex h-dvh flex-col pt-2"><Workspace><Failed error={e instanceof Error && !/import|module|chunk/i.test(e.message) ? e : new Error("LabWarden was probably updated while this tab was open. Loading it again fixes that.")} onRetry={() => window.location.reload()} /></Workspace></div>
}
