import { Component, lazy, Suspense, useEffect, useState, type ReactNode } from "react"
import { Link, NavLink, Outlet, useLocation, useRouteError } from "react-router"
import { useTheme } from "next-themes"
import { toast } from "sonner"
import { QueryErrorResetBoundary, useQuery, useQueryClient } from "@tanstack/react-query"
import { Menu } from "lucide-react"
import { Lockup } from "@/components/brand"
import { Failed, PageSkeleton, Workspace } from "@/components/parts"
import { ScannerStatus } from "@/components/scanner"
import { Button } from "@/components/ui/button"
import { Sheet, SheetContent, SheetDescription, SheetHeader, SheetTitle } from "@/components/ui/sheet"
import { api, type Me } from "@/lib/api"
import { modelQuery } from "@/lib/model"
import { useStore } from "@/lib/store"
import { useSheet } from "@/lib/useSheet"

// Opened on demand, so they stay out of the first load.
const CommandMenu = lazy(async () => ({ default: (await import("@/components/command-menu")).CommandMenu }))
const AddHost = lazy(async () => ({ default: (await import("@/components/add-host")).AddHost }))

export const NAV = [
  { to: "/", label: "Patch", end: true },
  { to: "/findings", label: "Findings" },
  { to: "/hosts", label: "Hosts" },
  { to: "/images", label: "Images" },
  { to: "/packages", label: "Packages" },
  { to: "/activity", label: "Activity" },
  { to: "/settings", label: "Settings" },
]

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
  const [menu, setMenu] = useState(false)
  const signOut = useSignOut()
  const me = useQueryClient().getQueryData<Me>(["me"])
  const flip = () => setTheme(resolvedTheme === "dark" ? "light" : "dark")

  useEffect(() => {
    window.scrollTo(0, 0)
    setMenu(false)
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

  const quiet = useQuery({ ...modelQuery, select: (m) => m.hosts.filter((h) => h.status !== "ok").length }).data ?? 0
  const fixIds = useQuery({ ...modelQuery, select: (m) => new Set(m.fixes.map((x) => x.id)) }).data
  const selected = fixIds ? plan.filter((id) => fixIds.has(id)).length : plan.length
  const alarm = quiet > 0 && <span className="ml-1 text-xs font-medium text-critical" title={`${quiet} not reporting as expected`}>{quiet}</span>
  const count = selected > 0 && <span className="ml-1 text-xs font-medium text-cleared">{selected}</span>

  return (
    <div className="flex min-h-dvh flex-col bg-background lg:h-dvh">
      <a href="#main" className="sr-only focus:not-sr-only focus:fixed focus:top-2 focus:left-2 focus:z-50 focus:rounded focus:bg-background focus:px-3 focus:py-2 focus:shadow-float">Skip to content</a>
      <header className="flex min-h-13 shrink-0 flex-wrap items-center gap-x-7 gap-y-2 border-b bg-background px-4 py-2 lg:px-6">
        <Link to="/" aria-label="LabWarden, start" className="rounded outline-none focus-visible:ring-2 focus-visible:ring-ring/50 focus-visible:ring-offset-4 focus-visible:ring-offset-background"><Lockup /></Link>
        <nav aria-label="Main" className="hidden items-center gap-5 lg:flex">
          {NAV.map((n) => (
            <NavLink key={n.to} to={n.to} end={n.end} className="rounded py-1 text-sm text-muted-foreground transition-colors outline-none hover:text-foreground focus-visible:ring-2 focus-visible:ring-ring/50 aria-[current=page]:font-semibold aria-[current=page]:text-foreground">
              {n.label}{n.to === "/" && count}{n.to === "/hosts" && alarm}
            </NavLink>
          ))}
        </nav>
        <div className="ml-auto flex items-center gap-4">
          <ScannerStatus />
          <button type="button" onClick={flip} className="hidden rounded py-1 text-sm font-medium text-foreground transition-colors outline-none hover:text-muted-foreground focus-visible:ring-2 focus-visible:ring-ring/50 lg:inline-block">
            {resolvedTheme === "dark" ? "Light" : "Dark"}
          </button>
          <button type="button" onClick={() => setCommand(true)} aria-label="Search everything" className="rounded py-1 text-sm font-medium text-foreground transition-colors outline-none hover:text-muted-foreground focus-visible:ring-2 focus-visible:ring-ring/50">
            Search
          </button>
          {me?.auth_enabled && (
            <button type="button" onClick={() => void signOut()} className="hidden rounded py-1 text-sm text-muted-foreground transition-colors outline-none hover:text-foreground focus-visible:ring-2 focus-visible:ring-ring/50 lg:inline-block">
              Sign out
            </button>
          )}
          <Button variant="outline" className="max-lg:hidden" onClick={addHost.show}>Add host</Button>
          <Button variant="ghost" size="icon" className="lg:hidden" aria-label="Menu" onClick={() => setMenu(true)}><Menu /></Button>
        </div>
      </header>

      <main id="main" className="flex min-h-0 flex-1 flex-col">
        <QueryErrorResetBoundary>
          {({ reset }) => <Boundary key={section} onReset={reset}><Suspense fallback={<PageSkeleton />}><Outlet /></Suspense></Boundary>}
        </QueryErrorResetBoundary>
      </main>

      <Sheet open={menu} onOpenChange={setMenu}>
        <SheetContent className="data-[side=right]:w-72">
          <SheetHeader><SheetTitle className="sr-only">Menu</SheetTitle><SheetDescription className="sr-only">Pages and settings</SheetDescription></SheetHeader>
          <nav aria-label="Main" className="grid gap-0.5 px-3 pt-6 text-base">
            {NAV.map((n) => <NavLink key={n.to} to={n.to} end={n.end} onClick={() => setMenu(false)} className="flex h-11 items-center rounded px-3 font-medium text-muted-foreground aria-[current=page]:bg-chosen aria-[current=page]:text-foreground">{n.label}{n.to === "/" && count}{n.to === "/hosts" && alarm}</NavLink>)}
          </nav>
          <div className="mt-auto grid gap-2 p-4">
            <Button variant="outline" size="lg" onClick={flip}>{resolvedTheme === "dark" ? "Light" : "Dark"}</Button>
            {me?.auth_enabled && <Button variant="outline" size="lg" onClick={() => void signOut()}>Sign out</Button>}
            <Button size="lg" onClick={() => { setMenu(false); addHost.show() }}>Add host</Button>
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
