import "@/index.css"
import { StrictMode } from "react"
import { createRoot } from "react-dom/client"
import { createBrowserRouter, Navigate, RouterProvider, useLocation, useParams } from "react-router"
import { QueryClient, QueryClientProvider, useQuery } from "@tanstack/react-query"
import { ThemeProvider } from "next-themes"
import { RouteFailed, Shell } from "@/components/shell"
import { Failed } from "@/components/parts"
import { LoginPage } from "@/pages/login"
import { TooltipProvider } from "@/components/ui/tooltip"
import { Toaster } from "@/components/ui/sonner"
import { api, setUnauthorizedHandler, type Me } from "@/lib/api"

const client = new QueryClient({ defaultOptions: { queries: { staleTime: 15_000, retry: 1 } } })
setUnauthorizedHandler(() => void client.invalidateQueries({ queryKey: ["me"] }))

// Addresses of the dashboard this replaces, for bookmarks and shared links.
const MOVED: [string, string][] = [["vulnerabilities", "/findings"], ["vulnerabilities/:id", "/findings/:id"], ["inventory", "/packages"], ["scans", "/activity/scans"], ["logs", "/activity/logs"]]
const VIEW: Record<string, string> = { findings: "places", triaged: "exceptions", packages: "", vulns: "" }
function Moved({ to }: { to: string }) {
  const { id } = useParams()
  const n = new URLSearchParams(useLocation().search)
  for (const k of ["size", "sort", "order", "page"]) n.delete(k)
  const view = n.get("view")
  if (to === "/findings" && view === "packages") {
    const q = n.get("q")
    return <Navigate replace to={q ? `/?${new URLSearchParams({ q })}` : "/"} />
  }
  if (view !== null && view in VIEW) {
    if (VIEW[view]) n.set("view", VIEW[view])
    else n.delete("view")
  }
  if (n.get("fix") === "all") n.delete("fix")
  if (n.has("severity")) n.set("severity", n.get("severity")!.toLowerCase())
  if (to === "/packages" && n.has("pkg_type")) { n.set("type", n.get("pkg_type")!); n.delete("pkg_type") }
  return <Navigate replace to={`${to.replace(":id", encodeURIComponent(id ?? ""))}${n.size ? `?${n}` : ""}`} />
}

const router = createBrowserRouter([
  {
    path: "/",
    element: <Shell />,
    errorElement: <RouteFailed />,
    HydrateFallback: () => <div className="h-dvh bg-background" />,
    children: [
      { index: true, lazy: async () => ({ Component: (await import("@/pages/patch")).PatchPage }) },
      { path: "findings/:id?", lazy: async () => ({ Component: (await import("@/pages/findings")).FindingsPage }) },
      { path: "hosts", lazy: async () => ({ Component: (await import("@/pages/hosts")).HostsPage }) },
      { path: "hosts/:id", lazy: async () => ({ Component: (await import("@/pages/host")).HostPage }) },
      { path: "images", lazy: async () => ({ Component: (await import("@/pages/images")).ImagesPage }) },
      { path: "packages", lazy: async () => ({ Component: (await import("@/pages/packages")).PackagesPage }) },
      { path: "activity/:view?", lazy: async () => ({ Component: (await import("@/pages/activity")).ActivityPage }) },
      { path: "settings/:section?", lazy: async () => ({ Component: (await import("@/pages/settings")).SettingsPage }) },
      ...MOVED.map(([path, to]) => ({ path, element: <Moved to={to} /> })),
      { path: "*", lazy: async () => ({ Component: (await import("@/pages/not-found")).NotFoundPage }) },
    ],
  },
])

function App() {
  const me = useQuery({ queryKey: ["me"], queryFn: () => api.get<Me>("/auth/me"), staleTime: 60_000 })
  if (me.isPending) return <div className="h-dvh bg-background" />
  if (!me.data) return <main className="grid min-h-dvh place-items-center"><Failed what="LabWarden" error={me.error!} onRetry={() => void me.refetch()} /></main>
  // Signing in keeps the address, so a shared link still opens its page.
  return me.data.authenticated ? <RouterProvider router={router} /> : <LoginPage />
}

createRoot(document.getElementById("root")!).render(
  <StrictMode>
    <QueryClientProvider client={client}>
      <ThemeProvider attribute="class" defaultTheme="system" disableTransitionOnChange>
        <TooltipProvider delayDuration={180} skipDelayDuration={400}>
          <App />
        </TooltipProvider>
        <Toaster position="bottom-right" />
      </ThemeProvider>
    </QueryClientProvider>
  </StrictMode>,
)
