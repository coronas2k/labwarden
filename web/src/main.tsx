import "@/index.css"
import { StrictMode, useEffect } from "react"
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
import { movedTarget } from "@/lib/legacy"
import { clearLoginResult } from "@/lib/login-result"

const client = new QueryClient({ defaultOptions: { queries: { staleTime: 15_000, retry: 1 } } })
setUnauthorizedHandler(() => void client.invalidateQueries({ queryKey: ["me"] }))

// Addresses of the dashboard this replaces, for bookmarks and shared links.
const MOVED: [string, string][] = [["vulnerabilities", "/findings"], ["vulnerabilities/:id", "/findings/:id"], ["inventory", "/packages"], ["scans", "/activity/scans"], ["logs", "/activity/logs"]]
function Moved({ to }: { to: string }) {
  const { id } = useParams()
  const { search } = useLocation()
  return <Navigate replace to={movedTarget(to, search, id)} />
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
  const authenticated = me.data?.authenticated
  useEffect(() => { if (authenticated) clearLoginResult() }, [authenticated])
  if (me.isPending) return <div className="h-dvh bg-background" />
  if (!me.data) return <main className="grid min-h-dvh place-items-center"><Failed what="LabWarden" error={me.error!} onRetry={() => void me.refetch()} /></main>
  // Signing in keeps the address, so a shared link still opens its page.
  return me.data.authenticated ? <RouterProvider router={router} /> : <LoginPage me={me.data} />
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
