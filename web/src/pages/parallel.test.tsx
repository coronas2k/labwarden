import { afterEach, expect, it, vi } from "vitest"
import { act } from "@testing-library/react"
import { Route, Routes } from "react-router"
import { Shell } from "@/components/shell"
import { useStore } from "@/lib/store"
import { ActivityPage } from "@/pages/activity"
import { FindingsPage } from "@/pages/findings"
import { HostPage } from "@/pages/host"
import { PackagesPage } from "@/pages/packages"
import { PatchPage } from "@/pages/patch"
import { renderWithProviders } from "@/test/render"

afterEach(() => {
  vi.unstubAllGlobals()
  useStore.setState({ commandOpen: false })
})

// No response ever arrives, so a request that waits for another one never goes out.
async function requestedUnanswered(url: string) {
  const requested: string[] = []
  vi.stubGlobal("fetch", vi.fn((input: RequestInfo | URL) => {
    requested.push(String(input).replace("/api/v1", ""))
    return new Promise<Response>(() => {})
  }))
  renderWithProviders(
    <Routes>
      <Route path="/" element={<Shell />}>
        <Route index element={<PatchPage />} />
        <Route path="findings/:id?" element={<FindingsPage />} />
        <Route path="hosts/:id" element={<HostPage />} />
        <Route path="packages" element={<PackagesPage />} />
        <Route path="activity/:view?" element={<ActivityPage />} />
      </Route>
    </Routes>,
    { initialEntries: [url] },
  )
  await act(async () => { await new Promise((r) => setTimeout(r, 50)) })
  return requested
}

it.each([
  ["/", ["/hosts?", "/images?", "/patch"]],
  ["/hosts/1", ["/hosts?", "/images?", "/patch?host_id=1"]],
  ["/findings", ["/hosts?", "/vulnerabilities?", "/findings/facets?"]],
  ["/findings?view=places", ["/hosts?", "/findings?", "/findings/facets?"]],
  ["/findings?view=hosts", ["/hosts?", "/findings/by-host?", "/findings/facets?"]],
  ["/findings?view=locations", ["/hosts?", "/findings/by-location?", "/findings/facets?"]],
  ["/findings?view=exceptions", ["/hosts?", "/triage?"]],
  ["/packages", ["/hosts?", "/packages?"]],
  ["/activity", ["/hosts?", "/scans?", "/events?"]],
  ["/activity/logs", ["/hosts?", "/events?"]],
])("requests everything %s needs without waiting for an answer", async (url, needs) => {
  const requested = await requestedUnanswered(url)
  expect(needs.filter((path) => !requested.some((r) => r.startsWith(path)))).toEqual([])
  expect(requested.length, "no request goes out twice").toBe(new Set(requested).size)
})

it("searches without waiting for the hosts and images", async () => {
  useStore.setState({ commandOpen: true })
  const requested = await requestedUnanswered("/activity/scans")
  expect(requested.some((r) => r.startsWith("/vulnerabilities?"))).toBe(true)
  expect(requested.some((r) => r.startsWith("/images?"))).toBe(true)
})
