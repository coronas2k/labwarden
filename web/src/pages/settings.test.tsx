import { afterEach, describe, expect, it, vi } from "vitest"
import { screen, waitFor } from "@testing-library/react"
import userEvent from "@testing-library/user-event"
import { Route, Routes } from "react-router"
import { SettingsPage } from "@/pages/settings"
import { renderWithProviders } from "@/test/render"

describe("SettingsPage", () => {
  afterEach(() => {
    vi.unstubAllGlobals()
  })

  it("lists API tokens, creates a new one and reveals its value", async () => {
    const tokens = [
      {
        id: 1,
        name: "ci-reader",
        prefix: "lwk_abc",
        scope: "read",
        created_at: "2026-01-01T00:00:00Z",
      },
    ]
    const fetchMock = vi.fn().mockImplementation(async (url: string, init?: RequestInit) => {
      if (url === "/api/v1/api-tokens" && (!init?.method || init.method === "GET")) {
        return new Response(JSON.stringify(tokens), { status: 200 })
      }
      if (url === "/api/v1/api-tokens" && init?.method === "POST") {
        return new Response(
          JSON.stringify({ token: { id: 2, name: "backup", prefix: "lwk_new" }, value: "lwk_secret_once" }),
          { status: 200 },
        )
      }
      return new Response("[]", { status: 200 })
    })
    vi.stubGlobal("fetch", fetchMock)
    const user = userEvent.setup()

    renderWithProviders(
      <Routes>
        <Route path="/settings/:section?" element={<SettingsPage />} />
      </Routes>,
      { initialEntries: ["/settings/api"] },
    )

    expect(await screen.findByText("ci-reader")).toBeInTheDocument()
    await user.type(screen.getByLabelText("Name"), "backup")
    await user.click(screen.getByRole("button", { name: "Create token" }))

    await waitFor(() => expect(screen.getByText("lwk_secret_once")).toBeInTheDocument())
  })

  it("opens the Add image sheet from ?sheet=add-image with the #private-registries link", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn().mockImplementation(async (url: string) => {
        if (url === "/api/v1/central-targets") return new Response("[]", { status: 200 })
        return new Response(
          JSON.stringify({
            version: "0.6.0",
            agent_version: "0.6.0",
            auth_enabled: true,
            scanner: { grype_version: "0.90.0" },
            queue: { queued: 0, running: 0, workers: 1 },
          }),
          { status: 200 },
        )
      }),
    )

    renderWithProviders(
      <Routes>
        <Route path="/settings/:section?" element={<SettingsPage />} />
      </Routes>,
      { initialEntries: ["/settings/registry?sheet=add-image"] },
    )

    const link = await screen.findByRole("link", { name: "Private registries" })
    expect(link).toHaveAttribute(
      "href",
      "https://github.com/coronas2k/labwarden/blob/main/docs/setup/server-docker-compose.md#private-registries",
    )
    expect(screen.getByLabelText("Image")).toHaveFocus()
  })
})
