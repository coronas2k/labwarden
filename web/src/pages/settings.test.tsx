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
    expect(screen.getByText(/Authorization: Bearer <token>/)).toBeInTheDocument()
  })

  it("shows failed registry scan status and error reason, and submits a custom scan interval", async () => {
    const fetchMock = vi.fn().mockImplementation(async (url: string, init?: RequestInit) => {
      if (url === "/api/v1/central-targets" && (!init?.method || init.method === "GET")) {
        return new Response(
          JSON.stringify([
            {
              id: 1,
              ref: "ghcr.io/org/private:latest",
              host_name: "registry",
              group: "images",
              interval_min: 60,
              enabled: true,
              last_run: "2026-04-01T12:00:00Z",
              last_status: "error: pull failed: 401 unauthorized",
              created_at: "2026-01-01T00:00:00Z",
            },
          ]),
          { status: 200 },
        )
      }
      if (url === "/api/v1/central-targets" && init?.method === "POST") {
        return new Response(JSON.stringify({ id: 2 }), { status: 200 })
      }
      return new Response("[]", { status: 200 })
    })
    vi.stubGlobal("fetch", fetchMock)
    const user = userEvent.setup()

    renderWithProviders(
      <Routes>
        <Route path="/settings/:section?" element={<SettingsPage />} />
      </Routes>,
      { initialEntries: ["/settings/registry"] },
    )

    expect(await screen.findByText(/Failed /)).toBeInTheDocument()
    expect(screen.getByText("pull failed: 401 unauthorized")).toBeInTheDocument()

    await user.click(screen.getByRole("button", { name: "Add image" }))
    await user.type(await screen.findByLabelText("Image"), "alpine:3.21")
    const everyTrigger = screen.getByRole("combobox", { name: "Scan every" })
    everyTrigger.focus()
    await user.keyboard("{ArrowDown}")
    await user.click(await screen.findByRole("option", { name: "Custom (minutes)" }))

    const customInput = screen.getByLabelText("Custom scan interval in minutes")
    await user.clear(customInput)
    await user.type(customInput, "10")
    const submit = screen.getAllByRole("button", { name: "Add image" }).find((b) => b.getAttribute("type") === "submit")!
    expect(submit).toBeDisabled()

    await user.clear(customInput)
    await user.type(customInput, "45")
    expect(submit).toBeEnabled()
    await user.click(submit)

    await waitFor(() => {
      const post = fetchMock.mock.calls.find(([u, i]) => u === "/api/v1/central-targets" && (i as RequestInit | undefined)?.method === "POST")
      expect(post).toBeTruthy()
      expect(JSON.parse((post![1] as RequestInit).body as string).interval_min).toBe(45)
    })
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

  it("says what goes when a registry image is removed", async () => {
    const image = (id: number, ref: string, host_name: string) => ({ id, ref, host_name, group: "images", interval_min: 60, enabled: true, last_run: "", last_status: "", created_at: "2026-01-01T00:00:00Z" })
    vi.stubGlobal("fetch", vi.fn(async (url: string) => new Response(JSON.stringify(url === "/api/v1/central-targets" ? [image(1, "alpine:3.21", "shared"), image(2, "nginx:1.27", "shared"), image(3, "redis:7", "alone")] : []), { status: 200 })))
    const user = userEvent.setup()
    renderWithProviders(
      <Routes>
        <Route path="/settings/:section?" element={<SettingsPage />} />
      </Routes>,
      { initialEntries: ["/settings/registry"] },
    )
    const remove = async (row: number) => {
      await user.click((await screen.findAllByRole("button", { name: "Remove" }))[row])
      const text = (await screen.findByRole("alertdialog")).textContent
      await user.click(screen.getByRole("button", { name: "Cancel" }))
      return text
    }
    expect(await remove(0)).toContain("It is no longer scanned, and its findings are closed.")
    expect(await remove(1)).not.toContain("the host")
    expect(await remove(2)).toContain("It is the last image under alone. Unless an agent reports there too, that host is removed with its history, notes and decisions.")
  })
})
