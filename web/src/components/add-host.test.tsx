import { afterEach, describe, expect, it, vi } from "vitest"
import { screen, waitFor } from "@testing-library/react"
import userEvent from "@testing-library/user-event"
import { AddHost } from "@/components/add-host"
import { renderWithProviders } from "@/test/render"

describe("AddHost sheet", () => {
  afterEach(() => {
    vi.unstubAllGlobals()
  })

  it("opens from ?sheet=add-host, mints a token, and renders the install command", async () => {
    const fetchMock = vi.fn().mockImplementation(async (url: string, init?: RequestInit) => {
      if (url.startsWith("/api/v1/hosts")) {
        return new Response(JSON.stringify({ items: [{ id: 1, name: "existing" }], total: 1, page: 1, size: 500 }), {
          status: 200,
        })
      }
      if (url === "/api/v1/tokens" && init?.method === "POST") {
        return new Response(JSON.stringify({ token: { id: 42, name: "add-host" }, value: "lwt_test_token_123" }), { status: 200 })
      }
      return new Response("{}", { status: 200 })
    })
    vi.stubGlobal("fetch", fetchMock)
    const user = userEvent.setup()

    renderWithProviders(<AddHost />, { initialEntries: ["/?sheet=add-host"] })

    expect(screen.getByRole("heading", { name: "Add host" })).toBeInTheDocument()
    await user.click(screen.getByRole("button", { name: "Create install command" }))

    await waitFor(() => expect(screen.getByText(/lwt_test_token_123/)).toBeInTheDocument())
    expect(fetchMock).toHaveBeenCalledWith("/api/v1/tokens", expect.objectContaining({ method: "POST" }))
  })

  it("stays closed when ?sheet=add-host is not in the URL", () => {
    renderWithProviders(<AddHost />, { initialEntries: ["/"] })
    expect(screen.queryByRole("heading", { name: "Add host" })).not.toBeInTheDocument()
  })
})
