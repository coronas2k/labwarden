import { afterEach, describe, expect, it, vi } from "vitest"
import { QueryClient } from "@tanstack/react-query"
import { screen, waitFor } from "@testing-library/react"
import userEvent from "@testing-library/user-event"
import { AddHost } from "@/components/add-host"
import { useSheet } from "@/lib/useSheet"
import { renderWithProviders } from "@/test/render"

function Harness() {
  const sheet = useSheet("add-host")
  return (
    <>
      <button type="button" onClick={() => sheet.show()}>Open sheet</button>
      <AddHost />
    </>
  )
}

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

  it("does not reuse the previous connected host banner after closing and reopening within staleTime", async () => {
    let hosts = [{ id: 1, name: "existing" }]
    const fetchMock = vi.fn().mockImplementation(async (url: string) => {
      if (url.startsWith("/api/v1/hosts")) {
        return new Response(JSON.stringify({ items: hosts, total: hosts.length, page: 1, size: 500 }), { status: 200 })
      }
      return new Response("{}", { status: 200 })
    })
    vi.stubGlobal("fetch", fetchMock)
    const user = userEvent.setup()
    const queryClient = new QueryClient({
      defaultOptions: { queries: { staleTime: 15_000, retry: false }, mutations: { retry: false } },
    })

    renderWithProviders(<Harness />, { initialEntries: ["/?sheet=add-host"], queryClient })

    await waitFor(() => expect(fetchMock).toHaveBeenCalledWith(expect.stringContaining("/api/v1/hosts"), expect.anything()))
    await user.click(screen.getByRole("button", { name: "Use a token you already have" }))
    expect(screen.getByText("Waiting for the first report")).toBeInTheDocument()

    hosts = [{ id: 1, name: "existing" }, { id: 2, name: "new-box" }]
    await queryClient.refetchQueries({ queryKey: ["add-host"] })
    await waitFor(() => expect(screen.getByText("new-box is connected")).toBeInTheDocument())

    await user.click(screen.getAllByRole("button", { name: "Close" })[0])
    await waitFor(() => expect(screen.queryByRole("heading", { name: "Add host" })).not.toBeInTheDocument())

    await user.click(screen.getByRole("button", { name: "Open sheet" }))
    expect(screen.getByRole("heading", { name: "Add host" })).toBeInTheDocument()
    await user.click(screen.getByRole("button", { name: "Use a token you already have" }))

    expect(screen.getByText("Waiting for the first report")).toBeInTheDocument()
    expect(screen.queryByText("new-box is connected")).not.toBeInTheDocument()

    hosts = [{ id: 1, name: "existing" }, { id: 2, name: "new-box" }, { id: 3, name: "third-box" }]
    await queryClient.refetchQueries({ queryKey: ["add-host"] })
    await waitFor(() => expect(screen.getByText("third-box is connected")).toBeInTheDocument())
  })

  it("stays closed when ?sheet=add-host is not in the URL", () => {
    renderWithProviders(<AddHost />, { initialEntries: ["/"] })
    expect(screen.queryByRole("heading", { name: "Add host" })).not.toBeInTheDocument()
  })
})
