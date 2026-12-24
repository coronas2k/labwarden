import { afterEach, beforeEach, describe, expect, it, vi } from "vitest"
import { screen, waitFor } from "@testing-library/react"
import userEvent from "@testing-library/user-event"
import { LoginPage } from "@/pages/login"
import { createTestQueryClient, renderWithProviders } from "@/test/render"

describe("LoginPage", () => {
  beforeEach(() => {
    vi.restoreAllMocks()
  })
  afterEach(() => {
    vi.unstubAllGlobals()
  })

  it("keeps Sign in disabled while password is empty and resets queries on login", async () => {
    const fetchMock = vi.fn().mockImplementation(async (url: string) => {
      if (url === "/api/v1/auth/me") return new Response(JSON.stringify({ authenticated: true, auth_enabled: true }), { status: 200 })
      return new Response(JSON.stringify({ ok: true }), { status: 200 })
    })
    vi.stubGlobal("fetch", fetchMock)
    const qc = createTestQueryClient()
    const resetSpy = vi.spyOn(qc, "resetQueries")
    const user = userEvent.setup()

    renderWithProviders(<LoginPage />, { queryClient: qc })
    const submit = screen.getByRole("button", { name: "Sign in" })
    expect(submit).toBeDisabled()

    await user.type(screen.getByLabelText("Password"), "secret-pass")
    expect(submit).toBeEnabled()
    await user.click(submit)

    await waitFor(() => expect(resetSpy).toHaveBeenCalledTimes(1))
    expect(fetchMock).toHaveBeenCalledWith(
      "/api/v1/auth/login",
      expect.objectContaining({ method: "POST", body: JSON.stringify({ password: "secret-pass" }) }),
    )
    expect(fetchMock).toHaveBeenCalledWith("/api/v1/auth/me", expect.any(Object))
  })

  it("explains when the browser drops the session cookie after login", async () => {
    const fetchMock = vi.fn().mockImplementation(async (url: string) => {
      if (url === "/api/v1/auth/me") return new Response(JSON.stringify({ authenticated: false, auth_enabled: true }), { status: 200 })
      return new Response(JSON.stringify({ ok: true }), { status: 200 })
    })
    vi.stubGlobal("fetch", fetchMock)
    const qc = createTestQueryClient()
    const resetSpy = vi.spyOn(qc, "resetQueries")
    const user = userEvent.setup()

    renderWithProviders(<LoginPage />, { queryClient: qc })
    await user.type(screen.getByLabelText("Password"), "secret-pass")
    await user.click(screen.getByRole("button", { name: "Sign in" }))

    expect(await screen.findByRole("alert")).toHaveTextContent(/did not save the session cookie/i)
    expect(resetSpy).not.toHaveBeenCalled()
  })

  it("displays an error alert when the server rejects credentials", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn().mockResolvedValue(new Response(JSON.stringify({ error: "Invalid password" }), { status: 401 })),
    )
    const user = userEvent.setup()

    renderWithProviders(<LoginPage />)
    await user.type(screen.getByLabelText("Password"), "wrong")
    await user.click(screen.getByRole("button", { name: "Sign in" }))

    expect(await screen.findByRole("alert")).toHaveTextContent("That password is not right.")
  })
})
