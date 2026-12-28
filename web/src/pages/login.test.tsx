import { afterEach, beforeEach, describe, expect, it, vi } from "vitest"
import { screen, waitFor } from "@testing-library/react"
import userEvent from "@testing-library/user-event"
import { LoginPage } from "@/pages/login"
import type { Me } from "@/lib/api"
import { createTestQueryClient, renderWithProviders } from "@/test/render"

const password: Me = { authenticated: false, auth_enabled: true, password_login: true }
const sso: Me = { ...password, password_login: false, oidc_url: "https://labwarden.example/api/v1/auth/oidc/start" }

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

    renderWithProviders(<LoginPage me={password} />, { queryClient: qc })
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

    renderWithProviders(<LoginPage me={password} />, { queryClient: qc })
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

    renderWithProviders(<LoginPage me={password} />)
    await user.type(screen.getByLabelText("Password"), "wrong")
    await user.click(screen.getByRole("button", { name: "Sign in" }))

    expect(await screen.findByRole("alert")).toHaveTextContent("That password is not right.")
  })

  it("offers the ways to sign in that the server has", () => {
    const { unmount } = renderWithProviders(<LoginPage me={{ ...sso, password_login: true }} />)
    expect(screen.getByLabelText("Password")).toBeInTheDocument()
    expect(screen.getByRole("link", { name: "Sign in with single sign-on" })).toHaveAttribute("href", sso.oidc_url)
    unmount()
    renderWithProviders(<LoginPage me={sso} />)
    expect(screen.queryByLabelText("Password")).not.toBeInTheDocument()
    expect(screen.getByRole("link", { name: "Sign in with single sign-on" })).toBeInTheDocument()
  })

  it("explains a failed login at the identity provider and restores the page", async () => {
    for (const [result, text] of [["refused", /may not open LabWarden/], ["ok", /did not save the session cookie/], ["busy", /Too many sign-ins/], ["constructor", /did not finish/]] as const) {
      sessionStorage.setItem("labwarden-login-return", "/hosts?q=web")
      window.history.replaceState(null, "", `/?login=${result}`)
      vi.resetModules()
      const page = await import("@/pages/login")
      expect(window.location.pathname + window.location.search).toBe("/hosts?q=web")
      expect(sessionStorage.getItem("labwarden-login-return")).toBeNull()
      const { unmount } = renderWithProviders(<page.LoginPage me={sso} />)
      expect(screen.getByRole("alert")).toHaveTextContent(text)
      unmount()
    }
  })

  it("never returns to another site", async () => {
    for (const bad of ["//evil.example", "/\\evil.example", "https://evil.example"]) {
      sessionStorage.setItem("labwarden-login-return", bad)
      window.history.replaceState(null, "", "/?login=ok")
      vi.resetModules()
      await import("@/lib/login-result")
      expect(window.location.pathname).toBe("/")
    }
  })
})
