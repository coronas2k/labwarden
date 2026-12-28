import { afterEach, describe, expect, it, vi } from "vitest"
import { screen, waitFor, within } from "@testing-library/react"
import userEvent from "@testing-library/user-event"
import { Route, Routes, useLocation } from "react-router"
import { SettingsPage } from "@/pages/settings"
import { renderWithProviders } from "@/test/render"

const channel = (over: object) => ({
  id: 1, name: "Phone", enabled: true, format: "ntfy", min_severity: "High", kev: true, fixable_only: false,
  groups: ["prod"], events: ["scan", "rematch", "op"], target: "https://ntfy.example/…", has_secret: true, read_only: false, ...over,
})
const env = channel({ id: 0, name: "LABWARDEN_NOTIFY_URL", groups: [], events: ["scan", "rematch"], target: "https://hooks.example/…", read_only: true })
const SECRET = "https://ntfy.example/secret-topic"

function Where() {
  const l = useLocation()
  return <output data-testid="url">{l.pathname + l.search}</output>
}

function open(channels: object[], { path = "/settings/notifications", auth = true, fail }: { path?: string; auth?: boolean; fail?: string } = {}) {
  const writes: { method: string; url: string; body: Record<string, unknown> }[] = []
  vi.stubGlobal("fetch", vi.fn().mockImplementation(async (url: string, init?: RequestInit) => {
    const reply = (body: unknown, status = 200) => new Response(JSON.stringify(body), { status })
    if (init?.method && init.method !== "GET") {
      writes.push({ method: init.method, url: url.replace("/api/v1", ""), body: init.body ? JSON.parse(init.body as string) : {} })
      return fail ? reply({ error: fail }, 400) : reply({})
    }
    if (url === "/api/v1/notify/channels") return reply({ channels })
    if (url === "/api/v1/system") return reply({ auth_enabled: auth, notify: { enabled: true, window_sec: 60, digest: "off", digest_at: "07:30" } })
    if (url.startsWith("/api/v1/hosts")) return reply({ items: [{ id: 1, name: "a", group: "prod" }, { id: 2, name: "b", group: "lab" }], total: 2 })
    return reply([])
  }))
  renderWithProviders(<><Routes><Route path="/settings/:section?" element={<SettingsPage />} /></Routes><Where /></>, { initialEntries: [path] })
  return { writes, user: userEvent.setup() }
}

describe("Notification channels", () => {
  afterEach(() => vi.unstubAllGlobals())

  it("lists channels and keeps the one from .env read-only", async () => {
    const { writes, user } = open([env, channel({})])
    const row = (await screen.findByText("LABWARDEN_NOTIFY_URL")).closest("tr")!
    expect(within(row).getByText("Set in .env")).toBeInTheDocument()
    expect(within(row).queryByRole("switch")).toBeNull()
    expect(within(row).queryByRole("button", { name: /Edit|Delete/ })).toBeNull()
    await user.click(within(row).getByRole("button", { name: /test message/ }))
    await user.click(screen.getByRole("button", { name: "Send a test message to Phone" }))
    await user.click(screen.getByRole("switch", { name: "Send to Phone" }))
    await waitFor(() => expect(writes).toEqual([
      { method: "POST", url: "/notify/test", body: {} },
      { method: "POST", url: "/notify/channels/1/test", body: {} },
      { method: "PATCH", url: "/notify/channels/1", body: { enabled: false } },
    ]))
  })

  it("adds a channel and keeps its address out of the URL", async () => {
    const { writes, user } = open([])
    await user.click(await screen.findByRole("button", { name: "Add channel" }))
    const sheet = within(await screen.findByRole("dialog"))
    const submit = sheet.getByRole("button", { name: "Add channel" })
    await user.type(sheet.getByLabelText("Name"), "Phone")
    expect(submit).toBeDisabled()
    await user.type(sheet.getByLabelText("Webhook address"), SECRET)
    expect(submit).toBeEnabled()
    expect(screen.getByTestId("url")).toHaveTextContent("/settings/notifications?sheet=notify-channel")
    expect(screen.getByTestId("url")).not.toHaveTextContent("secret")
    await user.click(sheet.getByRole("radio", { name: "Only some groups" }))
    expect(submit).toBeDisabled() // none chosen would mean every group
    await user.click(await sheet.findByRole("checkbox", { name: "lab" }))
    await user.click(sheet.getByRole("checkbox", { name: /^Summary/ }))
    await user.click(submit)
    await waitFor(() => expect(writes).toEqual([{ method: "POST", url: "/notify/channels", body: {
      name: "Phone", url: SECRET, format: "json", min_severity: "Critical", kev: true, fixable_only: false, events: ["scan", "rematch", "digest"], groups: ["lab"],
    } }]))
    await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull())
  })

  it("edits a channel without sending an address when none was typed", async () => {
    const { writes, user } = open([channel({ groups: ["gone"] })])
    await user.click(await screen.findByRole("button", { name: "Edit Phone" }))
    const sheet = within(await screen.findByRole("dialog"))
    expect(sheet.getByLabelText("Webhook address")).toHaveValue("")
    expect(sheet.getByRole("checkbox", { name: "gone" })).toBeChecked() // no host is in it any more
    await user.click(sheet.getByRole("radio", { name: "All groups" }))
    await user.click(sheet.getByRole("button", { name: "Save" }))
    await waitFor(() => expect(writes).toHaveLength(1))
    expect(writes[0]).toMatchObject({ method: "PATCH", url: "/notify/channels/1", body: { name: "Phone", groups: [] } })
    expect(writes[0].body).not.toHaveProperty("url")
    expect(writes[0].body).not.toHaveProperty("enabled")
  })

  it("keeps the form open when the server refuses it", async () => {
    const { writes, user } = open([channel({})], { path: "/settings/notifications?sheet=notify-channel&channel=1", fail: "a channel with this name already exists" })
    const sheet = within(await screen.findByRole("dialog"))
    await user.type(sheet.getByLabelText("Name"), " 2")
    await user.click(sheet.getByRole("button", { name: "Save" }))
    await waitFor(() => expect(writes).toHaveLength(1))
    expect(sheet.getByLabelText("Name")).toHaveValue("Phone 2")
  })

  it("deletes only after confirmation", async () => {
    const { writes, user } = open([channel({})])
    await user.click(await screen.findByRole("button", { name: "Delete" }))
    expect(writes).toHaveLength(0)
    await user.click(within(await screen.findByRole("alertdialog")).getByRole("button", { name: "Delete" }))
    await waitFor(() => expect(writes).toEqual([{ method: "DELETE", url: "/notify/channels/1", body: {} }]))
  })

  it("says why a channel cannot send, and offers only Delete when its settings are damaged", async () => {
    open([channel({ error: "the key file notify.key is missing" }), channel({ id: 2, name: "Broken", events: [], groups: [], error: "damaged" })])
    expect(await screen.findByText(/notify\.key is missing/)).toBeInTheDocument()
    expect(screen.getByRole("button", { name: "Edit Phone" })).toBeEnabled()
    const row = screen.getByText("Broken").closest("tr")!
    expect(within(row).queryByRole("button", { name: /Edit/ })).toBeNull()
    expect(within(row).getByRole("switch")).toBeDisabled()
    expect(within(row).getByRole("button", { name: "Delete" })).toBeEnabled()
  })

  it("offers no changes while sign-in is off, not even through a link", async () => {
    open([env, channel({})], { auth: false, path: "/settings/notifications?sheet=notify-channel" })
    expect(await screen.findByText("Channels can only be changed while sign-in is on.")).toBeInTheDocument()
    expect(screen.queryByLabelText("Webhook address")).toBeNull()
    expect(screen.queryByRole("button", { name: /Add channel|Edit|Delete/, hidden: true })).toBeNull()
    expect(screen.getByRole("switch", { hidden: true })).toBeDisabled()
    expect(screen.getByRole("button", { name: "Send a test message to LABWARDEN_NOTIFY_URL", hidden: true })).toBeEnabled()
  })

  it("does not open the .env channel or an unknown one for editing", async () => {
    open([env], { path: "/settings/notifications?sheet=notify-channel&channel=0" })
    expect(await screen.findByText(/There is no such channel/)).toBeInTheDocument()
  })
})
