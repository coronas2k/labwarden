import { afterEach, beforeEach, describe, expect, it, vi } from "vitest"
import { fireEvent, screen, waitFor } from "@testing-library/react"
import userEvent from "@testing-library/user-event"
import { DecisionForm, FindingDetail, RemoveRule, RuleText, type DecisionVuln } from "@/components/finding"
import type { HostRow, PatchResponse, TriageRule } from "@/lib/api"
import { createTestQueryClient, renderWithProviders } from "@/test/render"

const EMPTY_PATCH: PatchResponse = {
  data_version: 1,
  summary: { active: 0, fixable: 0, waiting: 0, kev: 0, fresh_7d: 0, by_host: {}, fixable_by_host: {}, waiting_by_host: {}, by_group: {} },
  kev_totals: {},
  fixes: [],
  blocks: [],
}

function makeDecisionVuln(id: string): DecisionVuln {
  return {
    adv: { id, label: id },
    hosts: [],
  }
}

const rule = (patch: Partial<TriageRule>): TriageRule => ({
  id: 7,
  vuln_id: "CVE-2026-0003",
  severity: "High",
  kev: false,
  scope: "global",
  scope_label: "Every host",
  host_id: 0,
  target_id: 0,
  group: "",
  status: "ignored",
  note: "Until the rebuild",
  expires_at: "",
  expired: false,
  created_at: "2026-01-01T00:00:00Z",
  updated_at: "2026-01-01T00:00:00Z",
  ...patch,
})

describe("DecisionForm and RemoveRule", () => {
  afterEach(() => {
    vi.unstubAllGlobals()
  })

  it("pre-populates existing rule note and preserves exact untouched expires_at timestamp", async () => {
    const fetchMock = vi.fn().mockResolvedValue(new Response(JSON.stringify({ applied: 1, skipped: [] }), { status: 200 }))
    vi.stubGlobal("fetch", fetchMock)
    const user = userEvent.setup()
    const onDone = vi.fn()

    renderWithProviders(
      <DecisionForm
        vulns={[makeDecisionVuln("CVE-2026-0001")]}
        rules={[
          {
            id: 7,
            vuln_id: "CVE-2026-0001",
            severity: "High",
            kev: false,
            scope: "global",
            scope_label: "Every host",
            host_id: 0,
            target_id: 0,
            group: "",
            status: "ignored",
            note: "Not reachable in our config",
            expires_at: "2027-06-15T12:34:56Z",
            expired: false,
            created_at: "2026-01-01T00:00:00Z",
            updated_at: "2026-01-01T00:00:00Z",
          },
        ]}
        onDone={onDone}
      />,
    )

    const note = screen.getByLabelText(/Reason/)
    expect(note).toHaveValue("Not reachable in our config")
    await user.type(note, " (verified)")
    await user.click(screen.getByRole("button", { name: "Save decision" }))

    await waitFor(() => expect(onDone).toHaveBeenCalledTimes(1))
    const body = JSON.parse((fetchMock.mock.calls[0][1] as RequestInit).body as string)
    expect(body.expires_at).toBe("2027-06-15T12:34:56Z")
    expect(body.note).toBe("Not reachable in our config (verified)")
  })

  it("supports quick expiry presets (30 days) on DecisionForm", async () => {
    const fetchMock = vi.fn().mockResolvedValue(new Response(JSON.stringify({ applied: 1, skipped: [] }), { status: 200 }))
    vi.stubGlobal("fetch", fetchMock)
    const user = userEvent.setup()
    const onDone = vi.fn()

    renderWithProviders(<DecisionForm vulns={[makeDecisionVuln("CVE-2026-0002")]} rules={[]} onDone={onDone} />)

    const endsTrigger = screen.getByRole("combobox", { name: "Ends on" })
    endsTrigger.focus()
    await user.keyboard("{ArrowDown}")
    await user.click(await screen.findByRole("option", { name: "In 30 days" }))

    await user.type(screen.getByLabelText(/Reason/), "Temporary exception")
    await user.click(screen.getByRole("button", { name: "Save decision" }))

    await waitFor(() => expect(onDone).toHaveBeenCalledTimes(1))
    const body = JSON.parse((fetchMock.mock.calls[0][1] as RequestInit).body as string)
    const end = new Date()
    end.setDate(end.getDate() + 30)
    end.setHours(23, 59, 59, 0)
    expect(Date.parse(body.expires_at)).toBe(end.getTime())
  })

  // The day someone picks is the day they see afterwards, wherever they are.
  describe.each([
    ["Asia/Riyadh", "2027-01-15T20:59:59Z"],
    ["UTC", "2027-01-15T23:59:59Z"],
    ["America/New_York", "2027-01-16T04:59:59Z"],
  ])("end date in %s", (zone, stored) => {
    const before = process.env.TZ
    beforeEach(() => {
      process.env.TZ = zone
    })
    afterEach(() => {
      vi.useRealTimers()
      if (before === undefined) delete process.env.TZ
      else process.env.TZ = before
    })

    it("ends at the end of the chosen day and shows that day", async () => {
      const fetchMock = vi.fn().mockResolvedValue(new Response(JSON.stringify({ applied: 1, skipped: [] }), { status: 200 }))
      vi.stubGlobal("fetch", fetchMock)
      const user = userEvent.setup()
      const onDone = vi.fn()

      const form = renderWithProviders(<DecisionForm vulns={[makeDecisionVuln("CVE-2026-0003")]} onDone={onDone} />)
      screen.getByRole("combobox", { name: "Ends on" }).focus()
      await user.keyboard("{ArrowDown}")
      await user.click(await screen.findByRole("option", { name: "Custom date" }))
      fireEvent.change(screen.getByLabelText("Expiration date"), { target: { value: "2027-01-15" } })
      await user.type(screen.getByLabelText(/Reason/), "Until the rebuild")
      await user.click(screen.getByRole("button", { name: "Save decision" }))
      await waitFor(() => expect(onDone).toHaveBeenCalledTimes(1))
      const body = JSON.parse((fetchMock.mock.calls[0][1] as RequestInit).body as string)
      expect(body.expires_at).toBe(stored)
      form.unmount()

      const saved = rule({ expires_at: stored })
      renderWithProviders(<><RuleText rule={saved} /><DecisionForm vulns={[makeDecisionVuln("CVE-2026-0003")]} rules={[saved]} /></>)
      expect(screen.getByText("Until 15 Jan 2027")).toBeInTheDocument()
      expect(screen.getByLabelText("Expiration date")).toHaveValue("2027-01-15")
    })

    it("counts the days of a preset from the local day", async () => {
      vi.useFakeTimers({ now: new Date("2027-01-15T22:30:00Z"), toFake: ["Date"] })
      const fetchMock = vi.fn().mockResolvedValue(new Response(JSON.stringify({ applied: 1, skipped: [] }), { status: 200 }))
      vi.stubGlobal("fetch", fetchMock)
      const user = userEvent.setup()
      const onDone = vi.fn()
      renderWithProviders(<DecisionForm vulns={[makeDecisionVuln("CVE-2026-0005")]} onDone={onDone} />)
      screen.getByRole("combobox", { name: "Ends on" }).focus()
      await user.keyboard("{ArrowDown}")
      await user.click(await screen.findByRole("option", { name: "In 7 days" }))
      await user.type(screen.getByLabelText(/Reason/), "Until the rebuild")
      await user.click(screen.getByRole("button", { name: "Save decision" }))
      await waitFor(() => expect(onDone).toHaveBeenCalledTimes(1))
      const body = JSON.parse((fetchMock.mock.calls[0][1] as RequestInit).body as string)
      expect(body.expires_at).toBe({ "Asia/Riyadh": "2027-01-23T20:59:59Z", UTC: "2027-01-22T23:59:59Z", "America/New_York": "2027-01-23T04:59:59Z" }[zone])
    })

    it("offers the local day as the earliest one", () => {
      vi.useFakeTimers({ now: new Date("2027-01-15T22:30:00Z") })
      renderWithProviders(<DecisionForm vulns={[makeDecisionVuln("CVE-2026-0004")]} rules={[rule({ expires_at: stored.replace("2027", "2028") })]} />)
      expect(screen.getByLabelText("Expiration date")).toHaveAttribute("min", zone === "Asia/Riyadh" ? "2027-01-16" : "2027-01-15")
    })
  })

  it("keeps the line breaks of a reason", () => {
    renderWithProviders(<RuleText rule={rule({ note: "Not reachable\nAsk the owner" })} />)
    expect(screen.getByText(/Not reachable/)).toHaveClass("whitespace-pre-line")
  })

  it("chunks bulk triage submissions into batches of at most 200 vulnerability IDs", async () => {
    const fetchMock = vi.fn().mockImplementation(async () => new Response(JSON.stringify({ applied: 1, skipped: [] }), { status: 200 }))
    vi.stubGlobal("fetch", fetchMock)
    const user = userEvent.setup()
    const onDone = vi.fn()
    const vulns = Array.from({ length: 250 }, (_, i) => makeDecisionVuln(`CVE-2026-${String(i).padStart(4, "0")}`))

    renderWithProviders(<DecisionForm vulns={vulns} rules={[]} onDone={onDone} />)

    await user.type(screen.getByLabelText(/Note|Reason/), "Accepted upstream")
    await user.click(screen.getByRole("button", { name: "Save decision" }))

    await waitFor(() => expect(onDone).toHaveBeenCalledTimes(1))
    expect(fetchMock).toHaveBeenCalledTimes(2)
    const first = JSON.parse((fetchMock.mock.calls[0][1] as RequestInit).body as string)
    const second = JSON.parse((fetchMock.mock.calls[1][1] as RequestInit).body as string)
    expect(first.vuln_ids).toHaveLength(200)
    expect(second.vuln_ids).toHaveLength(50)
  })

  it("requires confirmation in an AlertDialog before deleting a triage rule", async () => {
    const fetchMock = vi.fn().mockResolvedValue(new Response(JSON.stringify({ ok: true }), { status: 200 }))
    vi.stubGlobal("fetch", fetchMock)
    const user = userEvent.setup()

    renderWithProviders(
      <RemoveRule
        rule={{
          id: 9,
          vuln_id: "CVE-2026-0001",
          severity: "High",
          kev: false,
          scope: "global",
          scope_label: "Every host",
          host_id: 0,
          target_id: 0,
          group: "",
          status: "ignored",
          note: "Old exception",
          expires_at: "2025-01-01T00:00:00Z",
          expired: true,
          created_at: "2024-01-01T00:00:00Z",
          updated_at: "2024-01-01T00:00:00Z",
        }}
      />,
    )

    await user.click(screen.getByRole("button", { name: "Remove exception for CVE-2026-0001" }))
    expect(fetchMock).not.toHaveBeenCalled()
    expect(await screen.findByRole("alertdialog")).toHaveTextContent("Remove exception for CVE-2026-0001?")

    await user.click(screen.getByRole("button", { name: "Remove exception" }))
    await waitFor(() => expect(fetchMock).toHaveBeenCalledWith("/api/v1/triage/9", expect.objectContaining({ method: "DELETE" })))
  })

  it("loads and renders closed advisories via GET /vulnerabilities/:id", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn().mockImplementation(async (url: string) => {
        if (url === "/api/v1/vulnerabilities/CVE-2025-9999") {
          return new Response(
            JSON.stringify({
              vulnerability: {
                id: "CVE-2025-9999",
                severity: "Critical",
                description: "Closed remote code execution flaw.",
                data_source: "https://nvd.nist.gov/vuln/detail/CVE-2025-9999",
                namespace: "nvd:cpe",
                urls: "https://nvd.nist.gov/vuln/detail/CVE-2025-9999",
                cvss: 9.8,
                cvss_vector: "",
                epss: 0.42,
                epss_pct: 0.9,
                kev: true,
                cwes: "",
                aliases: "",
                risk: 88,
                first_seen: "2025-05-01T00:00:00Z",
                updated_at: "2025-06-01T00:00:00Z",
                status: "open",
                note: "",
                expires_at: "",
              },
              affected: [],
              affected_total: 0,
              triage_rules: [],
            }),
            { status: 200 },
          )
        }
        if (url === "/api/v1/patch") return new Response(JSON.stringify(EMPTY_PATCH), { status: 200 })
        return new Response(JSON.stringify({ items: [], total: 0, page: 1, size: 500 }), { status: 200 })
      }),
    )
    const qc = createTestQueryClient()
    qc.setQueryData(["hosts"], [])
    qc.setQueryData(["patch", 0, ""], EMPTY_PATCH)

    renderWithProviders(<FindingDetail id="CVE-2025-9999" />, { queryClient: qc })
    expect(await screen.findByText("Closed remote code execution flaw")).toBeInTheDocument()
    expect(screen.getByText("Not currently found on any host.")).toBeInTheDocument()
  })

  it("shows not-on-any-host fallback when a vulnerability ID returns 404", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn().mockImplementation(async (url: string) => {
        if (url.startsWith("/api/v1/vulnerabilities/")) return new Response(JSON.stringify({ error: "not found" }), { status: 404 })
        if (url === "/api/v1/patch") return new Response(JSON.stringify(EMPTY_PATCH), { status: 200 })
        return new Response(JSON.stringify({ items: [], total: 0, page: 1, size: 500 }), { status: 200 })
      }),
    )
    const qc = createTestQueryClient()
    qc.setQueryData(["hosts"], [])
    qc.setQueryData(["patch", 0, ""], EMPTY_PATCH)

    renderWithProviders(<FindingDetail id="CVE-1999-0000" />, { queryClient: qc })
    expect(await screen.findByText("CVE-1999-0000 is not on any host.")).toBeInTheDocument()
  })

  it("renders CVSS, Exploit chance, Your exposure bars and inline 2x2 Decision form in FindingDetail", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn().mockImplementation(async (url: string) => {
        if (url === "/api/v1/vulnerabilities/CVE-2026-0001") {
          return new Response(
            JSON.stringify({
              vulnerability: {
                id: "CVE-2026-0001",
                severity: "High",
                description: "Sample issue details.",
                data_source: "https://nvd.nist.gov/vuln/detail/CVE-2026-0001",
                namespace: "nvd:cpe",
                urls: "https://nvd.nist.gov/vuln/detail/CVE-2026-0001",
                cvss: 7.5,
                cvss_vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
                epss: 0.2,
                epss_pct: 0.5,
                kev: false,
                cwes: "CWE-502",
                aliases: "",
                risk: 70,
                first_seen: "2026-01-01T00:00:00Z",
                updated_at: "2026-01-02T00:00:00Z",
                status: "open",
                note: "",
                expires_at: "",
              },
              affected: [
                {
                  id: 1,
                  vuln_id: "CVE-2026-0001",
                  severity: "High",
                  pkg_name: "openssl",
                  pkg_version: "3.0.11",
                  pkg_type: "deb",
                  purl: "",
                  location: "/var/lib/dpkg/status",
                  fix_state: "fixed",
                  fix_versions: "3.0.15",
                  risk: 70,
                  epss: 0.2,
                  kev: false,
                  cvss: 7.5,
                  first_seen: "2026-01-01T00:00:00Z",
                  target_id: 10,
                  target_name: "/",
                  host_id: 1,
                  host_name: "web-01",
                  group: "prod",
                  status: "open",
                },
              ],
              affected_total: 1,
              triage_rules: [],
            }),
            { status: 200 },
          )
        }
        if (url === "/api/v1/patch") return new Response(JSON.stringify(EMPTY_PATCH), { status: 200 })
        return new Response(JSON.stringify({ items: [], total: 0, page: 1, size: 500 }), { status: 200 })
      }),
    )
    const h1 = { id: 1, name: "web-01", group: "prod", status: "ok", kind: "vm", os: "Debian 12", arch: "amd64", ip: "10.0.0.1", agent_version: "0.6.0", notes: "", first_seen: "", last_seen: "", interval_sec: 3600, last_run_status: "ok", targets: 1, score: 10, critical: 0, high: 1, medium: 0, low: 0, negligible: 0, unknown: 0, total: 1, fixable: 1 } as HostRow
    const h2 = { ...h1, id: 2, name: "web-02" } as HostRow
    const qc = createTestQueryClient()
    qc.setQueryData(["hosts"], [h1, h2])
    qc.setQueryData(["patch", 0, ""], EMPTY_PATCH)

    renderWithProviders(<FindingDetail id="CVE-2026-0001" />, { queryClient: qc })
    expect(await screen.findByText("CVSS")).toBeInTheDocument()
    expect(screen.getByText("7.5")).toBeInTheDocument()
    expect(screen.getByText("Exploit chance")).toBeInTheDocument()
    expect(screen.getByText("Your exposure")).toBeInTheDocument()
    expect(screen.getByText("50%")).toBeInTheDocument()
    expect(await screen.findByRole("button", { name: "Save decision" })).toBeInTheDocument()
    expect(screen.getByLabelText("Ends on")).toBeInTheDocument()
    expect(screen.getByText(/CWE-502/)).toBeInTheDocument()
  })

  it("uses effective_status, active_count (including acknowledged), and unbounded hosts/targets in FindingDetail", async () => {
    const user = userEvent.setup()
    vi.stubGlobal(
      "fetch",
      vi.fn().mockImplementation(async (url: string) => {
        if (url === "/api/v1/vulnerabilities/CVE-2026-2222") {
          return new Response(
            JSON.stringify({
              vulnerability: {
                id: "CVE-2026-2222",
                severity: "High",
                description: "Host-scoped acknowledged issue.",
                data_source: "",
                namespace: "nvd:cpe",
                urls: "",
                cvss: 7.5,
                cvss_vector: "",
                epss: 0.1,
                epss_pct: 0.5,
                kev: false,
                cwes: "",
                aliases: "",
                risk: 50,
                first_seen: "2026-01-01T00:00:00Z",
                updated_at: "2026-01-02T00:00:00Z",
                status: "open",
                note: "",
                expires_at: "",
              },
              // Affected slice only contains host 1 with acknowledged status,
              // while server metadata reports both hosts and a non-root container target.
              affected: [
                {
                  id: 1,
                  vuln_id: "CVE-2026-2222",
                  severity: "High",
                  pkg_name: "openssl",
                  pkg_version: "3.0.11",
                  pkg_type: "deb",
                  purl: "",
                  location: "/var/lib/dpkg/status",
                  fix_state: "not-fixed",
                  fix_versions: "",
                  risk: 50,
                  epss: 0.1,
                  kev: false,
                  cvss: 7.5,
                  first_seen: "2026-01-01T00:00:00Z",
                  target_id: 10,
                  target_name: "/",
                  host_id: 1,
                  host_name: "web-01",
                  group: "prod",
                  status: "acknowledged",
                },
              ],
              affected_total: 2,
              hosts: [
                { id: 1, name: "web-01", group: "prod" },
                { id: 2, name: "web-02", group: "prod" },
              ],
              targets: [{ id: 22, name: "nginx:1.25", host_name: "web-02" }],
              active_count: 2,
              effective_status: "acknowledged",
              triage_rules: [],
              stuck_count: 2,
              stuck_packages: ["openssl"],
            }),
            { status: 200 },
          )
        }
        if (url === "/api/v1/patch") return new Response(JSON.stringify(EMPTY_PATCH), { status: 200 })
        return new Response(JSON.stringify({ items: [], total: 0, page: 1, size: 500 }), { status: 200 })
      }),
    )
    const h1 = { id: 1, name: "web-01", group: "prod", status: "ok", kind: "vm", os: "Debian 12", arch: "amd64", ip: "10.0.0.1", agent_version: "0.6.0", notes: "", first_seen: "", last_seen: "", interval_sec: 3600, last_run_status: "ok", targets: 1, score: 10, critical: 0, high: 1, medium: 0, low: 0, negligible: 0, unknown: 0, total: 1, fixable: 0 } as HostRow
    const h2 = { ...h1, id: 2, name: "web-02" } as HostRow
    const qc = createTestQueryClient()
    qc.setQueryData(["hosts"], [h1, h2])
    qc.setQueryData(["patch", 0, ""], EMPTY_PATCH)

    renderWithProviders(<FindingDetail id="CVE-2026-2222" />, { queryClient: qc })
    // Exposure uses complete `hosts` (2/2 = 100%) rather than the capped `affected` slice (1/2 = 50%).
    expect(await screen.findByText("100%")).toBeInTheDocument()
    // Effective status badge reflects host-scoped rule ("Acknowledged"), not global "Open".
    expect(screen.getAllByText("Acknowledged").length).toBeGreaterThanOrEqual(2)
    // "See why" link stays visible when findings are acknowledged (active_count > 0).
    expect(screen.getByRole("link", { name: "See why" })).toBeInTheDocument()
    // Scope selector includes target beyond the affected slice.
    const scopeTrigger = screen.getByRole("combobox", { name: "Applies to" })
    scopeTrigger.focus()
    await user.keyboard("{ArrowDown}")
    expect(await screen.findByRole("option", { name: "Only nginx:1.25 on web-02" })).toBeInTheDocument()
  })

  it("says when a reason is too long instead of cutting it", async () => {
    const fetchMock = vi.fn().mockImplementation(async () => new Response(JSON.stringify({ applied: 1, skipped: [] }), { status: 200 }))
    vi.stubGlobal("fetch", fetchMock)
    const user = userEvent.setup()
    renderWithProviders(<DecisionForm vulns={[makeDecisionVuln("CVE-2026-0001")]} />)
    const reason = screen.getByRole("textbox", { name: "Reason" })
    await user.click(reason)
    await user.paste("س".repeat(2001))
    expect(reason).toHaveValue("س".repeat(2001))
    expect(reason).toHaveAccessibleDescription(/2,001 characters/)
    await user.click(screen.getByRole("button", { name: "Save decision" }))
    expect(fetchMock).not.toHaveBeenCalled()
    expect(reason).toHaveFocus()

    await user.type(reason, "{Backspace}")
    expect(reason).toBeValid()
    await user.click(screen.getByRole("button", { name: "Save decision" }))
    await waitFor(() => expect(fetchMock).toHaveBeenCalled())
    expect(JSON.parse(fetchMock.mock.calls[0][1].body).note).toBe("س".repeat(2000))
  })

  it("disables Save decision when DecisionForm receives no vulnerabilities", async () => {
    const fetchMock = vi.fn()
    vi.stubGlobal("fetch", fetchMock)
    const qc = createTestQueryClient()
    renderWithProviders(<DecisionForm vulns={[]} suggest="acknowledged" />, { queryClient: qc })
    const btn = screen.getByRole("button", { name: "Save decision" })
    expect(btn).toBeDisabled()
    expect(fetchMock).not.toHaveBeenCalled()
  })
})
