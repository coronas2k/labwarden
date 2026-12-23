import { afterEach, describe, expect, it, vi } from "vitest"
import { screen, waitFor } from "@testing-library/react"
import userEvent from "@testing-library/user-event"
import { ClosedFindingDetail, DecisionForm, RemoveRule } from "@/components/finding"
import { build, type Vuln } from "@/lib/model"
import { createTestQueryClient, renderWithProviders } from "@/test/render"

function makeVuln(id: string): Vuln {
  return {
    adv: {
      id,
      label: id,
      title: "Sample issue",
      severity: "high",
      cvss: 7.5,
      epss: 0.2,
      risk: 70,
      kev: false,
      epssPct: 0.5,
      aliases: [],
    },
    findings: [],
    hosts: [],
    packages: ["openssl"],
    fixable: true,
    firstSeen: Date.parse("2026-01-01T00:00:00Z"),
    status: "open",
    open: 1,
  }
}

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
        vulns={[makeVuln("CVE-2026-0001")]}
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

  it("chunks bulk triage submissions into batches of at most 200 vulnerability IDs", async () => {
    const fetchMock = vi.fn().mockImplementation(async () => new Response(JSON.stringify({ applied: 1, skipped: [] }), { status: 200 }))
    vi.stubGlobal("fetch", fetchMock)
    const user = userEvent.setup()
    const onDone = vi.fn()
    const vulns = Array.from({ length: 250 }, (_, i) => makeVuln(`CVE-2026-${String(i).padStart(4, "0")}`))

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
              triage_rules: [],
            }),
            { status: 200 },
          )
        }
        if (url === "/api/v1/eol") return new Response(JSON.stringify({ targets: [] }), { status: 200 })
        return new Response(JSON.stringify({ items: [], total: 0, page: 1, size: 500 }), { status: 200 })
      }),
    )
    const qc = createTestQueryClient()
    qc.setQueryData(["model"], build([], [], [], [], new Map()))

    renderWithProviders(<ClosedFindingDetail id="CVE-2025-9999" />, { queryClient: qc })
    expect(await screen.findByText("Closed remote code execution flaw")).toBeInTheDocument()
    expect(screen.getByText("Not currently found on any host.")).toBeInTheDocument()
  })

  it("shows not-on-any-host fallback when a vulnerability ID returns 404", async () => {
    vi.stubGlobal("fetch", vi.fn().mockResolvedValue(new Response(JSON.stringify({ error: "not found" }), { status: 404 })))

    renderWithProviders(<ClosedFindingDetail id="CVE-1999-0000" />)
    expect(await screen.findByText("CVE-1999-0000 is not on any host.")).toBeInTheDocument()
  })
})
