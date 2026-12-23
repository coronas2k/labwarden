import { afterEach, describe, expect, it, vi } from "vitest"
import { screen, waitFor } from "@testing-library/react"
import userEvent from "@testing-library/user-event"
import { DecisionForm, RemoveRule } from "@/components/finding"
import type { Vuln } from "@/lib/model"
import { renderWithProviders } from "@/test/render"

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

  it("deletes a triage rule cleanly when already expired", async () => {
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
    await waitFor(() => expect(fetchMock).toHaveBeenCalledWith("/api/v1/triage/9", expect.objectContaining({ method: "DELETE" })))
  })
})
