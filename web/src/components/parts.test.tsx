import { afterEach, describe, expect, it, vi } from "vitest"
import { screen, waitFor } from "@testing-library/react"
import userEvent from "@testing-library/user-event"
import { Paged, Search, Segments, SevBars } from "@/components/parts"
import { fold, ScanSheet } from "@/components/records"
import { renderWithProviders } from "@/test/render"
import type { EventRow } from "@/lib/api"

describe("Segments, Paged, fold, and ScanSheet", () => {
  afterEach(() => {
    vi.unstubAllGlobals()
  })

  it("supports arrow-key roving focus navigation in Segments", async () => {
    const onChange = vi.fn()
    const user = userEvent.setup()
    renderWithProviders(
      <Segments
        label="Mode"
        value="a"
        onChange={onChange}
        options={[
          ["a", "Alpha"],
          ["b", "Beta"],
          ["c", "Gamma"],
        ]}
      />,
    )

    const alpha = screen.getByRole("tab", { name: "Alpha" })
    alpha.focus()
    await user.keyboard("{ArrowRight}")
    expect(onChange).toHaveBeenCalledWith("b")

    await user.keyboard("{End}")
    expect(onChange).toHaveBeenCalledWith("c")
  })

  it("steps back to the last valid page when current page is out of range", async () => {
    const onPage = vi.fn()
    renderWithProviders(
      <Paged
        query={{ isPending: false, isError: false, error: null, data: { items: [], total: 10, page: 2, size: 10 }, refetch: vi.fn() } as never}
        page={2}
        size={10}
        onPage={onPage}
        empty={<p>Nothing here</p>}
      >
        {() => <p>Rows</p>}
      </Paged>,
    )

    await waitFor(() => expect(onPage).toHaveBeenCalledWith(1))
  })

  it("folds consecutive identical events only when source matches", () => {
    const base: EventRow = {
      id: 1,
      ts: "2026-01-01T10:00:00Z",
      level: "warn",
      source: "agent",
      host: "web-01",
      run_id: "",
      message: "retrying upload",
    }
    const folded = fold([
      base,
      { ...base, id: 2, ts: "2026-01-01T09:55:00Z", source: "agent" },
      { ...base, id: 3, ts: "2026-01-01T09:50:00Z", source: "ingest" },
    ])
    expect(folded).toHaveLength(2)
    expect(folded[0].times).toBe(2)
    expect(folded[0].source).toBe("agent")
    expect(folded[1].times).toBe(1)
    expect(folded[1].source).toBe("ingest")
  })

  it("opens ScanSheet from scanId alone and displays backend first-scan reason", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn().mockResolvedValue(
        new Response(
          JSON.stringify({
            scan: {
              id: 7,
              target_id: 10,
              host_id: 1,
              host_name: "web-01",
              target_name: "/",
              target_type: "host",
              scanned_at: "2026-01-02T00:00:00Z",
              received_at: "2026-01-02T00:00:05Z",
              grype_version: "0.90.0",
              critical: 0,
              high: 1,
              medium: 0,
              low: 0,
              negligible: 0,
              unknown: 0,
              total: 1,
              new: 1,
              fixed: 0,
            },
            previous_scan_id: 0,
            available: false,
            reason: "First scan of this target",
            new: [],
            fixed: [],
          }),
          { status: 200 },
        ),
      ),
    )

    renderWithProviders(<ScanSheet scanId={7} onClose={vi.fn()} />)
    expect((await screen.findAllByText("First scan of this target")).length).toBeGreaterThanOrEqual(1)
  })

  it("preserves fast keystrokes in Search when parent prop lags behind and syncs external clears", async () => {
    const onChange = vi.fn()
    const user = userEvent.setup()
    const { rerender } = renderWithProviders(<Search value="" onChange={onChange} label="Find" />)

    const input = screen.getByLabelText("Find")
    await user.type(input, "django")
    expect(input).toHaveValue("django")
    expect(onChange).toHaveBeenLastCalledWith("django")

    // Delayed & repeated intermediate props from concurrent transitions must not clobber the newer draft
    rerender(<Search value="dj" onChange={onChange} label="Find" />)
    expect(input).toHaveValue("django")
    rerender(<Search value="d" onChange={onChange} label="Find" />)
    expect(input).toHaveValue("django")
    rerender(<Search value="djan" onChange={onChange} label="Find" />)
    expect(input).toHaveValue("django")

    // Once caught up, an external reset (like "Clear all filters") clears the input
    rerender(<Search value="django" onChange={onChange} label="Find" />)
    rerender(<Search value="" onChange={onChange} label="Find" />)
    expect(input).toHaveValue("")
  })

  it("reserves Signal orange exclusively for brand light and KEV, never High severity SevBars", () => {
    const { container } = renderWithProviders(
      <>
        <SevBars s="critical" />
        <SevBars s="high" />
        <SevBars s="medium" />
        <SevBars s="low" />
      </>,
    )
    expect(container.querySelector(".fill-signal")).toBeNull()
    expect(container.querySelectorAll(".fill-critical").length).toBe(4)
  })
})
