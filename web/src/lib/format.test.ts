import { describe, expect, it } from "vitest"
import { ago, agoShort, epss, num, pct, plural, span, until } from "@/lib/format"

describe("format helpers", () => {
  it("formats numbers, plurals, percents, and EPSS scores", () => {
    expect(num(12345)).toBe("12,345")
    expect(plural(1, "host")).toBe("1 host")
    expect(plural(3, "host")).toBe("3 hosts")
    expect(plural(2, "entry", "entries")).toBe("2 entries")
    expect(pct(0.25)).toBe("25%")
    expect(epss(0.9995)).toBe(">99%")
    expect(epss(0.25)).toBe("25%")
    expect(epss(0.0002)).toBe("<0.1%")
    expect(epss(0.042)).toBe("4.2%")
  })

  it("formats relative durations and spans", () => {
    expect(ago(undefined)).toBe("never")
    expect(ago(Date.now() - 10_000)).toBe("just now")
    expect(ago(Date.now() - 15 * 60_000)).toBe("15 min ago")
    expect(agoShort(undefined)).toBe("never")
    expect(agoShort(new Date(Date.now() - 3 * 3_600_000).toISOString())).toBe("3h")
    expect(until("")).toBe("never")
    expect(until(new Date(Date.now() - 3_600_000).toISOString())).toBe("ended")
    expect(until(new Date(Date.now() + 5 * 86_400_000).toISOString())).toBe("in 5 days")
    expect(span(86_400)).toBe("1 day")
    expect(span(21_600)).toBe("6 hours")
    expect(span(900)).toBe("15 minutes")
  })
})
