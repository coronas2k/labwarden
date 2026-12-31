import { afterEach, beforeEach, describe, expect, it, vi } from "vitest"
import { ago, agoShort, daysFromNow, endOfDay, epss, localDay, num, pct, plural, span, until } from "@/lib/format"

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

// Where the clocks change around midnight, 23:00 to 24:00 is skipped or repeated.
describe.each([
  ["America/Nuuk", "2027-03-27", "2027-03-28T00:59:59Z", "skipped"],
  ["Africa/Cairo", "2027-10-28", "2027-10-28T21:59:59Z", "repeated"],
  ["Asia/Beirut", "2027-10-30", "2027-10-30T21:59:59Z", "repeated"],
  ["Asia/Riyadh", "2027-03-27", "2027-03-27T20:59:59Z", "as always"],
])("the last hour of the day in %s on %s", (zone, day, end) => {
  const before = process.env.TZ
  beforeEach(() => {
    process.env.TZ = zone
  })
  afterEach(() => {
    vi.useRealTimers()
    if (before === undefined) delete process.env.TZ
    else process.env.TZ = before
  })

  it("ends with the day", () => {
    expect(endOfDay(day)).toBe(end)
    expect(localDay(end)).toBe(day)
  })

  it("is a week after the same hour a week before", () => {
    const [y, m, d] = day.split("-").map(Number)
    vi.useFakeTimers({ now: new Date(y, m - 1, d - 7, 23, 30) })
    expect(daysFromNow(7)).toBe(day)
  })
})
