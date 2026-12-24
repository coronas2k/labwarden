import { describe, expect, it } from "vitest"
import { movedTarget } from "@/lib/legacy"

describe("movedTarget", () => {
  it("redirects /vulnerabilities?view=packages to Patch while preserving q, group, kev -> exploited, and sheet", () => {
    expect(movedTarget("/findings", "?view=packages")).toBe("/")
    expect(movedTarget("/findings", "?view=packages&q=openssl&group=prod&kev=true&sheet=add-host")).toBe(
      "/?q=openssl&group=prod&exploited=1&sheet=add-host",
    )
    expect(movedTarget("/findings", "?view=packages&fix=all&group=lab")).toBe("/?group=lab")
  })

  it("keeps /vulnerabilities?view=packages on Findings when filters exceed what Patch supports", () => {
    expect(movedTarget("/findings", "?view=packages&severity=Critical&group=prod")).toBe("/findings?severity=critical&group=prod")
    expect(movedTarget("/findings", "?view=packages&group=prod&group=lab")).toBe("/findings?group=prod&group=lab")
    expect(movedTarget("/findings", "?view=packages&status=ignored&pkg_type=deb")).toBe("/findings?status=ignored&pkg_type=deb")
  })

  it("translates other legacy routes and parameters", () => {
    expect(movedTarget("/findings", "?view=findings&fix=fixed&page=2")).toBe("/findings?view=places&fix=fixed")
    expect(movedTarget("/findings", "?view=triaged")).toBe("/findings?view=exceptions")
    expect(movedTarget("/packages", "?pkg_type=deb&sort=name")).toBe("/packages?type=deb")
    expect(movedTarget("/findings/:id", "", "CVE-2026-0001")).toBe("/findings/CVE-2026-0001")
  })
})
