import { describe, expect, it } from "vitest"
import { clears, compareVersions, isOsPackage, resolveUpgrade } from "@/lib/version"

describe("compareVersions", () => {
  it("orders Debian versions as dpkg does", () => {
    expect(compareVersions("1.0~beta1", "1.0", "deb")).toBeLessThan(0)
    expect(compareVersions("3.0.15-1~deb12u1", "3.0.15-1", "deb")).toBeLessThan(0)
    expect(compareVersions("3.0.15-1~deb12u1", "3.0.17-1~deb12u2", "deb")).toBeLessThan(0)
    expect(compareVersions("1:1.0-1", "99.0-1", "deb")).toBeGreaterThan(0)
    expect(compareVersions("2.36-9+deb12u10", "2.36-9+deb12u9", "deb")).toBeGreaterThan(0)
  })

  it("orders apk, semver, npm, Go and Python versions", () => {
    expect(compareVersions("1.36.1-r29", "1.36.1-r30", "apk")).toBeLessThan(0)
    expect(compareVersions("2.2.28", "5.2.19", "python")).toBeLessThan(0)
    expect(compareVersions("1.0.0-alpha.1", "1.0.0", "npm")).toBeLessThan(0)
    expect(compareVersions("1.0.0-beta10", "1.0.0-beta2", "npm")).toBeLessThan(0)
    expect(compareVersions("1.0.0-beta.2", "1.0.0-beta.10", "npm")).toBeLessThan(0)
    expect(compareVersions("v1.18.0", "v1.24.3", "go-module")).toBeLessThan(0)
    expect(compareVersions("1.2.3.post1", "1.2.3", "python")).toBeGreaterThan(0)
  })
})

describe("upgrade resolution", () => {
  it("checks whether a candidate version clears a multi-branch fix list", () => {
    expect(clears("5.2.19", "2.2.28, 3.2.25, 4.2.11", "python")).toBe(true)
    expect(clears("2.2.28", "2.2.28, 3.2.25, 4.2.11", "python")).toBe(true)
    expect(clears("2.2.20", "2.2.28, 3.2.25, 4.2.11", "python")).toBe(false)
    expect(clears("3.1.0", "2.2.28, 3.2.25, 4.2.11", "python")).toBe(false)
  })

  it("picks the smallest version that clears everything and offers same-major stay", () => {
    const up = resolveUpgrade("2.2.10", ["2.2.28, 3.2.25, 4.2.11", "4.2.17, 5.1.5, 5.2.19", "2.2.24, 3.2.18"], "python")
    expect(up).toEqual({ full: "4.2.17", stay: "2.2.28" })
    expect(resolveUpgrade("3.0.11-1~deb12u2", ["3.0.15-1~deb12u1", "3.0.17-1~deb12u2"], "deb")).toEqual({
      full: "3.0.17-1~deb12u2",
    })
  })

  it("never recommends downgrading to an older release branch", () => {
    expect(resolveUpgrade("4.2.1", ["2.2.28, 3.2.25, 4.2.11"], "python")).toEqual({ full: "4.2.11" })
    expect(resolveUpgrade("3.2.10", ["2.2.28, 3.2.25, 4.2.11", "4.2.17, 5.1.5"], "python")).toEqual({
      full: "4.2.17",
      stay: "3.2.25",
    })
  })

  it("identifies OS package types", () => {
    expect(isOsPackage("deb")).toBe(true)
    expect(isOsPackage("apk")).toBe(true)
    expect(isOsPackage("rpm")).toBe(true)
    expect(isOsPackage("npm")).toBe(false)
    expect(isOsPackage("python")).toBe(false)
  })
})
