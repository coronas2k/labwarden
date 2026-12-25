import { describe, expect, it } from "vitest"
import { absolute, command, libraryLine, remark } from "@/lib/shell"

describe("shell command safety", () => {
  it("never puts a hostile name into a command", () => {
    expect(command(["openssl; rm -rf /"], "sudo apt-get install --only-upgrade openssl; rm -rf /")).toMatch(/^# Skipped/)
    expect(command(["$(whoami)"], "sudo apk upgrade $(whoami)")).toMatch(/^# Skipped/)
    expect(command(["openssl", "libssl3"], "sudo apt-get install --only-upgrade openssl libssl3")).toBe(
      "sudo apt-get install --only-upgrade openssl libssl3",
    )
    expect(remark("line1\nrm -rf /")).toBe("# line1 rm -rf /")
    expect(absolute("opt/app/package.json")).toBe("/opt/app/package.json")
    expect(absolute("/opt/app/package.json")).toBe("/opt/app/package.json")
  })

  it("installs a library only where safe and marks lock-file npm findings manual", () => {
    expect(libraryLine("python", "django", "5.2.19", "opt/app/requirements.txt")).toBe(
      "# In /opt/app/requirements.txt set django==5.2.19, then install it again.",
    )
    expect(libraryLine("python", "django", "5.2.19", "/opt/app/venv/lib/python3.12/site-packages/django/METADATA")).toBe(
      "/opt/app/venv/bin/python3 -m pip install django==5.2.19",
    )
    expect(libraryLine("npm", "lodash", "4.17.21", "/srv/web/package.json")).toBe(
      "(cd /srv/web && npm install lodash@4.17.21)",
    )
    expect(libraryLine("npm", "lodash", "4.17.21", "/srv/web/package-lock.json")).toMatch(/^# Update lodash/)
    expect(libraryLine("npm", "bad;pkg", "1.0.0", "/srv/web/package.json")).toMatch(/^# Skipped/)
    expect(libraryLine("python", "django", "5.2.19", "/opt/app/bad\npath/requirements.txt")).not.toContain("\n")
    expect(libraryLine("python", "django", "5.2.19", "/opt/app/bad\nvenv/lib/python3.12/site-packages/django/METADATA")).toMatch(/^# Update /)
  })
})
