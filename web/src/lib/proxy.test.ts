import { describe, expect, it } from "vitest"
import config from "../../vite.config"

describe("dev proxy and CSP build invariants", () => {
  it("proxies /api, /install.sh, and /agent without rewriting the browser Host header", () => {
    const proxy = config.server?.proxy
    expect(proxy).toBeDefined()
    for (const path of ["/api", "/install.sh", "/agent"]) {
      const entry = proxy![path]
      expect(entry, `missing proxy rule for ${path}`).toBeDefined()
      const opts = typeof entry === "string" ? { target: entry } : entry
      expect(opts.changeOrigin).not.toBe(true)
    }
  })

  it("never inlines .woff2 or .woff font files as data: URLs (CSP)", () => {
    const inline = config.build?.assetsInlineLimit
    expect(typeof inline).toBe("function")
    if (typeof inline === "function") {
      expect(inline("inter.woff2", Buffer.alloc(100))).toBe(false)
      expect(inline("inter.woff", Buffer.alloc(100))).toBe(false)
    }
  })
})
