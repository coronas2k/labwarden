import assert from "node:assert/strict"
import test from "node:test"
import config from "../../vite.config.ts"

// With the Host rewritten, the server refuses every write from the console
// opened over plain HTTP on a LAN address ("cross-origin request refused").
test("the proxy passes the browser's Host header on", () => {
  for (const proxy of [config.server?.proxy, config.preview?.proxy]) {
    assert.ok(proxy, "proxy configured")
    for (const path of ["/api", "/install.sh", "/agent"]) assert.ok(proxy[path], `${path} proxied`)
    for (const rule of Object.values(proxy)) assert.equal(typeof rule === "object" && rule.changeOrigin, false)
  }
  // Any-host would let a rebound DNS name pass as same-origin.
  assert.notEqual(config.preview?.allowedHosts, true)
})
