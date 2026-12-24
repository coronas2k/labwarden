// Run by scripts/screenshots.sh inside the Playwright container, in the network
// namespace of the review dashboard. CommonJS so NODE_PATH finds playwright.
const { chromium } = require("playwright")

const BASE = "http://127.0.0.1:8080"
const WIDTHS = (process.env.WIDTHS || "1600,1024,390").split(",").map(Number)
const HEIGHT = 1000
const SCHEMES = (process.env.SCHEMES || "light,dark").split(",")

async function json(path) {
  const r = await fetch(BASE + path)
  if (!r.ok) throw new Error(`${path}: ${r.status}`)
  return r.json()
}

async function ready() {
  for (let i = 0; i < 60; i++) {
    try {
      await json("/api/v1/auth/me")
      return
    } catch {
      await new Promise((r) => setTimeout(r, 500))
    }
  }
  throw new Error("dashboard did not start")
}

async function main() {
  await ready()
  const hosts = (await json("/api/v1/hosts?size=25")).items || []
  const host = hosts[0]
  const dockerHost = hosts.find((h) => h.kind === "docker") || host
  const vuln = (await json("/api/v1/vulnerabilities?size=1")).items?.[0]
  const scan = (await json("/api/v1/scans?size=1")).items?.[0]

  let routes = [
    ["patch", "/"],
    ["patch-wait", "/?view=wait"],
    ["findings", "/findings"],
    ["findings-places", "/findings?view=places"],
    ["findings-hosts", "/findings?view=hosts"],
    ["findings-locations", "/findings?view=locations"],
    ["exceptions", "/findings?view=exceptions"],
    ["hosts", "/hosts"],
    ["images", "/images"],
    ["packages", "/packages"],
    ["activity", "/activity"],
    ["scans", "/activity/scans"],
    ["logs", "/activity/logs"],
    ["settings", "/settings"],
    ["add-host", "/hosts?sheet=add-host"],
    ["add-image", "/settings/registry?sheet=add-image"],
  ]
  if (host) routes.push(["host", `/hosts/${host.id}`], ["host-scans", `/hosts/${host.id}?tab=scans`])
  if (dockerHost) routes.push(["host-images", `/hosts/${dockerHost.id}?tab=images`])
  if (vuln) routes.push(["finding", `/findings/${encodeURIComponent(vuln.id)}`])
  if (scan) routes.push(["scan-diff", `/activity/scans?sheet=diff&scan=${scan.id}`])
  const only = (process.env.ROUTES || "").split(",").filter(Boolean)
  if (only.length) routes = routes.filter(([name]) => only.includes(name))

  const errors = []
  const browser = await chromium.launch()
  for (const scheme of SCHEMES) {
    for (const width of WIDTHS) {
      const ctx = await browser.newContext({ viewport: { width, height: HEIGHT }, colorScheme: scheme })
      const page = await ctx.newPage()
      await page.addInitScript((s) => localStorage.setItem("theme", s), scheme)
      page.on("pageerror", (e) => {
        console.error(`page error (${scheme} ${width}px): ${e.message}`)
        errors.push(`pageerror: ${e.message}`)
      })
      page.on("console", (msg) => {
        if (msg.type() === "error" && /Content Security Policy|CSP/i.test(msg.text())) {
          console.error(`CSP error (${scheme} ${width}px): ${msg.text()}`)
          errors.push(`csp: ${msg.text()}`)
        }
      })
      for (const [name, path] of routes) {
        await page.goto(BASE + path, { waitUntil: "networkidle" })
        // Data has arrived once no skeleton is left; then let animations settle.
        await page
          .waitForFunction(() => !document.querySelector('[data-slot="skeleton"]'), null, { timeout: 15000 })
          .catch(() => console.error(`${name}: still loading after 15 s`))
        await page.waitForTimeout(700)
        // Grow the viewport if the main scroll container overflows vertically.
        const hidden = await page.evaluate(() => {
          const m = document.querySelector("main")
          return m ? m.scrollHeight - m.clientHeight : 0
        })
        if (hidden > 0) {
          await page.setViewportSize({ width, height: HEIGHT + hidden })
          await page.waitForTimeout(250)
        }
        await page.screenshot({ path: `/out/${name}-${scheme}-${width}.png`, fullPage: true })
        if (hidden > 0) await page.setViewportSize({ width, height: HEIGHT })
      }
      await ctx.close()
      console.log(`${scheme} ${width}px: ${routes.length} pages`)
    }
  }
  await browser.close()
  if (errors.length) {
    console.error(`Failed with ${errors.length} runtime/CSP error(s)`)
    process.exit(1)
  }
}

main().catch((e) => {
  console.error(e)
  process.exit(1)
})
