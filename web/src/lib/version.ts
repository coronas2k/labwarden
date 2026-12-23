// Which version to upgrade to, given what each finding says it is fixed in.
// Grype reports one fix per finding, so a package with 50 findings can name
// 29 versions; only one of them is worth showing.

const OS_TYPES = new Set(["deb", "apk", "rpm", "alpm"])
export const isOsPackage = (type: string) => OS_TYPES.has(type)

function normal(v: string, type: string) {
  let s = v.trim().replace(/^(?:v|go)(?=\d)/, "")
  if (!isOsPackage(type)) {
    s = s.replace(/\+.*$/, "") // build metadata does not order
    // 1.0.0-rc.1 and 4.2rc1 come before their release: "~" sorts first.
    s = s.replace("-", "~").replace(/(\d)\.?(a|b|rc|dev)(\d)/, "$1~$2$3")
  }
  return s
}

const rank = (c: string | undefined) => (c === undefined || /\d/.test(c) ? 0 : c === "~" ? -1 : /[A-Za-z]/.test(c) ? c.charCodeAt(0) : c.charCodeAt(0) + 256)

// The dpkg ordering: runs of digits as numbers, the rest by rank.
function part(a: string, b: string) {
  let i = 0
  let j = 0
  while (i < a.length || j < b.length) {
    while ((i < a.length && !/\d/.test(a[i])) || (j < b.length && !/\d/.test(b[j]))) {
      const d = rank(a[i]) - rank(b[j])
      if (d) return d
      i++
      j++
    }
    const x = /^\d*/.exec(a.slice(i))![0]
    const y = /^\d*/.exec(b.slice(j))![0]
    const m = x.replace(/^0+/, "")
    const n = y.replace(/^0+/, "")
    if (m.length !== n.length) return m.length - n.length
    if (m !== n) return m < n ? -1 : 1
    i += x.length
    j += y.length
  }
  return 0
}

const SEMVER = /^v?(\d+)\.(\d+)\.(\d+)(?:-([0-9A-Za-z.-]+))?(?:\+.*)?$/

function compareSemver(a: string, b: string): number | null {
  const ma = SEMVER.exec(a.trim())
  const mb = SEMVER.exec(b.trim())
  if (!ma || !mb) return null
  for (let i = 1; i <= 3; i++) {
    const d = Number(ma[i]) - Number(mb[i])
    if (d) return d
  }
  const pa = ma[4]
  const pb = mb[4]
  if (!pa && !pb) return 0
  if (!pa) return 1
  if (!pb) return -1
  const ia = pa.split(".")
  const ib = pb.split(".")
  for (let i = 0; i < Math.max(ia.length, ib.length); i++) {
    if (i >= ia.length) return -1
    if (i >= ib.length) return 1
    const xa = ia[i]
    const xb = ib[i]
    if (xa === xb) continue
    const na = /^\d+$/.test(xa)
    const nb = /^\d+$/.test(xb)
    if (na && nb) return Number(xa) - Number(xb)
    if (na !== nb) return na ? -1 : 1
    return xa < xb ? -1 : 1
  }
  return 0
}

export function compareVersions(a: string, b: string, type: string): number {
  if (type === "npm") {
    const sv = compareSemver(a, b)
    if (sv !== null) return sv
  }
  const split = (v: string) => {
    const [, epoch = "0", rest] = /^(?:(\d+):)?(.*)$/s.exec(normal(v, type))!
    const cut = isOsPackage(type) ? rest.lastIndexOf("-") : -1
    return [epoch, cut < 0 ? rest : rest.slice(0, cut), cut < 0 ? "" : rest.slice(cut + 1)]
  }
  const x = split(a)
  const y = split(b)
  return part(x[0], y[0]) || part(x[1], y[1]) || part(x[2], y[2])
}

const series = (v: string, type: string, depth: number) => normal(v, type).replace(/^\d+:/, "").split(/[.~+-]/).slice(0, depth).join(".")
const major = (v: string, type: string) => series(v, type, 1)

/** "4.2.24, 5.1.12" names one fix per release line. */
export const alternatives = (fixVersions: string) => fixVersions.split(",").map((s) => s.trim()).filter(Boolean)

export function clears(version: string, fixVersions: string, type: string): boolean {
  const alts = alternatives(fixVersions)
  if (!alts.length) return false
  if (alts.length > 1) {
    const same = alts.filter((a) => series(a, type, 2) === series(version, type, 2))
    if (same.length) return same.some((a) => compareVersions(version, a, type) >= 0)
    return alts.every((a) => compareVersions(version, a, type) >= 0)
  }
  return compareVersions(version, alts[0], type) >= 0
}

export interface Upgrade {
  /** The smallest version that clears the most. */
  full: string
  /** The best version within the installed major, when `full` leaves it. */
  stay?: string
}

export function resolveUpgrade(installed: string, fixes: string[], type: string): Upgrade | null {
  const candidates = [...new Set(fixes.flatMap(alternatives))]
    .filter((c) => !installed || compareVersions(c, installed, type) > 0)
    .sort((a, b) => compareVersions(a, b, type))
  const best = (from: string[]) => {
    let top: { v: string; n: number } | undefined
    for (const v of from) {
      const n = fixes.filter((f) => clears(v, f, type)).length
      if (n > (top?.n ?? 0)) top = { v, n }
    }
    return top
  }
  const full = best(candidates)
  if (!full) return null
  if (isOsPackage(type) || major(full.v, type) === major(installed, type)) return { full: full.v }
  const stay = best(candidates.filter((c) => major(c, type) === major(installed, type)))
  return { full: full.v, stay: stay?.v }
}
