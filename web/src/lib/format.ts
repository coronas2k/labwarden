export const num = (n: number) => n.toLocaleString("en-US")
export const plural = (n: number, one: string, many = `${one}s`) => `${num(n)} ${n === 1 ? one : many}`
export const pct = (x: number, digits = 0) => `${(x * 100).toFixed(digits)}%`
/** EPSS keeps a decimal where whole percents would all read the same. */
export const epss = (x: number) => (x > 0.999 ? ">99%" : x >= 0.1 ? pct(x) : x > 0 && x < 0.001 ? "<0.1%" : pct(x, 1))

const at = (t: string | number) => (typeof t === "number" ? t : Date.parse(t))
/** "" and missing dates read as never. */
export function ago(t: string | number | undefined): string {
  if (!t) return "never"
  const m = Math.round((Date.now() - at(t)) / 60_000)
  if (m < 1) return "just now"
  if (m < 60) return `${m} min ago`
  if (m < 60 * 36) return `${Math.round(m / 60)} h ago`
  const d = Math.round(m / 1440)
  return d < 60 ? `${d} days ago` : `${Math.round(d / 30)} months ago`
}
/** For narrow columns: 19m, 5h, 3d. */
export function agoShort(t: string | undefined): string {
  if (!t) return "never"
  const m = Math.max(0, Math.round((Date.now() - at(t)) / 60_000))
  return m < 60 ? `${m}m` : m < 60 * 48 ? `${Math.round(m / 60)}h` : `${Math.round(m / 1440)}d`
}
/** How long until a date; "" is never. */
export function until(t: string): string {
  if (!t) return "never"
  const h = Math.round((at(t) - Date.now()) / 3_600_000)
  return h < 0 ? "ended" : h < 48 ? `in ${plural(h, "hour")}` : `in ${plural(Math.round(h / 24), "day")}`
}
export const span = (sec: number) => (sec % 86_400 === 0 ? plural(sec / 86_400, "day") : sec % 3600 === 0 ? plural(sec / 3600, "hour") : plural(Math.round(sec / 60), "minute"))
export const date = (d: string | number, opts: Intl.DateTimeFormatOptions = { day: "numeric", month: "short", year: "numeric" }) => new Intl.DateTimeFormat("en-GB", opts).format(new Date(d))
export const time = (t: string | number) => date(t, { hour: "2-digit", minute: "2-digit" })
export const stamp = (t: string | number) => date(t, { day: "numeric", month: "short", hour: "2-digit", minute: "2-digit" })

/** For hovers: the full date and time with its zone. */
export const exact = (t: string | number) => date(t, { day: "numeric", month: "short", year: "numeric", hour: "2-digit", minute: "2-digit", second: "2-digit", timeZoneName: "short" })

/** The viewer's own calendar day as a date field holds it: yyyy-mm-dd. */
export const localDay = (t: string | number = Date.now()) => {
  const d = new Date(t)
  return `${String(d.getFullYear()).padStart(4, "0")}-${String(d.getMonth() + 1).padStart(2, "0")}-${String(d.getDate()).padStart(2, "0")}`
}
/** The last second of that day where the viewer is, as the API takes it. Counted
 * back from the next midnight: clock changes can skip or repeat 23:59:59. */
export const endOfDay = (day: string) => {
  const [y, m, d] = day.split("-").map(Number)
  return new Date(new Date(y, m - 1, d + 1).getTime() - 1000).toISOString().replace(".000Z", "Z")
}
export const daysFromNow = (n: number) => {
  const d = new Date()
  return localDay(new Date(d.getFullYear(), d.getMonth(), d.getDate() + n, 12).getTime())
}

const NOTE_MAX = 2000 // maxNote in server/internal/api/ingest.go

/** Why a note cannot be saved, or "". Counts characters like the server, so an emoji is one. */
export const noteTooLong = (text: string) => {
  const n = [...text.trim()].length
  return n > NOTE_MAX ? `This text has ${num(n)} characters. Shorten it to ${num(NOTE_MAX)} to save it.` : ""
}

export async function copy(text: string) {
  // The clipboard API needs HTTPS or localhost; dashboards are often opened over LAN HTTP.
  if (navigator.clipboard && window.isSecureContext) return navigator.clipboard.writeText(text)
  const t = document.createElement("textarea")
  t.value = text
  t.style.position = "fixed"
  t.style.opacity = "0"
  document.body.append(t)
  try {
    t.select()
    if (!document.execCommand("copy")) throw new Error("Copy refused by browser")
  } finally {
    t.remove()
  }
}
