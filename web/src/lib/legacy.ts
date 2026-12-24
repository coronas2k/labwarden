const VIEW: Record<string, string> = { findings: "places", triaged: "exceptions", packages: "", vulns: "" }
const PATCH_KEYS = new Set(["q", "group", "kev", "sheet"])

/** Translates legacy dashboard URLs to their current routes while preserving supported filters. */
export function movedTarget(to: string, search: string, id?: string): string {
  const n = new URLSearchParams(search)
  for (const k of ["size", "sort", "order", "page"]) n.delete(k)
  if (n.get("fix") === "all") n.delete("fix")
  const view = n.get("view")
  if (to === "/findings" && view === "packages") {
    n.delete("view")
    const keys = [...new Set(n.keys())]
    if (keys.every((k) => PATCH_KEYS.has(k)) && n.getAll("group").length <= 1) {
      const p = new URLSearchParams()
      const q = n.get("q")
      const group = n.get("group")
      const kev = n.get("kev")
      const sheet = n.get("sheet")
      if (q) p.set("q", q)
      if (group) p.set("group", group)
      if (kev === "true" || kev === "1") p.set("exploited", "1")
      if (sheet) p.set("sheet", sheet)
      return p.size ? `/?${p}` : "/"
    }
  } else if (view !== null && view in VIEW) {
    if (VIEW[view]) n.set("view", VIEW[view])
    else n.delete("view")
  }
  if (n.has("severity")) n.set("severity", n.get("severity")!.toLowerCase())
  if (to === "/packages" && n.has("pkg_type")) {
    n.set("type", n.get("pkg_type")!)
    n.delete("pkg_type")
  }
  return `${to.replace(":id", encodeURIComponent(id ?? ""))}${n.size ? `?${n}` : ""}`
}
