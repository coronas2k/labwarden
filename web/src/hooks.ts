import { useEffect, useState, useSyncExternalStore } from "react"
import { useSearchParams } from "react-router"
import { keepPreviousData, queryOptions, useMutation, usePrefetchQuery, useQuery, useQueryClient } from "@tanstack/react-query"
import { toast } from "sonner"
import { api, type List } from "@/lib/api"

export function useMedia(query: string) {
  return useSyncExternalStore(
    (cb) => {
      const m = window.matchMedia(query)
      m.addEventListener("change", cb)
      return () => m.removeEventListener("change", cb)
    },
    () => window.matchMedia(query).matches,
  )
}

/** Filters live in the URL, so a view can be linked and Back works. */
export function useFilters(defaults: Record<string, string> = {}) {
  const [sp, setSp] = useSearchParams()
  const get = (k: string) => sp.get(k) ?? defaults[k] ?? ""
  const getAll = (k: string) => sp.getAll(k).filter(Boolean)
  /** Any change but a page change goes back to page one. */
  const set = (patch: Record<string, string>) =>
    setSp(
      (prev) => {
        const next = new URLSearchParams(prev)
        if (!("page" in patch)) next.delete("page")
        for (const [k, v] of Object.entries(patch)) {
          if (!v || v === defaults[k]) next.delete(k)
          else next.set(k, v)
        }
        return next
      },
      { replace: true },
    )
  const page = Math.max(1, Number(get("page")) || 1)
  /** Sort by a column; a second click turns the order round. */
  const sort = (key: string, first: "asc" | "desc" = "desc") => {
    const on = get("sort") === key
    const order = (get("order") || first) as "asc" | "desc"
    return { on, order, onClick: () => set({ sort: key, order: on ? (order === "desc" ? "asc" : "desc") : first }) }
  }
  const toggle = (key: string, value: string) =>
    setSp(
      (prev) => {
        const next = new URLSearchParams(prev)
        next.delete("page")
        const cur = new Set((next.get(key) ?? "").split(",").filter(Boolean))
        if (cur.has(value)) cur.delete(value)
        else cur.add(value)
        const joined = [...cur].join(",")
        if (!joined || joined === defaults[key]) next.delete(key)
        else next.set(key, joined)
        return next
      },
      { replace: true },
    )
  const toggleAll = (key: string, value: string) =>
    setSp(
      (prev) => {
        const next = new URLSearchParams(prev)
        next.delete("page")
        const cur = new Set(next.getAll(key).filter(Boolean))
        if (cur.has(value)) cur.delete(value)
        else cur.add(value)
        next.delete(key)
        for (const v of cur) next.append(key, v)
        return next
      },
      { replace: true },
    )
  const any = (keys: string[]) => keys.some((k) => sp.get(k))
  return { get, getAll, set, toggle, toggleAll, page, sort, any, clear: (keys: string[]) => set(Object.fromEntries(keys.map((k) => [k, ""]))) }
}
export type Filters = ReturnType<typeof useFilters>

/** The value once it has stopped changing. */
export function useSettled<T>(value: T, ms = 200): T {
  const [settled, setSettled] = useState(value)
  useEffect(() => {
    const t = setTimeout(() => setSettled(value), ms)
    return () => clearTimeout(t)
  }, [value, ms])
  return settled
}

/**
 * One page of a server-side list. A request goes out once typing pauses.
 * Call it before useHosts and the other hooks that suspend: the prefetch then
 * starts the request while the page still waits for them.
 */
export function usePaged<T>(path: string, params: Record<string, string | number | boolean | string[] | undefined>, opts: { live?: number | false | ((data: List<T> | undefined) => number | false) } = {}) {
  const deferred = useSettled(JSON.stringify(params))
  const live = opts.live
  const options = queryOptions({
    queryKey: ["page", path, deferred],
    queryFn: ({ signal }) => api.get<List<T>>(path, JSON.parse(deferred), signal),
    placeholderData: keepPreviousData,
    refetchInterval: typeof live === "function" ? (q) => live(q.state.data) : (live ?? 60_000),
  })
  usePrefetchQuery(options)
  return useQuery(options)
}

/** A write: says what happened, then refreshes everything on screen. */
export function useAction<V = void, R = unknown>(
  run: (v: V) => Promise<R>,
  done?: string | ((r: R, v: V) => string | undefined),
  failed = "That did not work",
  after?: (r: R, v: V) => void,
  invalidate?: readonly (readonly unknown[])[],
) {
  const qc = useQueryClient()
  return useMutation({
    mutationFn: run,
    onSuccess: async (r, v) => {
      const text = typeof done === "function" ? done(r, v) : done
      if (text) toast(text)
      after?.(r, v)
      if (invalidate) {
        await Promise.all(invalidate.map((queryKey) => qc.invalidateQueries({ queryKey })))
      } else {
        await qc.invalidateQueries()
      }
    },
    onError: (e) => toast.error(failed, { description: e.message }),
  })
}
