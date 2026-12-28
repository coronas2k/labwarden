import type { ReactNode } from "react"
import type { UseQueryResult } from "@tanstack/react-query"
import { Failed, Rows } from "@/components/parts"
import { cn } from "@/lib/utils"

// Building blocks shared by the sections of the Settings page.

/** Flat editorial section container — no floating card frame. */
export const Group = ({ children, className }: { children: ReactNode; className?: string }) => <div className={cn("overflow-x-auto [&_.tbl_:is(th,td):first-child]:pl-0 [&_.tbl_:is(th,td):last-child]:pr-0", className)}>{children}</div>
export const Title = ({ children, end, id }: { children: ReactNode; end?: ReactNode; id?: string }) => <div id={id} className="mt-9 mb-3 flex min-h-8 scroll-mt-4 items-center justify-between gap-4 first:mt-0"><h3>{children}</h3>{end}</div>
export const Definition = ({ rows }: { rows: [string, ReactNode][] }) => <Group><dl className="divide-y border-y">{rows.map(([k, v]) => <div key={k} className="grid gap-x-4 py-2.5 sm:grid-cols-[12rem_minmax(0,1fr)]"><dt className="text-muted-foreground">{k}</dt><dd className="min-w-0 [overflow-wrap:anywhere]">{v}</dd></div>)}</dl></Group>
export function Loaded<T>({ q, what, children }: { q: UseQueryResult<T>; what: string; children: (d: T) => ReactNode }) {
  return q.data ? children(q.data) : q.isPending ? <Rows rows={3} /> : <Failed what={what} error={q.error!} onRetry={() => void q.refetch()} />
}
export const Env = ({ children }: { children: string }) => <code className="rounded bg-muted px-1 py-0.5 font-mono text-xs">{children}</code>
