import { Link } from "react-router"
import { Facts } from "@/components/parts"
import { Popover, PopoverContent, PopoverTrigger } from "@/components/ui/popover"
import { cn } from "@/lib/utils"
import { useSystem } from "@/lib/model"
import type { SystemInfo } from "@/lib/api"
import { ago, plural, until } from "@/lib/format"

type Level = "ok" | "busy" | "warn" | "error"
const DOT: Record<Level, string> = { ok: "bg-cleared", busy: "bg-foreground animate-pulse", warn: "bg-foreground", error: "bg-critical ring-3 ring-critical-1" }

export function readScanner(s: SystemInfo): { level: Level; text: string } {
  const pending = s.queue.queued + s.queue.running
  if (!s.scanner.available) return { level: "error", text: "Scanner missing" }
  if (s.scanner.db_error) return { level: "error", text: "Database update failed" }
  if (!s.scanner.db_built) return { level: "warn", text: "No database yet" }
  if (pending) return { level: "busy", text: `Matching, ${pending} waiting` }
  if (s.queue.failed_24h) return { level: "warn", text: `${plural(s.queue.failed_24h, "job")} failed today` }
  return { level: "ok", text: "Scanner ready" }
}

/** Is the scanner healthy, and how old is what it knows. */
export function ScannerStatus() {
  const q = useSystem()
  if (!q.data && !q.error) return null
  // A failed refresh means the numbers on screen are getting old: say so.
  const { level, text } = q.error ? { level: "error" as const, text: "Server not answering" } : readScanner(q.data!)
  const s = q.data
  return (
    <Popover>
      <PopoverTrigger asChild>
        <button
          type="button"
          aria-label={text}
          title={text}
          className={cn(
            "inline-flex h-8 shrink-0 items-center gap-2 rounded px-2 text-xs font-medium text-muted-foreground transition-colors duration-150 outline-none hover:bg-hover hover:text-foreground aria-expanded:bg-hover aria-expanded:text-foreground focus-visible:ring-2 focus-visible:ring-ring/50 max-xl:w-8 max-xl:justify-center max-xl:px-0",
            level === "error" && "bg-critical-1/60 text-critical hover:bg-critical-1 hover:text-critical-deep",
          )}
        >
          <span className={cn("size-2 shrink-0 rounded-full", DOT[level])} aria-hidden="true" />
          <span role="status" className="whitespace-nowrap max-xl:sr-only">{text}</span>
        </button>
      </PopoverTrigger>
      <PopoverContent align="end" className="w-80 gap-0 p-0">
        <div className="px-4 pt-3.5 pb-4">
          <p className="font-semibold">{text}</p>
          {q.error && <p className="mt-1 text-muted-foreground">What you see is from {ago(q.dataUpdatedAt)}. It refreshes by itself once the server answers.</p>}
          {s?.scanner.db_error && <p className="mt-1 max-h-28 overflow-y-auto text-muted-foreground [overflow-wrap:anywhere]">{s.scanner.db_error}</p>}
          {s && <Facts className="mt-3" rows={[
            ["Database", s.scanner.db_built ? `Built ${ago(s.scanner.db_built)}` : "Not downloaded yet"],
            ["Next update", until(s.queue.next_db_update)],
            ["Queue", s.queue.queued + s.queue.running ? `${s.queue.running} running, ${s.queue.queued} waiting` : "Empty"],
            ["Failed", s.queue.failed_24h ? `${s.queue.failed_24h} in 24 hours` : "None in 24 hours"],
          ]} />}
        </div>
        <div className="border-t px-4 py-2.5"><Link to="/settings/system" className="link">Scanner settings</Link></div>
      </PopoverContent>
    </Popover>
  )
}
