import { create } from "zustand"
import type { TriageStatus } from "@/lib/api"

export const TRIAGE: Record<TriageStatus, { label: string; help: string }> = {
  open: { label: "Open", help: "Needs attention. Counted in every total." },
  acknowledged: { label: "Acknowledged", help: "Someone is on it. Still counted." },
  ignored: { label: "Accept risk", help: "Left as it is. Not counted, no alerts." },
  false_positive: { label: "False positive", help: "The match is wrong. Not counted." },
}

interface State {
  /** Ids of the fixes picked on Patch. */
  plan: string[]
  /** Fixes to keep within the installed major version. */
  stay: string[]
  addHostOpen: boolean
  commandOpen: boolean
  togglePlan: (id: string) => void
  setPlan: (ids: string[]) => void
  setStay: (id: string, stay: boolean) => void
  setAddHost: (open: boolean) => void
  setCommand: (open: boolean) => void
}
export const useStore = create<State>((set) => ({
  plan: [],
  stay: [],
  addHostOpen: false,
  commandOpen: false,
  togglePlan: (id) => set((s) => ({ plan: s.plan.includes(id) ? s.plan.filter((x) => x !== id) : [...s.plan, id] })),
  setPlan: (plan) => set({ plan }),
  setStay: (id, stay) => set((s) => ({ stay: stay ? [...s.stay.filter((x) => x !== id), id] : s.stay.filter((x) => x !== id) })),
  setAddHost: (addHostOpen) => set({ addHostOpen }),
  setCommand: (commandOpen) => set({ commandOpen }),
}))
