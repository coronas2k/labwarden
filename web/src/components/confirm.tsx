import type { ReactNode } from "react"
import { useNavigate } from "react-router"
import { AlertDialog, AlertDialogAction, AlertDialogCancel, AlertDialogContent, AlertDialogDescription, AlertDialogFooter, AlertDialogHeader, AlertDialogTitle, AlertDialogTrigger } from "@/components/ui/alert-dialog"
import { Button } from "@/components/ui/button"
import { useAction } from "@/hooks"

export function Confirm({ icon, label, title, body, run, done, danger, to, quiet, invalidate }: { icon?: ReactNode; label: string; title: string; body: string; run: () => Promise<unknown>; done: string; danger?: boolean; to?: string; quiet?: boolean; invalidate?: readonly (readonly unknown[])[] }) {
  const navigate = useNavigate()
  const act = useAction(run, done, `${label} did not work`, to ? () => navigate(to) : undefined, invalidate)
  return (
    <AlertDialog>
      <AlertDialogTrigger asChild><Button className={quiet ? "align-middle" : undefined} variant={quiet ? "ghost" : danger ? "destructive" : "outline"} size={quiet ? "sm" : "default"} disabled={act.isPending}>{icon} {label}</Button></AlertDialogTrigger>
      <AlertDialogContent>
        <AlertDialogHeader><AlertDialogTitle>{title}</AlertDialogTitle><AlertDialogDescription>{body}</AlertDialogDescription></AlertDialogHeader>
        <AlertDialogFooter><AlertDialogCancel>Cancel</AlertDialogCancel><AlertDialogAction variant={danger ? "destructive" : "default"} onClick={() => act.mutate()}>{label}</AlertDialogAction></AlertDialogFooter>
      </AlertDialogContent>
    </AlertDialog>
  )
}
