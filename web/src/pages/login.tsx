import { useState } from "react"
import { useMutation, useQueryClient } from "@tanstack/react-query"
import { BrandSymbol } from "@/components/brand"
import { Button } from "@/components/ui/button"
import { Input } from "@/components/ui/input"
import { Label } from "@/components/ui/label"
import { api, ApiError } from "@/lib/api"

export const insecure = window.location.protocol === "http:" && !["localhost", "127.0.0.1", "[::1]"].includes(window.location.hostname)

export function LoginPage() {
  const qc = useQueryClient()
  const [password, setPassword] = useState("")
  const login = useMutation({
    mutationFn: () => api.post("/auth/login", { password }),
    onSuccess: () => qc.resetQueries(),
    onError: () => {
      setPassword("")
      document.getElementById("pw")?.focus()
    },
  })
  const wrong = login.error instanceof ApiError && login.error.status === 401
  return (
    <main className="grid min-h-dvh place-items-center p-6">
      <form className="w-full max-w-88 animate-in rounded-2xl bg-card p-8 shadow-float duration-300 fade-in slide-in-from-bottom-2" onSubmit={(e) => { e.preventDefault(); if (password) login.mutate() }}>
        <BrandSymbol />
        <h1 className="mt-6 text-xl">Sign in to LabWarden</h1>
        <Label htmlFor="pw" className="mt-6 mb-1.5">Password</Label>
        <Input id="pw" type="password" autoComplete="current-password" autoFocus value={password} onChange={(e) => setPassword(e.target.value)} aria-invalid={Boolean(login.error)} aria-describedby="pw-error" className="h-9" />
        <p id="pw-error" role="alert" className="mt-1.5 text-critical empty:hidden">{login.error ? (wrong ? "That password is not right." : login.error instanceof ApiError ? login.error.message : "The server did not answer. Try again in a moment.") : ""}</p>
        <Button type="submit" size="lg" className="mt-3 w-full" disabled={!password || login.isPending}>{login.isPending ? "Signing in" : "Sign in"}</Button>
        {insecure && <p className="mt-4 text-xs text-muted-foreground">This page is served without encryption. Others on this network could read the password.</p>}
      </form>
    </main>
  )
}
