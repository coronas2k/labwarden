import { useState } from "react"
import { useMutation, useQueryClient } from "@tanstack/react-query"
import { BrandSymbol } from "@/components/brand"
import { Button } from "@/components/ui/button"
import { Input } from "@/components/ui/input"
import { Label } from "@/components/ui/label"
import { api, ApiError, type Me } from "@/lib/api"
import { clearLoginResult, loginReturn, rememberPage } from "@/lib/login-result"
import { insecure } from "@/lib/model"

class SessionCookieError extends Error {}

const cookieDropped = insecure
  ? "Your browser did not save the session cookie over plain HTTP. Open LabWarden over HTTPS, or turn off LABWARDEN_COOKIE_SECURE on the server."
  : "Your browser did not save the session cookie. Check that cookies are allowed for this address and try again."

export function LoginPage({ me }: { me: Me }) {
  const qc = useQueryClient()
  const [password, setPassword] = useState("")
  const login = useMutation({
    mutationFn: async () => {
      clearLoginResult()
      await api.post("/auth/login", { password })
      const me = await api.get<Me>("/auth/me")
      if (!me.authenticated) {
        throw new SessionCookieError(cookieDropped)
      }
    },
    onSuccess: () => qc.resetQueries(),
    onError: () => {
      setPassword("")
      document.getElementById("pw")?.focus()
    },
  })
  const wrong = login.error instanceof ApiError && login.error.status === 401
  const errorText = login.error
    ? wrong
      ? "That password is not right."
      : login.error instanceof ApiError || login.error instanceof SessionCookieError
        ? login.error.message
        : "The server did not answer. Try again in a moment."
    : ""
  const returned = loginReturn()
  const returnedText = returned.ok ? cookieDropped : returned.error
  return (
    <main className="grid min-h-dvh place-items-center bg-muted p-6">
      <div className="w-full max-w-76">
        <BrandSymbol />
        <h1 className="mt-5 text-lg">Sign in to LabWarden</h1>
        {returnedText && <p role="alert" className="mt-3 text-critical">{returnedText}</p>}
        {me.password_login && (
          <form onSubmit={(e) => { e.preventDefault(); if (password) login.mutate() }}>
            <Label htmlFor="pw" className="mt-5 mb-1.5 font-normal text-foreground">Password</Label>
            <Input id="pw" type="password" autoComplete="current-password" autoFocus value={password} onChange={(e) => setPassword(e.target.value)} aria-invalid={Boolean(login.error)} aria-describedby="pw-error" className="h-9 bg-background" />
            <p id="pw-error" role="alert" className="mt-1.5 text-critical empty:hidden">{errorText}</p>
            <Button type="submit" size="lg" className="mt-3 w-full" disabled={!password || login.isPending}>{login.isPending ? "Signing in" : "Sign in"}</Button>
          </form>
        )}
        {me.oidc_url && (
          <Button asChild size="lg" variant={me.password_login ? "outline" : "default"} className={me.password_login ? "mt-3 w-full" : "mt-5 w-full"}>
            <a href={me.oidc_url} onClick={rememberPage}>Sign in with single sign-on</a>
          </Button>
        )}
        {insecure && <p className="mt-4 text-xs text-muted-foreground">This page is served without encryption. Others on this network could {me.password_login ? "read the password" : "take over your session"}.</p>}
      </div>
    </main>
  )
}
