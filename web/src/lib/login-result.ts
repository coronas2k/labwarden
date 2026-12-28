// A login at the identity provider ends at /?login=<result>. This module reads
// the result when it loads, before the router looks at the address, takes it out
// of the address again and goes back to the page the login started from.
const RETURN_KEY = "labwarden-login-return"

const MESSAGES: Record<string, string> = {
  refused: "Your account may not open LabWarden. Ask whoever runs it to add you.",
  denied: "The identity provider did not let you sign in.",
  expired: "That sign-in took too long or was already used. Try again.",
  unavailable: "The identity provider did not answer. Try again in a moment.",
  busy: "Too many sign-ins from your address. Wait a minute and try again.",
  failed: "The sign-in did not finish. The LabWarden log says why.",
}

function read(): string | null {
  const result = new URLSearchParams(window.location.search).get("login")
  if (result === null) return null
  let to = "/"
  try {
    const saved = sessionStorage.getItem(RETURN_KEY)
    sessionStorage.removeItem(RETURN_KEY)
    if (saved && /^\/(?![/\\])/.test(saved)) to = saved
  } catch {
    // No session storage: start at the front page.
  }
  window.history.replaceState(null, "", to)
  return result
}

let result = read()

export const clearLoginResult = () => { result = null }

// "ok" on the sign-in page means that the browser did not keep the session.
export const loginReturn = () => ({ ok: result === "ok", error: result === null || result === "ok" ? "" : (Object.hasOwn(MESSAGES, result) ? MESSAGES[result] : MESSAGES.failed) })

export function rememberPage() {
  try {
    sessionStorage.setItem(RETURN_KEY, window.location.pathname + window.location.search + window.location.hash)
  } catch {
    // Without session storage the login returns to the front page.
  }
}
