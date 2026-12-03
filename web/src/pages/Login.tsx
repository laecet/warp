import { useEffect, useState, type FormEvent } from "react"
import { Button } from "@/components/ui/button"
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card"
import { Input } from "@/components/ui/input"
import { Label } from "@/components/ui/label"
import { Alert, AlertDescription } from "@/components/ui/alert"
import { useSearchParams } from "react-router-dom"
import { api, ApiError, assertPasskey, base64url, type Me, type MfaChallenge } from "@/lib/api"

export default function Login({ onLogin }: { onLogin: (me: Me) => void }) {
  const [username, setUsername] = useState("")
  const [password, setPassword] = useState("")
  const [code, setCode] = useState("")
  const [mfa, setMfa] = useState<MfaChallenge | null>(null)
  const [error, setError] = useState<string | null>(null)
  const [busy, setBusy] = useState(false)
  // `wsh login --web-login` sends the page here with its key and a localhost
  // listener; the certificates go there instead of into a session.
  const [params] = useSearchParams()
  const cli = params.get("cli")
  const cliLoopback = cli !== null && /^http:\/\/(127\.0\.0\.1|localhost):\d+\//.test(cli)
  // Opening an app while signed out lands here; the sign-in goes back to it.
  const rawNext = params.get("next")
  const next = rawNext !== null && rawNext.startsWith("/-/warp/start?") ? rawNext : null
  const [providers, setProviders] = useState<{ name: string; display: string }[]>([])
  useEffect(() => {
    api.sso().then(setProviders, () => setProviders([]))
  }, [])

  useEffect(() => {
    const preset = params.get("user")
    if (preset) setUsername(preset)
  }, [params])

  async function attempt(mfa_code?: string, webauthn?: unknown, passwordless = false) {
    const secret = passwordless ? "" : password
    if (cli) {
      if (!cliLoopback) throw new Error("The CLI redirect must be a loopback URL")
      const certs = await api.loginCli({
        username,
        password: secret,
        mfa_code,
        webauthn,
        public_key: params.get("public_key") ?? "",
        ttl_secs: Number(params.get("ttl")) || undefined,
      })
      location.href = `${cli}${cli.includes("?") ? "&" : "?"}response=${base64url(JSON.stringify(certs))}`
      return
    }
    const me = await api.login(username, secret, mfa_code, webauthn)
    if (next) {
      location.href = next
      return
    }
    onLogin(me)
  }

  // A passkey with user verification is both factors; no password is asked.
  async function signInWithPasskey() {
    if (!username) {
      setError("Enter your username first.")
      return
    }
    setBusy(true)
    setError(null)
    try {
      const options = await api.passwordlessChallenge(username)
      const assertion = await assertPasskey(options)
      await attempt(undefined, assertion, true)
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err))
    } finally {
      setBusy(false)
    }
  }

  async function submit(e: FormEvent) {
    e.preventDefault()
    setBusy(true)
    setError(null)
    try {
      await attempt(mfa?.totp && code ? code : undefined)
    } catch (err) {
      if (err instanceof ApiError && err.mfaRequired) {
        const challenge = err.challenge ?? { totp: true }
        setMfa(challenge)
        setError(mfa ? "Code rejected; try the next one." : null)
        if (challenge.webauthn && !code) void signWithPasskey(challenge)
      } else {
        setError(err instanceof Error ? err.message : String(err))
      }
    } finally {
      setBusy(false)
    }
  }

  async function signWithPasskey(challenge: MfaChallenge) {
    if (!challenge.webauthn) return
    setBusy(true)
    try {
      const assertion = await assertPasskey(challenge.webauthn)
      await attempt(undefined, assertion)
    } catch (err) {
      if (err instanceof ApiError && err.mfaRequired) setMfa(err.challenge ?? challenge)
      setError(err instanceof Error ? err.message : String(err))
    } finally {
      setBusy(false)
    }
  }

  return (
    <div className="flex min-h-svh items-center justify-center bg-muted/30 p-4">
      <Card className="w-full max-w-sm">
        <CardHeader>
          <CardTitle className="text-xl">Sign in to Warp</CardTitle>
          <CardDescription>
            {cli ? (
              "Signing in for wsh on this machine."
            ) : (
              <>
                Use the password set with <code>wctl users set-password</code>.
              </>
            )}
          </CardDescription>
        </CardHeader>
        <CardContent>
          <form className="space-y-4" onSubmit={submit}>
            <div className="space-y-2">
              <Label htmlFor="username">Username</Label>
              <Input id="username" autoComplete="username" value={username} onChange={(e) => setUsername(e.target.value)} required autoFocus />
            </div>
            <div className="space-y-2">
              <Label htmlFor="password">Password</Label>
              <Input id="password" type="password" autoComplete="current-password" value={password} onChange={(e) => setPassword(e.target.value)} required />
            </div>
            {mfa?.webauthn && (
              <Button type="button" variant="secondary" className="w-full" disabled={busy} onClick={() => signWithPasskey(mfa)}>
                Use a passkey
              </Button>
            )}
            {mfa?.totp && (
              <div className="space-y-2">
                <Label htmlFor="code">{mfa.webauthn ? "Or an authenticator code" : "Authenticator code"}</Label>
                <Input
                  id="code"
                  inputMode="numeric"
                  autoComplete="one-time-code"
                  value={code}
                  onChange={(e) => setCode(e.target.value)}
                  required={!mfa.webauthn}
                  autoFocus={!mfa.webauthn}
                />
              </div>
            )}
            {error && (
              <Alert variant="destructive">
                <AlertDescription>{error}</AlertDescription>
              </Alert>
            )}
            <Button type="submit" className="w-full" disabled={busy}>
              {busy ? "Signing in…" : "Sign in"}
            </Button>
            {!mfa && (
              <Button type="button" variant="outline" className="w-full" disabled={busy} onClick={() => void signInWithPasskey()}>
                Sign in with a passkey
              </Button>
            )}
          </form>
          {providers.length > 0 && (
            <div className="mt-4 space-y-2">
              <div className="text-center text-xs text-muted-foreground">or</div>
              {providers.map((p) => (
                <Button
                  key={p.name}
                  variant="outline"
                  className="w-full"
                  onClick={() => {
                    const query =
                      cli && cliLoopback
                        ? `?public_key=${encodeURIComponent(params.get("public_key") ?? "")}&ttl=${encodeURIComponent(params.get("ttl") ?? "")}&redirect=${encodeURIComponent(cli)}`
                        : next
                          ? `?next=${encodeURIComponent(next)}`
                          : ""
                    location.href = `/-/warp/sso/${encodeURIComponent(p.name)}/start${query}`
                  }}
                >
                  Sign in with {p.display}
                </Button>
              ))}
            </div>
          )}
        </CardContent>
      </Card>
    </div>
  )
}
