import { useCallback, useEffect, useRef, useState, type FormEvent } from "react"
import { toast } from "sonner"
import QRCode from "qrcode"
import { useOutletContext } from "react-router-dom"
import type { Session } from "@/App"
import { Badge } from "@/components/ui/badge"
import { Button } from "@/components/ui/button"
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card"
import { Input } from "@/components/ui/input"
import { Label } from "@/components/ui/label"
import { api, createPasskey } from "@/lib/api"
import { Command } from "@/components/command"
import { Page } from "@/pages/Page"

export default function Account() {
  const { me } = useOutletContext<Session>()
  const [current, setCurrent] = useState("")
  const [password, setPassword] = useState("")
  const [confirm, setConfirm] = useState("")
  const [mfa, setMfa] = useState<string | null>(null)
  const [uri, setUri] = useState<string | null>(null)
  const [code, setCode] = useState("")
  const [proof, setProof] = useState("")
  const canvas = useRef<HTMLCanvasElement>(null)
  const [passkeys, setPasskeys] = useState<{ id: string; name: string; created: string }[] | null>(null)
  const [passkeyName, setPasskeyName] = useState("")
  const loadPasskeys = useCallback(() => api.passkeys().then(setPasskeys, () => setPasskeys([])), [])
  useEffect(() => {
    void loadPasskeys()
  }, [loadPasskeys])

  async function addPasskey(e: FormEvent) {
    e.preventDefault()
    try {
      const options = await api.passkeyStart()
      await api.passkeyFinish(passkeyName || "passkey", await createPasskey(options))
      toast.success("Passkey added")
      setPasskeyName("")
      await loadPasskeys()
    } catch (err) {
      toast.error((err as Error).message)
    }
  }

  async function removePasskey(id: string) {
    try {
      await api.passkeyRemove(id)
      toast.success("Passkey removed")
      await loadPasskeys()
    } catch (err) {
      toast.error((err as Error).message)
    }
  }
  const loadMfa = useCallback(
    () =>
      api.mfaStatus().then(
        (s) => setMfa(s.status),
        (e: Error) => toast.error(e.message),
      ),
    [],
  )
  useEffect(() => {
    void loadMfa()
  }, [loadMfa])
  useEffect(() => {
    if (uri && canvas.current) void QRCode.toCanvas(canvas.current, uri, { width: 192 })
  }, [uri])

  async function changePassword(e: FormEvent) {
    e.preventDefault()
    if (password !== confirm) return toast.error("Passwords do not match")
    try {
      await api.changePassword(current, password)
      toast.success("Password changed")
      setCurrent("")
      setPassword("")
      setConfirm("")
    } catch (err) {
      toast.error((err as Error).message)
    }
  }

  async function enrol() {
    try {
      setUri((await api.enrolMfa()).uri)
      await loadMfa()
    } catch (err) {
      toast.error((err as Error).message)
    }
  }

  async function confirmCode(e: FormEvent) {
    e.preventDefault()
    try {
      await api.confirmMfa(code)
      toast.success("Second factor enabled")
      setUri(null)
      setCode("")
      await loadMfa()
    } catch (err) {
      toast.error((err as Error).message)
    }
  }

  async function reset(e: FormEvent) {
    e.preventDefault()
    try {
      await api.resetMfa(proof)
      toast.success("Second factor removed")
      setProof("")
      await loadMfa()
    } catch (err) {
      toast.error((err as Error).message)
    }
  }

  return (
    <Page title="Account" description={`Signed in as ${me.username}; this session ends ${new Date(me.expires).toLocaleString()}.`}>
      {me.sso ? (
        <Card>
          <CardHeader>
            <CardTitle>Single sign-on</CardTitle>
            <CardDescription>
              Your account is managed by the <span className="font-medium">{me.sso}</span> connector and signs in through it alone. There is no password,
              passkey or authenticator code to manage here; the CLI signs in with <Command>{`wsh login --sso ${me.sso}`}</Command>.
            </CardDescription>
          </CardHeader>
        </Card>
      ) : (
      <div className="grid gap-4 lg:grid-cols-2">
        <Card>
          <CardHeader>
            <CardTitle>Password</CardTitle>
            <CardDescription>At least 12 characters. Certificates already issued stay valid until they expire.</CardDescription>
          </CardHeader>
          <CardContent>
            <form className="space-y-3" onSubmit={changePassword}>
              <div className="space-y-1">
                <Label htmlFor="current">Current password</Label>
                <Input id="current" type="password" autoComplete="current-password" value={current} onChange={(e) => setCurrent(e.target.value)} required />
              </div>
              <div className="space-y-1">
                <Label htmlFor="new">New password</Label>
                <Input id="new" type="password" autoComplete="new-password" value={password} onChange={(e) => setPassword(e.target.value)} required />
              </div>
              <div className="space-y-1">
                <Label htmlFor="confirm">Confirm new password</Label>
                <Input id="confirm" type="password" autoComplete="new-password" value={confirm} onChange={(e) => setConfirm(e.target.value)} required />
              </div>
              <Button type="submit">Change password</Button>
            </form>
          </CardContent>
        </Card>
        <Card>
          <CardHeader>
            <CardTitle className="flex items-center gap-2">
              Second factor {mfa && <Badge variant={mfa === "enabled" ? "default" : "outline"}>{mfa}</Badge>}
            </CardTitle>
            <CardDescription>A time-based code from an authenticator app, required at every login once enabled.</CardDescription>
          </CardHeader>
          <CardContent className="space-y-4">
            {mfa === "none" && !uri && <Button onClick={enrol}>Set up an authenticator</Button>}
            {(uri || mfa === "pending") && (
              <form className="space-y-3" onSubmit={confirmCode}>
                {uri ? (
                  <>
                    <canvas ref={canvas} className="rounded border bg-white p-2" />
                    <p className="break-all font-mono text-xs text-muted-foreground">{uri}</p>
                  </>
                ) : (
                  <p className="text-sm text-muted-foreground">
                    Enrolment started earlier; enter a code from the authenticator, or{" "}
                    <button type="button" className="underline" onClick={enrol}>
                      start over
                    </button>
                    .
                  </p>
                )}
                <div className="space-y-1">
                  <Label htmlFor="code">Code from the app</Label>
                  <Input id="code" inputMode="numeric" autoComplete="one-time-code" value={code} onChange={(e) => setCode(e.target.value)} required />
                </div>
                <Button type="submit">Confirm</Button>
              </form>
            )}
            {mfa === "enabled" && (
              <form className="space-y-3" onSubmit={reset}>
                <div className="space-y-1">
                  <Label htmlFor="proof">Password, to remove the second factor</Label>
                  <Input id="proof" type="password" autoComplete="current-password" value={proof} onChange={(e) => setProof(e.target.value)} required />
                </div>
                <Button type="submit" variant="destructive">
                  Remove second factor
                </Button>
              </form>
            )}
          </CardContent>
        </Card>
        <Card>
          <CardHeader>
            <CardTitle className="flex items-center gap-2">Passkeys {passkeys && <Badge variant="outline">{passkeys.length}</Badge>}</CardTitle>
            <CardDescription>
              A passkey (Touch ID, Windows Hello, a security key) counts as your second factor, like an authenticator code. The CLI signs in with{" "}
              <Command>wsh login --web-login</Command> when a passkey is required.
            </CardDescription>
          </CardHeader>
          <CardContent className="space-y-3">
            {passkeys?.map((k) => (
              <div key={k.id} className="flex items-center justify-between rounded border px-3 py-2 text-sm">
                <span>
                  {k.name} <span className="text-muted-foreground">· added {new Date(k.created).toLocaleDateString()}</span>
                </span>
                <Button variant="outline" size="sm" onClick={() => removePasskey(k.id)}>
                  Remove
                </Button>
              </div>
            ))}
            <form className="flex gap-2" onSubmit={addPasskey}>
              <Input placeholder="Name, e.g. MacBook" value={passkeyName} onChange={(e) => setPasskeyName(e.target.value)} />
              <Button type="submit">Add passkey</Button>
            </form>
          </CardContent>
        </Card>
      </div>
      )}
    </Page>
  )
}
