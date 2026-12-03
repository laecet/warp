// The console API lives next to the UI on the proxy's browser listener.
// Mutating calls carry a custom header the proxy requires, so a form on
// another site cannot use the cookie.

export const API = "/-/warp/api"

export type MfaChallenge = { totp: boolean; webauthn?: { publicKey: unknown } }

export class ApiError extends Error {
  status: number
  mfaRequired: boolean
  challenge?: MfaChallenge
  constructor(status: number, message: string, mfaRequired = false, challenge?: MfaChallenge) {
    super(message)
    this.status = status
    this.mfaRequired = mfaRequired
    this.challenge = challenge
  }
}

async function call<T>(method: string, path: string, body?: unknown, query?: Record<string, string | undefined>): Promise<T> {
  const params = new URLSearchParams()
  for (const [k, v] of Object.entries(query ?? {})) if (v) params.set(k, v)
  const url = `${API}${path}${params.size ? `?${params}` : ""}`
  const response = await fetch(url, {
    method,
    headers: { "x-warp-ui": "1", ...(body === undefined ? {} : { "content-type": "application/json" }) },
    body: body === undefined ? undefined : JSON.stringify(body),
    credentials: "same-origin",
  })
  if (response.status === 204) return undefined as T
  const text = await response.text()
  let data: unknown = null
  try {
    data = text ? JSON.parse(text) : null
  } catch {
    data = { error: text }
  }
  if (response.status === 401 && !path.startsWith("/login")) {
    // The session is gone; let the app shell send the person to sign in.
    window.dispatchEvent(new Event("warp:unauthenticated"))
  }
  if (!response.ok) {
    const problem = data as { error?: string; mfa_required?: boolean; totp?: boolean; webauthn?: { publicKey: unknown } } | null
    const challenge = problem?.mfa_required ? { totp: problem.totp ?? true, webauthn: problem.webauthn } : undefined
    throw new ApiError(response.status, problem?.error ?? response.statusText, problem?.mfa_required ?? false, challenge)
  }
  return data as T
}

export type Me = { username: string; roles: string[]; expires: string; console: boolean; logins: string[]; terminal: boolean; sso?: string }
export type AppCard = { name: string; description?: string; labels: Record<string, string>; start_url?: string }
export type Metadata = { name: string; labels?: Record<string, string>; description?: string; revision?: number }
export type Resource<S = Record<string, unknown>> = { kind: string; metadata: Metadata; spec: S }
export type Server = Resource<{ hostname: string; addr?: string; version?: string }>
export type KubeCluster = Resource<Record<string, unknown>>
export type Database = Resource<{ protocol: string; uri: string; admin_user?: string }>
export type Session = Resource<{ type: string; user: string; login?: string; target: string; proxy: string; started: string }>
export type User = Resource<{ roles: string[]; traits?: Record<string, string[]>; disabled?: boolean }>
export type Role = Resource<Record<string, unknown>>
export type Recording = Resource<{ user: string; login: string; server: string; started: string; ended: string; cols: number; rows: number; bytes: number }>
export type Event = Resource<{
  time: string
  type: string
  user?: string
  service?: string
  details?: Record<string, unknown>
}>

export type Download = { name: string; os: string; arch: string; size: number; sha256: string }
export type Downloads = { version: string; downloads: Download[] }

export const api = {
  me: () => call<Me>("GET", "/me"),
  sso: () => call<{ name: string; display: string }[]>("GET", "/sso"),
  login: (username: string, password: string, mfa_code?: string, webauthn?: unknown) =>
    call<Me>("POST", "/login", { username, password, mfa_code: mfa_code || undefined, webauthn }),
  loginCli: (body: { username: string; password: string; mfa_code?: string; webauthn?: unknown; public_key: string; ttl_secs?: number }) =>
    call<unknown>("POST", "/login/cli", body),
  passwordlessChallenge: (username: string) => call<{ publicKey: unknown }>("POST", "/login/passwordless/challenge", { username }),
  passkeys: () => call<{ id: string; name: string; created: string }[]>("GET", "/me/passkeys"),
  passkeyStart: () => call<{ publicKey: unknown }>("POST", "/me/passkeys"),
  passkeyFinish: (name: string, credential: unknown) => call<unknown>("POST", "/me/passkeys/finish", { name, credential }),
  passkeyRemove: (id: string) => call<unknown>("DELETE", `/me/passkeys/${encodeURIComponent(id)}`),
  logout: () => call<void>("POST", "/logout"),
  apps: () => call<AppCard[]>("GET", "/apps"),
  downloads: () => call<Downloads>("GET", "/downloads"),
  list: <T>(kind: string) => call<T[]>("GET", `/resources/${kind}`),
  get: <T>(kind: string, name: string) => call<T>("GET", `/resources/${kind}/${encodeURIComponent(name)}`),
  apply: (kind: string, resource: unknown) => call<{ name: string }>("POST", `/resources/${kind}`, resource),
  remove: (kind: string, name: string) => call<{ name: string }>("DELETE", `/resources/${kind}/${encodeURIComponent(name)}`),
  events: (query: { since?: string; user?: string; type?: string; limit?: string }) => call<Event[]>("GET", "/events", undefined, query),
  lock: (name: string, lock: boolean) => call<unknown>("POST", `/users/${encodeURIComponent(name)}/${lock ? "lock" : "unlock"}`),
  setPassword: (name: string, password: string) => call<unknown>("PUT", `/users/${encodeURIComponent(name)}/password`, { password }),
  adminResetMfa: (name: string) => call<unknown>("POST", `/users/${encodeURIComponent(name)}/mfa/reset`),
  changePassword: (current: string, password: string) => call<unknown>("PUT", "/me/password", { current, password }),
  mfaStatus: () => call<{ status: string }>("GET", "/me/mfa"),
  enrolMfa: () => call<{ uri: string }>("POST", "/me/mfa"),
  confirmMfa: (code: string) => call<unknown>("POST", "/me/mfa/confirm", { code }),
  resetMfa: (password: string) => call<unknown>("POST", "/me/mfa/reset", { password }),
}

export function labelText(labels?: Record<string, string>): string {
  return Object.entries(labels ?? {})
    .map(([k, v]) => `${k}=${v}`)
    .join(" ")
}

export function ago(iso: string): string {
  const seconds = Math.max(0, Math.round((Date.now() - new Date(iso).getTime()) / 1000))
  if (seconds < 60) return `${seconds}s ago`
  if (seconds < 3600) return `${Math.round(seconds / 60)}m ago`
  if (seconds < 86400) return `${Math.round(seconds / 3600)}h ago`
  return `${Math.round(seconds / 86400)}d ago`
}

// Browsers accept and produce the base64url JSON shape the server speaks.
type CredentialStatics = {
  parseCreationOptionsFromJSON(json: unknown): PublicKeyCredentialCreationOptions
  parseRequestOptionsFromJSON(json: unknown): PublicKeyCredentialRequestOptions
}
const statics = () => PublicKeyCredential as unknown as CredentialStatics

export async function createPasskey(options: { publicKey: unknown }): Promise<unknown> {
  const publicKey = statics().parseCreationOptionsFromJSON(options.publicKey)
  const credential = (await navigator.credentials.create({ publicKey })) as (Credential & { toJSON(): unknown }) | null
  if (!credential) throw new Error("No passkey was created")
  return credential.toJSON()
}

export async function assertPasskey(options: { publicKey: unknown }): Promise<unknown> {
  const publicKey = statics().parseRequestOptionsFromJSON(options.publicKey)
  const credential = (await navigator.credentials.get({ publicKey })) as (Credential & { toJSON(): unknown }) | null
  if (!credential) throw new Error("No passkey was used")
  return credential.toJSON()
}

export function base64url(text: string): string {
  return btoa(unescape(encodeURIComponent(text)))
    .replace(/\+/g, "-")
    .replace(/\//g, "_")
    .replace(/=+$/, "")
}
