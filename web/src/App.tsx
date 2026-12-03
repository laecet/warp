import { useCallback, useEffect, useState } from "react"
import { Navigate, NavLink, Outlet, Route, Routes, useNavigate } from "react-router-dom"
import { Toaster } from "@/components/ui/sonner"
import { Button } from "@/components/ui/button"
import { Badge } from "@/components/ui/badge"
import { Separator } from "@/components/ui/separator"
import { api, type Me } from "@/lib/api"
import { cn } from "@/lib/utils"
import Login from "@/pages/Login"
import Apps from "@/pages/Apps"
import Servers from "@/pages/Servers"
import Databases from "@/pages/Databases"
import Kube from "@/pages/Kube"
import Sessions from "@/pages/Sessions"
import Audit from "@/pages/Audit"
import Users from "@/pages/Users"
import Roles from "@/pages/Roles"
import Account from "@/pages/Account"
import Recordings, { Playback } from "@/pages/Recordings"
import Terminal from "@/pages/Terminal"
import Downloads from "@/pages/Downloads"

export type Session = { me: Me; refresh: () => Promise<void>; signOut: () => Promise<void> }

const NAV = [
  { to: "/apps", label: "Applications", console: false },
  { to: "/servers", label: "Servers", console: true },
  { to: "/kube", label: "Kubernetes", console: true },
  { to: "/databases", label: "Databases", console: true },
  { to: "/sessions", label: "Sessions", console: true },
  { to: "/audit", label: "Audit log", console: true },
  { to: "/recordings", label: "Recordings", console: true },
  { to: "/users", label: "Users", console: true },
  { to: "/roles", label: "Roles", console: true },
  { to: "/account", label: "Account", console: true },
  { to: "/downloads", label: "Download wsh", console: false },
]

function Shell({ session }: { session: Session }) {
  const { me } = session
  return (
    <div className="flex min-h-svh bg-background text-foreground">
      <aside className="hidden w-56 shrink-0 flex-col border-r bg-muted/30 p-4 md:flex">
        <div className="mb-6 flex items-center gap-2 px-2">
          <span className="inline-block size-2.5 rounded-full bg-primary" />
          <span className="font-semibold tracking-tight">Warp</span>
        </div>
        <nav className="flex flex-col gap-1">
          {NAV.filter((n) => !n.console || me.console).map((n) => (
            <NavLink
              key={n.to}
              to={n.to}
              className={({ isActive }) =>
                cn(
                  "rounded-md px-3 py-2 text-sm transition-colors hover:bg-accent hover:text-accent-foreground",
                  isActive && "bg-accent font-medium text-accent-foreground",
                )
              }
            >
              {n.label}
            </NavLink>
          ))}
        </nav>
        <div className="mt-auto space-y-3 px-2 text-sm">
          <Separator />
          <div>
            <div className="font-medium">{me.username}</div>
            <div className="mt-1 flex flex-wrap gap-1">
              {me.roles.map((r) => (
                <Badge key={r} variant="secondary">
                  {r}
                </Badge>
              ))}
            </div>
            {!me.console && <p className="mt-2 text-xs text-muted-foreground">Signed in from wsh; applications only.</p>}
          </div>
          <Button variant="outline" size="sm" className="w-full" onClick={session.signOut}>
            Sign out
          </Button>
        </div>
      </aside>
      <main className="min-w-0 flex-1 p-4 md:p-8">
        <div className="mb-4 flex items-center justify-between md:hidden">
          <span className="font-semibold">Warp</span>
          <Button variant="outline" size="sm" onClick={session.signOut}>
            Sign out
          </Button>
        </div>
        <nav className="mb-4 flex flex-wrap gap-1 md:hidden">
          {NAV.filter((n) => !n.console || me.console).map((n) => (
            <NavLink key={n.to} to={n.to} className={({ isActive }) => cn("rounded-md px-2 py-1 text-sm", isActive && "bg-accent")}>
              {n.label}
            </NavLink>
          ))}
        </nav>
        <Outlet context={session} />
      </main>
    </div>
  )
}

export default function App() {
  const [me, setMe] = useState<Me | null | undefined>(undefined)
  const navigate = useNavigate()
  const refresh = useCallback(() => api.me().then(setMe, () => setMe(null)), [])
  useEffect(() => {
    void refresh()
    const expired = () => setMe(null)
    window.addEventListener("warp:unauthenticated", expired)
    return () => window.removeEventListener("warp:unauthenticated", expired)
  }, [refresh])
  const signOut = useCallback(async () => {
    await api.logout().catch(() => undefined)
    setMe(null)
    navigate("/login")
  }, [navigate])

  if (me === undefined) return <div className="p-8 text-sm text-muted-foreground">Loading…</div>
  const session = me ? { me, refresh, signOut } : null
  return (
    <>
      <Routes>
        <Route path="/login" element={session ? <Navigate to="/apps" replace /> : <Login onLogin={setMe} />} />
        {session && <Route path="/terminal/:server" element={<Terminal />} />}
        {session ? (
          <Route element={<Shell session={session} />}>
            <Route index element={<Navigate to="/apps" replace />} />
            <Route path="/apps" element={<Apps />} />
            <Route path="/servers" element={<Servers />} />
            <Route path="/kube" element={<Kube />} />
            <Route path="/databases" element={<Databases />} />
            <Route path="/sessions" element={<Sessions />} />
            <Route path="/audit" element={<Audit />} />
            <Route path="/recordings" element={<Recordings />} />
            <Route path="/recordings/:id" element={<Playback />} />
            <Route path="/users" element={<Users />} />
            <Route path="/roles" element={<Roles />} />
            <Route path="/account" element={<Account />} />
            <Route path="/downloads" element={<Downloads />} />
            <Route path="*" element={<Navigate to="/apps" replace />} />
          </Route>
        ) : (
          <Route path="*" element={<Navigate to="/login" replace />} />
        )}
      </Routes>
      <Toaster />
    </>
  )
}
