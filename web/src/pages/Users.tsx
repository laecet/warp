import { useCallback, useEffect, useState, type FormEvent } from "react"
import { Link, useOutletContext } from "react-router-dom"
import { toast } from "sonner"
import { Badge } from "@/components/ui/badge"
import { Button, buttonVariants } from "@/components/ui/button"
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from "@/components/ui/dialog"
import { Input } from "@/components/ui/input"
import { Label } from "@/components/ui/label"
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table"
import { api, type User } from "@/lib/api"
import { Page } from "@/pages/Page"
import type { Session } from "@/App"

export default function Users() {
  const { me } = useOutletContext<Session>()
  const [users, setUsers] = useState<User[] | null>(null)
  const [error, setError] = useState<string | null>(null)
  const [open, setOpen] = useState(false)
  const [name, setName] = useState("")
  const [roles, setRoles] = useState("")
  const [logins, setLogins] = useState("")
  const [passwordFor, setPasswordFor] = useState<string | null>(null)
  const [newPassword, setNewPassword] = useState("")
  const load = useCallback(() => api.list<User>("user").then(setUsers, (e: Error) => setError(e.message)), [])
  useEffect(() => {
    void load()
  }, [load])

  async function run(action: () => Promise<unknown>, done: string): Promise<boolean> {
    try {
      await action()
      toast.success(done)
      await load()
      return true
    } catch (e) {
      toast.error((e as Error).message)
      return false
    }
  }

  async function setPassword(e: FormEvent) {
    e.preventDefault()
    if (!passwordFor) return
    if (!(await run(() => api.setPassword(passwordFor, newPassword), `Password set for ${passwordFor}`))) return
    setPasswordFor(null)
    setNewPassword("")
  }

  async function add(e: FormEvent) {
    e.preventDefault()
    const user = {
      kind: "user",
      metadata: { name },
      spec: {
        roles: roles
          .split(",")
          .map((r) => r.trim())
          .filter(Boolean),
        traits: logins.trim()
          ? {
              logins: logins
                .split(",")
                .map((l) => l.trim())
                .filter(Boolean),
            }
          : undefined,
      },
    }
    if (!(await run(() => api.apply("user", user), `User ${name} created; set a password with wctl users set-password ${name}`))) return
    setOpen(false)
    setName("")
    setRoles("")
    setLogins("")
  }

  return (
    <Page
      title="Users"
      description="Locking a user ends their sessions at once and refuses new logins."
      error={error}
      actions={
        <>
          <Button onClick={() => setOpen(true)}>Add user</Button>
          <Dialog open={open} onOpenChange={setOpen}>
            <DialogContent>
              <form onSubmit={add} className="space-y-4">
                <DialogHeader>
                  <DialogTitle>Add user</DialogTitle>
                  <DialogDescription>Roles and Unix logins, comma-separated. The password is set afterwards with wctl.</DialogDescription>
                </DialogHeader>
                <div className="space-y-2">
                  <Label htmlFor="name">Username</Label>
                  <Input id="name" value={name} onChange={(e) => setName(e.target.value)} required />
                </div>
                <div className="space-y-2">
                  <Label htmlFor="roles">Roles</Label>
                  <Input id="roles" value={roles} onChange={(e) => setRoles(e.target.value)} placeholder="dev, admin" required />
                </div>
                <div className="space-y-2">
                  <Label htmlFor="logins">Logins</Label>
                  <Input id="logins" value={logins} onChange={(e) => setLogins(e.target.value)} placeholder="ubuntu, root" />
                </div>
                <DialogFooter>
                  <Button type="submit">Create</Button>
                </DialogFooter>
              </form>
            </DialogContent>
          </Dialog>
        </>
      }
    >
      <Table>
        <TableHeader>
          <TableRow>
            <TableHead>Name</TableHead>
            <TableHead>Roles</TableHead>
            <TableHead>Logins</TableHead>
            <TableHead>Status</TableHead>
            <TableHead />
          </TableRow>
        </TableHeader>
        <TableBody>
          {users?.map((u) => (
            <TableRow key={u.metadata.name}>
              <TableCell className="font-medium">{u.metadata.name}</TableCell>
              <TableCell className="space-x-1">
                {u.spec.roles.map((r) => (
                  <Badge key={r} variant="secondary">
                    {r}
                  </Badge>
                ))}
              </TableCell>
              <TableCell className="font-mono text-xs">{(u.spec.traits?.logins ?? []).join(", ") || "—"}</TableCell>
              <TableCell>{u.spec.disabled ? <Badge variant="destructive">locked</Badge> : <Badge variant="outline">active</Badge>}</TableCell>
              <TableCell className="space-x-2 text-right">
                {u.metadata.name === me.username ? (
                  <Link
                    to="/account"
                    className={buttonVariants({
                      variant: "outline",
                      size: "sm",
                    })}
                  >
                    Your account
                  </Link>
                ) : (
                  <>
                    <Button variant="outline" size="sm" onClick={() => setPasswordFor(u.metadata.name)}>
                      Set password
                    </Button>
                    <Button
                      variant="outline"
                      size="sm"
                      onClick={() => run(() => api.adminResetMfa(u.metadata.name), `Second factor reset for ${u.metadata.name}`)}
                    >
                      Reset MFA
                    </Button>
                  </>
                )}
                <Button
                  variant="outline"
                  size="sm"
                  onClick={() => run(() => api.lock(u.metadata.name, !u.spec.disabled), `${u.metadata.name} ${u.spec.disabled ? "unlocked" : "locked"}`)}
                >
                  {u.spec.disabled ? "Unlock" : "Lock"}
                </Button>
                <Button
                  variant="destructive"
                  size="sm"
                  onClick={() => {
                    if (confirm(`Delete ${u.metadata.name} and all their credentials?`))
                      void run(() => api.remove("user", u.metadata.name), `${u.metadata.name} deleted`)
                  }}
                >
                  Delete
                </Button>
              </TableCell>
            </TableRow>
          ))}
        </TableBody>
      </Table>
      <Dialog open={passwordFor !== null} onOpenChange={(o) => !o && setPasswordFor(null)}>
        <DialogContent>
          <form onSubmit={setPassword} className="space-y-4">
            <DialogHeader>
              <DialogTitle>Set password for {passwordFor}</DialogTitle>
              <DialogDescription>At least 12 characters. Tell the person out of band; they can change it on their Account page.</DialogDescription>
            </DialogHeader>
            <div className="space-y-2">
              <Label htmlFor="newpw">New password</Label>
              <Input id="newpw" type="password" autoComplete="new-password" value={newPassword} onChange={(e) => setNewPassword(e.target.value)} required />
            </div>
            <DialogFooter>
              <Button type="submit">Set</Button>
            </DialogFooter>
          </form>
        </DialogContent>
      </Dialog>
    </Page>
  )
}
