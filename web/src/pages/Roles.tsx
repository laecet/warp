import { useCallback, useEffect, useState } from "react"
import { toast } from "sonner"
import { Button } from "@/components/ui/button"
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card"
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from "@/components/ui/dialog"
import { Textarea } from "@/components/ui/textarea"
import { api, type Role } from "@/lib/api"
import { Page } from "@/pages/Page"

export default function Roles() {
  const [roles, setRoles] = useState<Role[] | null>(null)
  const [error, setError] = useState<string | null>(null)
  const [editing, setEditing] = useState<string | null>(null)
  const [text, setText] = useState("")
  const load = useCallback(() => api.list<Role>("role").then(setRoles, (e: Error) => setError(e.message)), [])
  useEffect(() => {
    void load()
  }, [load])

  function edit(role?: Role) {
    const value = role ?? { kind: "role", metadata: { name: "" }, spec: { allow: { logins: [], server_labels: {}, rules: [] } } }
    setText(JSON.stringify(value, null, 2))
    setEditing(role?.metadata.name ?? "new role")
  }

  async function save() {
    try {
      const value = JSON.parse(text) as Role
      await api.apply("role", value)
      toast.success(`Role ${value.metadata.name} saved`)
      setEditing(null)
      await load()
    } catch (e) {
      toast.error((e as Error).message)
    }
  }

  return (
    <Page
      title="Roles"
      description="What each role allows and denies, as the auth service stores it. Edits apply immediately; certificates already issued keep their role names."
      error={error}
      actions={<Button onClick={() => edit()}>New role</Button>}
    >
      <div className="grid gap-4 lg:grid-cols-2">
        {roles?.map((r) => (
          <Card key={r.metadata.name}>
            <CardHeader className="flex flex-row items-center justify-between">
              <CardTitle className="text-base">{r.metadata.name}</CardTitle>
              <Button variant="outline" size="sm" onClick={() => edit(r)}>
                Edit
              </Button>
            </CardHeader>
            <CardContent>
              <pre className="overflow-x-auto rounded bg-muted p-3 text-xs">{JSON.stringify(r.spec, null, 2)}</pre>
            </CardContent>
          </Card>
        ))}
      </div>
      <Dialog open={editing !== null} onOpenChange={(o) => !o && setEditing(null)}>
        <DialogContent className="max-w-2xl">
          <DialogHeader>
            <DialogTitle>{editing}</DialogTitle>
            <DialogDescription>The role as JSON. Deny rules win over allow rules; the strictest session TTL applies.</DialogDescription>
          </DialogHeader>
          <Textarea className="min-h-80 font-mono text-xs" value={text} onChange={(e) => setText(e.target.value)} spellCheck={false} />
          <DialogFooter>
            <Button onClick={save}>Save</Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </Page>
  )
}
