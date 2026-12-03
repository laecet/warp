import { useCallback, useEffect, useState } from "react"
import { toast } from "sonner"
import { Button } from "@/components/ui/button"
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table"
import { ago, api, type Session } from "@/lib/api"
import { Page } from "@/pages/Page"

export default function Sessions() {
  const [sessions, setSessions] = useState<Session[] | null>(null)
  const [error, setError] = useState<string | null>(null)
  const load = useCallback(() => api.list<Session>("session").then(setSessions, (e: Error) => setError(e.message)), [])
  useEffect(() => {
    void load()
    const timer = setInterval(() => void load(), 5000)
    return () => clearInterval(timer)
  }, [load])

  async function kill(id: string) {
    try {
      await api.remove("session", id)
      toast.success(`Session ${id} will be ended by its proxy`)
      await load()
    } catch (e) {
      toast.error((e as Error).message)
    }
  }

  return (
    <Page title="Sessions" description="Live SSH and database sessions across all proxies, refreshed every five seconds." error={error}>
      <Table>
        <TableHeader>
          <TableRow>
            <TableHead>ID</TableHead>
            <TableHead>User</TableHead>
            <TableHead>Login</TableHead>
            <TableHead>Target</TableHead>
            <TableHead>Proxy</TableHead>
            <TableHead>Started</TableHead>
            <TableHead />
          </TableRow>
        </TableHeader>
        <TableBody>
          {sessions?.map((s) => (
            <TableRow key={s.metadata.name}>
              <TableCell className="font-mono text-xs">{s.metadata.name}</TableCell>
              <TableCell>{s.spec.user}</TableCell>
              <TableCell>{s.spec.login ?? "—"}</TableCell>
              <TableCell>{s.spec.target}</TableCell>
              <TableCell>{s.spec.proxy}</TableCell>
              <TableCell title={s.spec.started}>{ago(s.spec.started)}</TableCell>
              <TableCell className="text-right">
                <Button
                  variant="destructive"
                  size="sm"
                  onClick={() => {
                    if (confirm(`End ${s.spec.user}'s session on ${s.spec.target}?`)) void kill(s.metadata.name)
                  }}
                >
                  Kill
                </Button>
              </TableCell>
            </TableRow>
          ))}
          {sessions?.length === 0 && (
            <TableRow>
              <TableCell colSpan={7} className="text-muted-foreground">
                No live sessions.
              </TableCell>
            </TableRow>
          )}
        </TableBody>
      </Table>
    </Page>
  )
}
