import { useEffect, useState } from "react"
import { Link, useOutletContext } from "react-router-dom"
import type { Session } from "@/App"
import { buttonVariants } from "@/components/ui/button"
import { Label } from "@/components/ui/label"
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select"
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table"
import { api, type Server } from "@/lib/api"
import { Command } from "@/components/command"
import { Labels, Page } from "@/pages/Page"

export default function Servers() {
  const { me } = useOutletContext<Session>()
  const [servers, setServers] = useState<Server[] | null>(null)
  const [error, setError] = useState<string | null>(null)
  const [login, setLogin] = useState(me.logins[0] ?? "")
  useEffect(() => {
    api.list<Server>("server").then(setServers, (e: Error) => setError(e.message))
  }, [])
  return (
    <Page
      title="Servers"
      description="Hosts running warpd server. Open a terminal here, or connect with wsh ssh [login@]name."
      error={error}
      actions={
        me.terminal && me.logins.length > 0 ? (
          <div className="flex items-center gap-2">
            <Label htmlFor="login" className="text-sm text-muted-foreground">
              Login
            </Label>
            <Select value={login} onValueChange={(v) => setLogin(v ?? "")}>
              <SelectTrigger id="login" className="w-40">
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                {me.logins.map((l) => (
                  <SelectItem key={l} value={l}>
                    {l}
                  </SelectItem>
                ))}
              </SelectContent>
            </Select>
          </div>
        ) : undefined
      }
    >
      <Table>
        <TableHeader>
          <TableRow>
            <TableHead>Name</TableHead>
            <TableHead>Hostname</TableHead>
            <TableHead>Reached</TableHead>
            <TableHead>Labels</TableHead>
            <TableHead>Connect</TableHead>
          </TableRow>
        </TableHeader>
        <TableBody>
          {servers?.map((s) => (
            <TableRow key={s.metadata.name}>
              <TableCell className="font-medium">{s.metadata.name}</TableCell>
              <TableCell>{s.spec.hostname}</TableCell>
              <TableCell className="text-muted-foreground">{s.spec.addr ? s.spec.addr : "through its tunnel"}</TableCell>
              <TableCell>
                <Labels labels={s.metadata.labels} />
              </TableCell>
              <TableCell className="space-x-2">
                {me.terminal && login && (
                  <Link
                    className={buttonVariants({ size: "sm" })}
                    to={`/terminal/${encodeURIComponent(s.metadata.name)}?login=${encodeURIComponent(login)}`}
                    target="_blank"
                  >
                    Terminal
                  </Link>
                )}
                <Command>{login ? `wsh ssh ${login}@${s.metadata.name}` : `wsh ssh ${s.metadata.name}`}</Command>
              </TableCell>
            </TableRow>
          ))}
          {servers?.length === 0 && (
            <TableRow>
              <TableCell colSpan={5} className="text-muted-foreground">
                No servers.
              </TableCell>
            </TableRow>
          )}
        </TableBody>
      </Table>
    </Page>
  )
}
