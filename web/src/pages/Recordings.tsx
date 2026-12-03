import { useEffect, useRef, useState } from "react"
import { Link, useParams } from "react-router-dom"
import * as AsciinemaPlayer from "asciinema-player"
import "asciinema-player/dist/bundle/asciinema-player.css"
import { buttonVariants } from "@/components/ui/button"
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table"
import { API, api, type Recording } from "@/lib/api"
import { Page } from "@/pages/Page"

function length(r: Recording): string {
  const secs = Math.max(0, Math.round((new Date(r.spec.ended).getTime() - new Date(r.spec.started).getTime()) / 1000))
  return secs < 60 ? `${secs}s` : `${Math.floor(secs / 60)}m ${secs % 60}s`
}

export default function Recordings() {
  const [recordings, setRecordings] = useState<Recording[] | null>(null)
  const [error, setError] = useState<string | null>(null)
  useEffect(() => {
    api.list<Recording>("recording").then((list) => setRecordings(list.sort((a, b) => b.spec.started.localeCompare(a.spec.started))), (e: Error) => setError(e.message))
  }, [])
  return (
    <Page title="Recordings" description="Terminal sessions recorded by servers and kept by the auth service for the retention period." error={error}>
      <Table>
        <TableHeader>
          <TableRow>
            <TableHead>Started (UTC)</TableHead>
            <TableHead>User</TableHead>
            <TableHead>Login</TableHead>
            <TableHead>Server</TableHead>
            <TableHead>Length</TableHead>
            <TableHead />
          </TableRow>
        </TableHeader>
        <TableBody>
          {recordings?.map((r) => (
            <TableRow key={r.metadata.name}>
              <TableCell className="font-mono text-xs">{r.spec.started.replace("T", " ").slice(0, 19)}</TableCell>
              <TableCell>{r.spec.user}</TableCell>
              <TableCell>{r.spec.login}</TableCell>
              <TableCell>{r.spec.server}</TableCell>
              <TableCell>{length(r)}</TableCell>
              <TableCell className="text-right">
                <Link className={buttonVariants({ size: "sm", variant: "outline" })} to={`/recordings/${encodeURIComponent(r.metadata.name)}`}>
                  Play
                </Link>
              </TableCell>
            </TableRow>
          ))}
          {recordings?.length === 0 && (
            <TableRow>
              <TableCell colSpan={6} className="text-muted-foreground">
                No recordings yet. Servers record PTY sessions when started with a recordings directory.
              </TableCell>
            </TableRow>
          )}
        </TableBody>
      </Table>
    </Page>
  )
}

export function Playback() {
  const { id = "" } = useParams()
  const host = useRef<HTMLDivElement>(null)
  useEffect(() => {
    if (!host.current) return
    const player = AsciinemaPlayer.create(`${API}/recordings/${encodeURIComponent(id)}`, host.current, {
      fit: "width",
      theme: "dracula",
      idleTimeLimit: 2,
    })
    return () => player.dispose()
  }, [id])
  return (
    <Page title="Recording" description={id} actions={<Link className="text-sm underline" to="/recordings">All recordings</Link>}>
      <div ref={host} className="overflow-hidden rounded border" />
    </Page>
  )
}
