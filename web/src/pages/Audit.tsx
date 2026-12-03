import { useCallback, useEffect, useRef, useState, type FormEvent } from "react"
import { Button } from "@/components/ui/button"
import { Input } from "@/components/ui/input"
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select"
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table"
import { api, type Event } from "@/lib/api"
import { Page } from "@/pages/Page"

const RANGES: Record<string, number> = { "1h": 3600, "24h": 86400, "7d": 7 * 86400, "30d": 30 * 86400, "90d": 90 * 86400 }

function details(d?: Record<string, unknown>): string {
  return Object.entries(d ?? {})
    .map(([k, v]) => `${k}=${typeof v === "string" ? v : JSON.stringify(v)}`)
    .join("  ")
}

export default function Audit() {
  const [events, setEvents] = useState<Event[] | null>(null)
  const [error, setError] = useState<string | null>(null)
  const [range, setRange] = useState("24h")
  const [user, setUser] = useState("")
  const [type, setType] = useState("")

  // Requests are sequenced so a slow older answer never overwrites a newer
  // one; typing in the filters does not fetch, submitting does.
  const sequence = useRef(0)
  const load = useCallback((range: string, user: string, type: string) => {
    const since = new Date(Date.now() - RANGES[range] * 1000).toISOString()
    const mine = ++sequence.current
    return api.events({ since, user: user || undefined, type: type || undefined, limit: "500" }).then(
      (list) => {
        if (mine !== sequence.current) return
        setEvents(list.reverse())
        setError(null)
      },
      (e: Error) => {
        if (mine === sequence.current) setError(e.message)
      },
    )
  }, [])
  useEffect(() => {
    void load(range, "", "")
  }, [load, range])

  function submit(e: FormEvent) {
    e.preventDefault()
    void load(range, user, type)
  }

  return (
    <Page title="Audit log" description="What the auth service and the proxies recorded, newest first." error={error}>
      <form className="flex flex-wrap items-end gap-2" onSubmit={submit}>
        <Select value={range} onValueChange={(v) => setRange(v ?? "24h")}>
          <SelectTrigger className="w-28">
            <SelectValue />
          </SelectTrigger>
          <SelectContent>
            {Object.keys(RANGES).map((r) => (
              <SelectItem key={r} value={r}>
                Last {r}
              </SelectItem>
            ))}
          </SelectContent>
        </Select>
        <Input className="w-40" aria-label="User" placeholder="user" value={user} onChange={(e) => setUser(e.target.value)} />
        <Input className="w-48" aria-label="Event type" placeholder="type, e.g. session" value={type} onChange={(e) => setType(e.target.value)} />
        <Button type="submit" variant="outline">
          Filter
        </Button>
      </form>
      <Table>
        <TableHeader>
          <TableRow>
            <TableHead>Time (UTC)</TableHead>
            <TableHead>Type</TableHead>
            <TableHead>User</TableHead>
            <TableHead>Service</TableHead>
            <TableHead>Details</TableHead>
          </TableRow>
        </TableHeader>
        <TableBody>
          {events?.map((e) => (
            <TableRow key={e.metadata.name}>
              <TableCell className="whitespace-nowrap font-mono text-xs">{e.spec.time.replace("T", " ").slice(0, 19)}</TableCell>
              <TableCell className="whitespace-nowrap">{e.spec.type}</TableCell>
              <TableCell>{e.spec.user ?? "—"}</TableCell>
              <TableCell>{e.spec.service ?? "auth"}</TableCell>
              <TableCell className="font-mono text-xs text-muted-foreground">{details(e.spec.details)}</TableCell>
            </TableRow>
          ))}
          {events?.length === 0 && (
            <TableRow>
              <TableCell colSpan={5} className="text-muted-foreground">
                No events in this range.
              </TableCell>
            </TableRow>
          )}
        </TableBody>
      </Table>
    </Page>
  )
}
