import { useEffect, useState } from "react"
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table"
import { api, type Database } from "@/lib/api"
import { Command } from "@/components/command"
import { Labels, Page } from "@/pages/Page"

export default function Databases() {
  const [databases, setDatabases] = useState<Database[] | null>(null)
  const [error, setError] = useState<string | null>(null)
  useEffect(() => {
    api.list<Database>("database").then(setDatabases, (e: Error) => setError(e.message))
  }, [])
  return (
    <Page
      title="Databases"
      description="Databases served by an agent. Your roles decide which database users and databases you may open; every statement is recorded."
      error={error}
    >
      <Table>
        <TableHeader>
          <TableRow>
            <TableHead>Name</TableHead>
            <TableHead>Protocol</TableHead>
            <TableHead>Labels</TableHead>
            <TableHead>Connect</TableHead>
          </TableRow>
        </TableHeader>
        <TableBody>
          {databases?.map((d) => (
            <TableRow key={d.metadata.name}>
              <TableCell className="font-medium">{d.metadata.name}</TableCell>
              <TableCell>{d.spec.protocol}</TableCell>
              <TableCell>
                <Labels labels={d.metadata.labels} />
              </TableCell>
              <TableCell>
                <Command>{`wsh db connect ${d.metadata.name}`}</Command>
              </TableCell>
            </TableRow>
          ))}
          {databases?.length === 0 && (
            <TableRow>
              <TableCell colSpan={4} className="text-muted-foreground">
                No databases.
              </TableCell>
            </TableRow>
          )}
        </TableBody>
      </Table>
    </Page>
  )
}
