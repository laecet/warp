import { useEffect, useState } from "react"
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table"
import { api, type KubeCluster } from "@/lib/api"
import { Command } from "@/components/command"
import { Labels, Page } from "@/pages/Page"

export default function Kube() {
  const [clusters, setClusters] = useState<KubeCluster[] | null>(null)
  const [error, setError] = useState<string | null>(null)
  useEffect(() => {
    api.list<KubeCluster>("kube_cluster").then(setClusters, (e: Error) => setError(e.message))
  }, [])
  return (
    <Page title="Kubernetes" description="Clusters served by a proxy or an agent. Point kubectl at one with wsh kube login." error={error}>
      <Table>
        <TableHeader>
          <TableRow>
            <TableHead>Name</TableHead>
            <TableHead>Labels</TableHead>
            <TableHead>Connect</TableHead>
          </TableRow>
        </TableHeader>
        <TableBody>
          {clusters?.map((c) => (
            <TableRow key={c.metadata.name}>
              <TableCell className="font-medium">{c.metadata.name}</TableCell>
              <TableCell>
                <Labels labels={c.metadata.labels} />
              </TableCell>
              <TableCell>
                <Command>{`wsh kube login ${c.metadata.name}`}</Command>
              </TableCell>
            </TableRow>
          ))}
          {clusters?.length === 0 && (
            <TableRow>
              <TableCell colSpan={3} className="text-muted-foreground">
                No clusters.
              </TableCell>
            </TableRow>
          )}
        </TableBody>
      </Table>
    </Page>
  )
}
