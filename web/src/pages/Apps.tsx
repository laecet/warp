import { useEffect, useState } from "react"
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card"
import { Badge } from "@/components/ui/badge"
import { api, labelText, type AppCard } from "@/lib/api"
import { Page } from "@/pages/Page"

export default function Apps() {
  const [apps, setApps] = useState<AppCard[] | null>(null)
  const [error, setError] = useState<string | null>(null)
  useEffect(() => {
    api.apps().then(setApps, (e: Error) => setError(e.message))
  }, [])
  return (
    <Page title="Applications" description="Web applications your roles allow. Opening one signs you in to it with this session." error={error}>
      {apps && apps.length === 0 && <p className="text-sm text-muted-foreground">No applications.</p>}
      <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-3">
        {apps?.map((app) => {
          const body = (
            <Card className={app.start_url ? "h-full transition-colors hover:border-primary" : "h-full opacity-70"}>
              <CardHeader>
                <CardTitle className="text-base">{app.name}</CardTitle>
                <CardDescription>{app.description ?? (app.start_url ? "Open in a new tab" : "No public address")}</CardDescription>
              </CardHeader>
              {labelText(app.labels) && (
                <CardContent>
                  <Badge variant="outline">{labelText(app.labels)}</Badge>
                </CardContent>
              )}
            </Card>
          )
          return app.start_url ? (
            <a key={app.name} href={app.start_url} target="_blank" rel="noreferrer">
              {body}
            </a>
          ) : (
            <div key={app.name}>{body}</div>
          )
        })}
      </div>
    </Page>
  )
}
