import { useEffect, useState } from "react"
import { Download as DownloadIcon } from "lucide-react"
import { buttonVariants } from "@/components/ui/button"
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table"
import { api, type Download, type Downloads as Listing } from "@/lib/api"
import { Command } from "@/components/command"
import { Page } from "@/pages/Page"

const PLATFORM: Record<string, string> = { darwin: "macOS", linux: "Linux", windows: "Windows" }

function label(d: Download): string {
  return `${PLATFORM[d.os] ?? d.os}, ${d.os === "darwin" ? "Apple silicon" : d.arch}`
}

/** The name the file is saved under. */
function saved(d: Download): string {
  return d.os === "windows" ? "wsh.exe" : "wsh"
}

function size(bytes: number): string {
  return `${(bytes / 1024 / 1024).toFixed(1)} MB`
}

/** The build this browser most likely needs; a Mac cannot tell its chip, so Apple silicon. */
function guess(downloads: Download[]): Download | undefined {
  const agent = navigator.userAgent.toLowerCase()
  const os = agent.includes("mac") ? "darwin" : agent.includes("linux") ? "linux" : agent.includes("windows") ? "windows" : undefined
  const arch = os === "linux" && /aarch64|arm64/.test(agent) ? "arm64" : os === "darwin" ? "arm64" : "amd64"
  return downloads.find((d) => d.os === os && d.arch === arch)
}

export default function Downloads() {
  const [listing, setListing] = useState<Listing | null>(null)
  const [connector, setConnector] = useState<string | null>(null)
  const [error, setError] = useState<string | null>(null)
  useEffect(() => {
    api.downloads().then(setListing, (e: Error) => setError(e.message))
    api.sso().then((c) => setConnector(c[0]?.name ?? null), () => setConnector(null))
  }, [])

  const origin = window.location.origin
  const url = (d: Download) => `${origin}/-/warp/downloads/${d.name}`
  const best = listing ? guess(listing.downloads) : undefined
  const login = connector ? `wsh --proxy ${origin} login --sso ${connector}` : `wsh --proxy ${origin} login --user <name>`

  return (
    <Page
      title="Download wsh"
      description={listing ? `The command-line client for this cluster, version ${listing.version}.` : "The command-line client for this cluster."}
      error={error}
    >
      {listing?.downloads.length === 0 && <p className="text-sm text-muted-foreground">This proxy has no builds to offer.</p>}
      {best && (
        <div className="space-y-3 rounded-lg border p-4">
          <a className={buttonVariants()} href={url(best)} download={saved(best)}>
            <DownloadIcon className="size-4" />
            wsh for {label(best)}
          </a>
          <div className="space-y-2 text-sm">
            {best.os === "windows" ? (
              <>
                <p>Or fetch it from PowerShell, then move it to a folder on your PATH:</p>
                <Command>{`curl.exe -fsSLo wsh.exe ${url(best)}`}</Command>
              </>
            ) : (
              <>
                <p>Or install it from a terminal; a file fetched this way is not quarantined by macOS:</p>
                <Command>{`mkdir -p ~/.local/bin && curl -fsSLo ~/.local/bin/wsh ${url(best)} && chmod +x ~/.local/bin/wsh`}</Command>
              </>
            )}
            {best.os === "darwin" && (
              <p className="text-muted-foreground">
                Downloaded with the browser instead? Clear the quarantine flag once: <Command>{"xattr -d com.apple.quarantine ~/Downloads/wsh"}</Command>
              </p>
            )}
            <p>Then sign in:</p>
            <Command>{login}</Command>
          </div>
        </div>
      )}
      {listing && listing.downloads.length > 0 && (
        <Table>
          <TableHeader>
            <TableRow>
              <TableHead>Platform</TableHead>
              <TableHead>Size</TableHead>
              <TableHead>SHA-256</TableHead>
            </TableRow>
          </TableHeader>
          <TableBody>
            {listing.downloads.map((d) => (
              <TableRow key={d.name}>
                <TableCell>
                  <a className="font-medium underline-offset-4 hover:underline" href={url(d)} download={saved(d)}>
                    {label(d)}
                  </a>
                </TableCell>
                <TableCell className="text-muted-foreground">{size(d.size)}</TableCell>
                <TableCell>
                  <code className="break-all font-mono text-xs text-muted-foreground">{d.sha256}</code>
                </TableCell>
              </TableRow>
            ))}
          </TableBody>
        </Table>
      )}
    </Page>
  )
}
