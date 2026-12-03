import { useEffect, useRef, useState } from "react"
import { useParams, useSearchParams } from "react-router-dom"
import { Terminal as Xterm } from "@xterm/xterm"
import { FitAddon } from "@xterm/addon-fit"
import "@xterm/xterm/css/xterm.css"
import { API } from "@/lib/api"

/// A shell on a server, over a WebSocket the proxy bridges to SSH with the
/// session's certificate. Binary frames are terminal bytes; a text frame
/// carries a resize.
export default function Terminal() {
  const { server = "" } = useParams()
  const [params] = useSearchParams()
  const login = params.get("login") ?? ""
  const host = useRef<HTMLDivElement>(null)
  const [status, setStatus] = useState("connecting…")

  useEffect(() => {
    if (!host.current) return
    const term = new Xterm({ cursorBlink: true, fontSize: 14, fontFamily: "ui-monospace, SFMono-Regular, Menlo, monospace", theme: { background: "#0a0a0a" } })
    const fit = new FitAddon()
    term.loadAddon(fit)
    term.open(host.current)
    fit.fit()
    const scheme = location.protocol === "https:" ? "wss" : "ws"
    const url = `${scheme}://${location.host}${API}/ssh/${encodeURIComponent(server)}?login=${encodeURIComponent(login)}&cols=${term.cols}&rows=${term.rows}`
    const ws = new WebSocket(url)
    ws.binaryType = "arraybuffer"
    ws.onopen = () => {
      setStatus(`${login}@${server}`)
      term.focus()
    }
    ws.onmessage = (e) => {
      if (e.data instanceof ArrayBuffer) term.write(new Uint8Array(e.data))
      else term.write(String(e.data))
    }
    ws.onclose = (e) => {
      setStatus(`disconnected${e.reason ? `: ${e.reason}` : ""}`)
      term.write("\r\n\x1b[2m[connection closed]\x1b[0m\r\n")
    }
    ws.onerror = () => setStatus("connection failed")
    const data = term.onData((d) => {
      if (ws.readyState === WebSocket.OPEN) ws.send(new TextEncoder().encode(d))
    })
    const resize = term.onResize(({ cols, rows }) => {
      if (ws.readyState === WebSocket.OPEN) ws.send(JSON.stringify({ resize: { cols, rows } }))
    })
    const observer = new ResizeObserver(() => fit.fit())
    observer.observe(host.current)
    document.title = `${login}@${server} — Warp`
    return () => {
      observer.disconnect()
      data.dispose()
      resize.dispose()
      ws.onclose = null
      ws.onmessage = null
      ws.onerror = null
      ws.close()
      term.dispose()
      document.title = "Warp"
    }
  }, [server, login])

  return (
    <div className="flex h-svh flex-col bg-[#0a0a0a] text-neutral-200">
      <div className="flex items-center justify-between border-b border-neutral-800 px-3 py-1.5 font-mono text-xs">
        <span>{status}</span>
        <span className="text-neutral-500">Warp terminal</span>
      </div>
      <div ref={host} className="min-h-0 flex-1 p-2" />
    </div>
  )
}
