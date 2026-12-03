import path from "node:path"
import tailwindcss from "@tailwindcss/vite"
import react from "@vitejs/plugin-react"
import { defineConfig } from "vite"

// Served by the proxy's browser listener under /-/warp/ui/; the API lives
// next to it under /-/warp/api/. `npm run dev` proxies the API to a local
// proxy so the UI can be worked on without rebuilding warpd.
export default defineConfig({
  plugins: [react(), tailwindcss()],
  base: "/-/warp/ui/",
  resolve: { alias: { "@": path.resolve(__dirname, "./src") } },
  server: {
    proxy: {
      "/-/warp/api": { target: process.env.WARP_WEB ?? "https://localhost:3080", changeOrigin: true, secure: false, ws: true },
      "/-/warp/start": { target: process.env.WARP_WEB ?? "https://localhost:3080", changeOrigin: true, secure: false },
      "/-/warp/sso": { target: process.env.WARP_WEB ?? "https://localhost:3080", changeOrigin: true, secure: false },
      "/-/warp/login": { target: process.env.WARP_WEB ?? "https://localhost:3080", changeOrigin: true, secure: false },
    },
  },
})
