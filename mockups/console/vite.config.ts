import path from "node:path"
import tailwindcss from "@tailwindcss/vite"
import react from "@vitejs/plugin-react"
import { defineConfig } from "vite"

// The API of the private copy (api.sh). The console itself holds no data.
const target = process.env.LABWARDEN_API ?? "http://labwarden-mock-api:8080"
// Keep the browser's Host header. The server compares it with Origin to refuse
// requests from other sites; Vite's string shorthand would overwrite it.
const proxy = Object.fromEntries(["/api", "/install.sh", "/agent"].map((path) => [path, { target, changeOrigin: false }]))

export default defineConfig({
  plugins: [react(), tailwindcss()],
  resolve: { alias: { "@": path.resolve(import.meta.dirname, "./src") } },
  server: { proxy },
  preview: { proxy },
})
