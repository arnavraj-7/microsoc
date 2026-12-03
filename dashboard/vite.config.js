// Build setup for the dashboard (Vite). `npm run dev` starts the dev server, `npm run build` writes dashboard/dist.
import { fileURLToPath, URL } from 'node:url'
import tailwindcss from '@tailwindcss/vite'
import react from '@vitejs/plugin-react'
import { defineConfig } from 'vite'

// In dev, the backend runs on :8000; `npm run build` output is served by FastAPI itself.
export default defineConfig({
  // React compiles the .jsx files, Tailwind generates only the style rules the source uses.
  plugins: [react(), tailwindcss()],
  // Imports that start with '@/' point into the src folder.
  resolve: { alias: { '@': fileURLToPath(new URL('./src', import.meta.url)) } },
  server: {
    // Send API and live-update calls to the backend, so the dev page and the API look like one site.
    proxy: {
      '/api': 'http://127.0.0.1:8000',
      // ws: true forwards the WebSocket upgrade too, not only plain HTTP.
      '/ws': { target: 'ws://127.0.0.1:8000', ws: true },
    },
  },
})
