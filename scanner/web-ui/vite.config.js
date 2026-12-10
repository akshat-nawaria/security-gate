import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";

// `npm run build` writes straight into the Python package, which serves it (scanner/web/static).
// `npm run dev` proxies /api to a local API on port 8765.
export default defineConfig({
  plugins: [react()],
  build: {
    outDir: "../src/scanner/web/static",
    emptyOutDir: true,
    sourcemap: false, // Feature 9 flags published source maps: we don't ship our own
  },
  server: {
    port: 5173,
    proxy: { "/api": "http://127.0.0.1:8765", "/healthz": "http://127.0.0.1:8765" },
  },
});
