import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";

// Dev server proxies the API and Socket.IO to the FastAPI backend on :8000.
export default defineConfig({
  plugins: [react()],
  server: {
    port: 5173,
    proxy: {
      "/api": "http://localhost:8000",
      "/ws": { target: "http://localhost:8000", ws: true },
    },
  },
  build: { chunkSizeWarningLimit: 1200 },
});
