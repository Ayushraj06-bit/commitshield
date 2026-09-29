import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";

export default defineConfig({
  plugins: [react()],
  server: {
    // Same-origin /api in dev: http://backend:8000 inside Docker, localhost otherwise.
    proxy: { "/api": process.env.API_PROXY_TARGET ?? "http://localhost:8000" },
    // File events don't cross Windows bind mounts into Docker.
    watch: { usePolling: process.env.VITE_USE_POLLING === "true" },
  },
});
