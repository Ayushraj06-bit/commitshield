import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";
import tailwindcss from "@tailwindcss/vite";

export default defineConfig({
  plugins: [react(), tailwindcss()],
  server: {
    // Same-origin /api in dev: http://backend:8000 inside Docker, localhost otherwise.
    proxy: { "/api": process.env.API_PROXY_TARGET ?? "http://localhost:8000" },
    // File events don't cross Windows bind mounts into Docker.
    watch: { usePolling: process.env.VITE_USE_POLLING === "true" },
    // "frontend" is this container's name on the compose network (used by UI screenshot checks).
    allowedHosts: ["frontend"],
  },
});
