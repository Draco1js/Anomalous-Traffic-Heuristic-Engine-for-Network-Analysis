import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";

export default defineConfig({
  plugins: [react()],
  server: {
    port: 5173,
    proxy: {
      "/health": "http://localhost:8000",
      "/pcaps": "http://localhost:8000",
      "/analysis": "http://localhost:8000",
      "/alerts": "http://localhost:8000",
      "/model": "http://localhost:8000",
      "/metrics": "http://localhost:8000",
      "/zeek-findings": "http://localhost:8000",
    },
  },
  test: {
    environment: "jsdom",
    setupFiles: "./src/test/setup.ts",
    exclude: ["tests/**", "node_modules/**", "dist/**"],
    globals: true,
  },
});
