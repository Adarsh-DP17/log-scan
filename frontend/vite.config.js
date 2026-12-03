import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";

// In development, the browser calls /api/... on the Vite server (port 5173),
// and Vite forwards it to FastAPI on port 8000 with the /api prefix removed.
// Same origin for the browser = no CORS setup needed. nginx does the same in Docker.
export default defineConfig({
  plugins: [react()],
  build: {
    chunkSizeWarningLimit: 5000, // the Plotly chunk is big by nature; it is lazy-loaded
  },
  server: {
    port: 5173,
    proxy: {
      "/api": {
        target: process.env.API_URL || "http://localhost:8000",
        changeOrigin: true,
        rewrite: (path) => path.replace(/^\/api/, ""),
      },
    },
  },
});
