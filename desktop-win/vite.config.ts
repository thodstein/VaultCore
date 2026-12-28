import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";

// VaultCore desktop: Tauri ожидает статический dist/ и фиксированный порт dev-сервера.
export default defineConfig({
  plugins: [react()],
  clearScreen: false,
  server: {
    port: 1420,
    strictPort: true,
    host: "127.0.0.1",
  },
  build: {
    target: "es2021",
    outDir: "dist",
    emptyOutDir: true,
  },
});
