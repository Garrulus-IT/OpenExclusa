// SPDX-License-Identifier: AGPL-3.0-only

import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";

// Ein Einstieg: die Oberfläche im Browser (index.html). Die gebaute
// Oberfläche landet dort, wo das Programm sie per go:embed einbindet; alte
// Builds räumt tools/build vorher weg.
export default defineConfig({
  base: "./",
  plugins: [react()],
  build: {
    outDir: "../internal/webui/dist",
    emptyOutDir: false,
    sourcemap: false,
    // Relativ gebaut: Die Oberfläche passt unter jeden Basis-Pfad; der Server
    // setzt in index.html die absoluten Adressen ein (internal/server/basis.go).
    assetsInlineLimit: 0, // keine data:-URLs, passt zur strikten CSP
    rollupOptions: {
      input: { index: "index.html" },
    },
  },
  server: {
    proxy: { "/api": "http://127.0.0.1:8080" },
  },
});
