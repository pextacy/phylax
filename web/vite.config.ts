import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";
import { resolve } from "node:path";

export default defineConfig({
  plugins: [react()],
  base: "./",
  build: {
    target: "es2022",
    // The post-quantum libraries (ML-DSA-87, ML-KEM-1024) and viem make one large shared chunk by design.
    chunkSizeWarningLimit: 4000,
    rollupOptions: {
      input: {
        index: resolve(__dirname, "index.html"),
        warden: resolve(__dirname, "warden.html"),
        vault: resolve(__dirname, "vault.html"),
        multisig: resolve(__dirname, "multisig.html"),
        seal: resolve(__dirname, "seal.html"),
        pro: resolve(__dirname, "pro.html"),
      },
    },
  },
  optimizeDeps: { esbuildOptions: { target: "es2022" } },
  server: { fs: { allow: [".."] } },
});
