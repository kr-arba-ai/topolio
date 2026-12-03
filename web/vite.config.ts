import { defineConfig } from 'vite';
import react from '@vitejs/plugin-react';

// In development the Vite server (port 5173) forwards API and WebSocket
// traffic to the Rust server (port 8080). In production the Rust server
// serves the built files from web/dist itself.
export default defineConfig({
  plugins: [react()],
  server: {
    host: true, // listen on all interfaces so other machines can open the dev server
    proxy: {
      '/api': 'http://127.0.0.1:8080',
      '/ws': { target: 'ws://127.0.0.1:8080', ws: true },
    },
  },
  build: {
    // Readable stack traces in the browser; the simulation logic is on the server anyway.
    sourcemap: true,
  },
});
