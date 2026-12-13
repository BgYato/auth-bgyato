import { defineConfig } from 'vite';
import react from '@vitejs/plugin-react';

export default defineConfig({
  plugins: [react()],
  server: {
    port: 5174,
    strictPort: true,
    // En desarrollo todo lo del servidor pasa por aquí: así el emisor (issuer) es http://localhost:5174
    proxy: {
      '/api': 'http://localhost:3002',
      '/oauth': 'http://localhost:3002',
      '/.well-known': 'http://localhost:3002',
    },
  },
});
