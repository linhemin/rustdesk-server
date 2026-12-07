import { defineConfig } from 'vite';
import react from '@vitejs/plugin-react';

export default defineConfig({
  plugins: [react()],
  base: '/admin/',
  server: {
    proxy: { '/api': process.env.ADMIN_API_URL || 'http://127.0.0.1:21114' },
  },
  build: {
    // Fixed filenames are embedded by api_server.rs. No runtime CDN or Node server.
    rollupOptions: {
      output: {
        inlineDynamicImports: true,
        entryFileNames: 'assets/admin.js',
        assetFileNames: 'assets/admin.[ext]',
      },
    },
  },
});
