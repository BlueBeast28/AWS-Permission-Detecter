import { defineConfig, loadEnv } from 'vite';
import react from '@vitejs/plugin-react';

// The API base URL comes from VITE_API_BASE_URL (see .env.example).
// VITE_DEV_HOST lets Docker bind the dev server to 0.0.0.0 inside the container.
export default defineConfig(({ mode }) => {
  const env = loadEnv(mode, process.cwd(), '');
  return {
    plugins: [react()],
    server: {
      host: env.VITE_DEV_HOST || 'localhost',
      port: Number(env.VITE_DEV_PORT || 5173),
      strictPort: true,
    },
    preview: {
      port: 4173,
    },
    build: {
      outDir: 'dist',
      sourcemap: false,
    },
  };
});
