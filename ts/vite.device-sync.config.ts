import { defineConfig } from 'vite';

// A file of its own, so that apps without device sync do not load it.
export default defineConfig({
  build: {
    lib: { entry: 'src/device-sync/index.ts', formats: ['es'], fileName: () => 'device-sync.es.js' },
    outDir: 'dist',
    emptyOutDir: false,
  },
});
