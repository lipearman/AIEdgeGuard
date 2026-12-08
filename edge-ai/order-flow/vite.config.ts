import { defineConfig } from 'vite';

export default defineConfig({
  base: './',
  build: { outDir: '../api/app/static/order-flow', emptyOutDir: true },
});
