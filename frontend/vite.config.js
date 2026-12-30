import { defineConfig } from 'vite'
import react from '@vitejs/plugin-react'

// https://vite.dev/config/
export default defineConfig(({ mode }) => ({
  plugins: [react()],
  // "--mode demo" builds the browser demo for GitHub Pages, which serves it
  // under the repository's name. Other builds leave the demo code out.
  base: mode === 'demo' ? '/SentryWatch/' : '/',
  define: { __DEMO__: JSON.stringify(mode === 'demo') },
}))
