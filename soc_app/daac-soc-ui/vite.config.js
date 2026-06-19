import { defineConfig } from 'vite'
import react from '@vitejs/plugin-react'

export default defineConfig({
  plugins: [react()],
  server: {
    proxy: {
      '/api': {
        target: 'https://10.200.131.63:9200',
        changeOrigin: true,
        secure: false,
        rewrite: (path) => path.replace(/^\/api/, ''),
        headers: {
          Authorization: 'Basic ' + btoa('soc-reader:SocReader2026!')
        }
      },
      '/api-state': {
        target: 'http://localhost:8080',
        changeOrigin: true
      }
    }
  }
})
