#!/bin/bash
set -e

APP_DIR="/home/wazuhadmin/daac-soc-ui"
mkdir -p "$APP_DIR"
cd "$APP_DIR"

# ==== 1. Source files ====

mkdir -p src/{components/{layout,shared,incidents},views,hooks,utils,styles}

cat > package.json << 'EOF'
{
  "name": "daac-soc-ui",
  "private": true,
  "version": "1.0.0",
  "type": "module",
  "scripts": {
    "build": "vite build"
  },
  "dependencies": {
    "axios": "^1.7.2",
    "date-fns": "^3.6.0",
    "lucide-react": "^0.379.0",
    "react": "^18.3.1",
    "react-dom": "^18.3.1",
    "react-router-dom": "^6.23.1",
    "recharts": "^2.12.7"
  },
  "devDependencies": {
    "@types/react": "^18.3.3",
    "@types/react-dom": "^18.3.0",
    "@vitejs/plugin-react": "^4.3.0",
    "vite": "^5.2.12"
  }
}
EOF

cat > vite.config.js << 'EOF'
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
        headers: { Authorization: 'Basic ' + btoa('soc-reader:SocReader2026!') }
      },
      '/api-state': { target: 'http://localhost:8080', changeOrigin: true }
    }
  }
})
EOF

cat > index.html << 'EOF'
<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>DAAC System — SOC Platform</title>
  <link rel="preconnect" href="https://fonts.googleapis.com" />
  <link href="https://fonts.googleapis.com/css2?family=Inter:wght@300;400;500;600;700&family=JetBrains+Mono:wght@400;500&display=swap" rel="stylesheet" />
</head>
<body><div id="root"></div><script type="module" src="/src/main.jsx"></script></body>
</html>
EOF

# (main.jsx, App.jsx, App.css, tokens.css, api.js, queries.js, useIncidentState.js, components, views ...)
# Due to length, the rest of the source files will be created by a Python script

echo "==> Source scaffold created."
