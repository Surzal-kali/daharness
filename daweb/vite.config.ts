import { readFileSync } from 'node:fs'
import { resolve } from 'node:path'
import preact from '@preact/preset-vite'
import { defineConfig, loadEnv } from 'vite'

function readEnvFileKey(filePath: string, key: string): string {
  try {
    const content = readFileSync(filePath, 'utf8')
    for (const rawLine of content.split(/\r?\n/)) {
      const line = rawLine.trim()
      if (!line || line.startsWith('#')) continue
      const match = line.match(/^(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*)$/)
      if (!match || match[1] !== key) continue
      let value = match[2].trim()
      if (
        (value.startsWith('"') && value.endsWith('"')) ||
        (value.startsWith("'") && value.endsWith("'"))
      ) {
        value = value.slice(1, -1)
      }
      if (value) return value
    }
  } catch {
    // Missing or unreadable env file — skip silently.
  }
  return ''
}

function isLoopbackUrl(rawUrl: string): boolean {
  try {
    const { hostname } = new URL(rawUrl)
    return hostname === '127.0.0.1' || hostname === 'localhost' || hostname === '::1' || hostname === '[::1]'
  } catch {
    return false
  }
}

// https://vite.dev/config/
export default defineConfig(({ mode }) => {
  const localEnv = loadEnv(mode, process.cwd(), '')
  const gatewayTarget =
    process.env.DAHARNESS_GATEWAY_URL || localEnv.DAHARNESS_GATEWAY_URL || 'http://127.0.0.1:5000'

  // Keep GATEWAY_API_KEY and OPERATOR_API_KEY server-side inside Vite's
  // dev/preview proxy only — never expose them via VITE_* or import.meta.env.
  // Auto-fallback to the local repo .env or deb env file only on loopback.
  let gatewayApiKey = process.env.GATEWAY_API_KEY || localEnv.GATEWAY_API_KEY || ''
  let operatorApiKey = process.env.OPERATOR_API_KEY || localEnv.OPERATOR_API_KEY || ''
  if (isLoopbackUrl(gatewayTarget)) {
    if (!gatewayApiKey) {
      gatewayApiKey =
        readEnvFileKey(resolve(process.cwd(), '..', '.env'), 'GATEWAY_API_KEY') ||
        readEnvFileKey('/etc/daharness/daharness.env', 'GATEWAY_API_KEY')
    }
    if (!operatorApiKey) {
      operatorApiKey =
        readEnvFileKey(resolve(process.cwd(), '..', '.env'), 'OPERATOR_API_KEY') ||
        readEnvFileKey('/etc/daharness/daharness.env', 'OPERATOR_API_KEY')
    }
  }

  const baseHeaders = gatewayApiKey ? { 'X-API-Key': gatewayApiKey } : undefined
  const operatorHeaders =
    gatewayApiKey || operatorApiKey
      ? {
          ...(gatewayApiKey ? { 'X-API-Key': gatewayApiKey } : {}),
          ...(operatorApiKey ? { 'X-Operator-Key': operatorApiKey } : {}),
        }
      : undefined

  // Put /bridge/operator BEFORE /bridge so X-Operator-Key is only sent on
  // operator memory routes, never attached to ordinary bridge calls.
  const bridgeProxy = {
    '/bridge/operator': {
      target: gatewayTarget,
      changeOrigin: true,
      rewrite: (path: string) => path.replace(/^\/bridge/, ''),
      ...(operatorHeaders ? { headers: operatorHeaders } : {}),
    },
    '/bridge': {
      target: gatewayTarget,
      changeOrigin: true,
      rewrite: (path: string) => path.replace(/^\/bridge/, ''),
      ...(baseHeaders ? { headers: baseHeaders } : {}),
    },
  }

  return {
    devtools: {
      // Remove this `apply` property to enable devtools for build as well
      apply: 'serve',
    },
    plugins: [preact()],
    server: {
      proxy: bridgeProxy,
    },
    preview: {
      proxy: bridgeProxy,
    },
  }
})
