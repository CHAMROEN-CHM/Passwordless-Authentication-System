/// <reference types="vitest/config" />
import tailwindcss from '@tailwindcss/vite'
import react from '@vitejs/plugin-react'
import { defineConfig, loadEnv } from 'vite'
import { canonicalAddress } from './canonical-address.ts'
import { buildCspMeta, devCspNonce } from './csp-plugins.ts'
import { PORTAL_HOST, PORTAL_PORT, resolvePortalConfig } from './portal-env.ts'
import { toRawPortalConfig } from './src/portalConfig.ts'
import { hostingHeaders, staticSecurityHeaders } from './security-headers.ts'

// https://vite.dev/config/
export default defineConfig(({ mode }) => {
  // Validated here, so a wrong or missing value stops `npm run dev` / `npm run build` straight away.
  const portal = resolvePortalConfig(mode, loadEnv(mode, import.meta.dirname, 'PORTAL_'))
  const sources = { apiOrigin: portal.apiOrigin, keycloakOrigin: portal.keycloakOrigin }

  return {
    plugins: [
      canonicalAddress(PORTAL_PORT), // first: 127.0.0.1:5173 -> localhost:5173, the only address Keycloak accepts
      react(),
      tailwindcss(),
      devCspNonce(sources, PORTAL_PORT),
      buildCspMeta(sources),
    ],
    define: {
      __ACCESSHUB_PORTAL_CONFIG__: JSON.stringify(toRawPortalConfig(portal)),
    },
    build: {
      // Never turn small assets into data: URLs - the CSP only allows images and fonts from the portal itself.
      assetsInlineLimit: 0,
    },
    server: {
      host: PORTAL_HOST,
      port: PORTAL_PORT,
      // Fail instead of silently moving to 5174: OIDC redirect URIs registered in Keycloak
      // are exact, so a different port would break login (and must never be "fixed" with wildcards).
      strictPort: true,
      headers: staticSecurityHeaders(), // the CSP itself is added per request, with a fresh nonce
    },
    preview: {
      // Same address as the dev server: the login redirect URI is exactly http://localhost:5173/auth/callback.
      host: PORTAL_HOST,
      port: PORTAL_PORT,
      strictPort: true,
      headers: hostingHeaders(sources, { https: false }).pages, // local only: no-store for every file
    },
    test: {
      environment: 'jsdom',
      setupFiles: ['./src/test/setup.ts'],
    },
  }
})
