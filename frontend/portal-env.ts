// Where the portal's public settings come from (see src/portalConfig.ts for what they mean).
//
// 1. Environment variables PORTAL_API_URL, PORTAL_KEYCLOAK_URL, PORTAL_KEYCLOAK_REALM and PORTAL_OIDC_CLIENT_ID
//    always win when they are set.
// 2. Otherwise, in every mode EXCEPT "production", the local defaults below are used: they match the
//    docker-compose stack and scripts/keycloak_setup.py. Modes: "development" (npm run dev), "test" (Vitest),
//    "localhost" (npm run build:local / preview:local - a production-optimised build for this computer).
//    (Vite reserves the mode name "local" for its .env.local files.)
// 3. A production build (npm run build) has NO defaults: a missing value stops the build.
//
// Why not a committed `.env.development` file: the repository ignores every `.env.*` file because those hold
// secrets elsewhere, and weakening that rule for public values is not worth the risk. The `PORTAL_` prefix
// (instead of Vite's `VITE_`) also means no other environment variable can leak into the bundle: only the
// four validated values below are handed to the browser code.

import { parsePortalConfig, type PortalConfig, type RawPortalConfig } from './src/portalConfig.ts'

export const PORTAL_ENV_NAMES = {
  apiUrl: 'PORTAL_API_URL',
  keycloakUrl: 'PORTAL_KEYCLOAK_URL',
  keycloakRealm: 'PORTAL_KEYCLOAK_REALM',
  oidcClientId: 'PORTAL_OIDC_CLIENT_ID',
} as const satisfies Record<keyof RawPortalConfig, string>

export const LOCAL_DEFAULTS: Required<RawPortalConfig> = {
  apiUrl: 'http://localhost:8010',
  keycloakUrl: 'http://localhost:8080',
  keycloakRealm: 'accesshub',
  oidcClientId: 'accesshub-portal',
}

/** The portal's own address. OIDC redirect URIs registered in Keycloak are exact, so this never changes. */
export const PORTAL_HOST = '127.0.0.1' // never 0.0.0.0: the portal is not reachable from the network
export const PORTAL_PORT = 5173

export function resolvePortalConfig(mode: string, env: Record<string, string | undefined>): PortalConfig {
  const useLocalDefaults = mode !== 'production'
  const pick = (key: keyof RawPortalConfig): string | undefined => {
    const value = env[PORTAL_ENV_NAMES[key]]
    if (value !== undefined && value !== '') return value
    return useLocalDefaults ? LOCAL_DEFAULTS[key] : undefined
  }
  return parsePortalConfig(
    {
      apiUrl: pick('apiUrl'),
      keycloakUrl: pick('keycloakUrl'),
      keycloakRealm: pick('keycloakRealm'),
      oidcClientId: pick('oidcClientId'),
    },
    (key) => PORTAL_ENV_NAMES[key],
  )
}
