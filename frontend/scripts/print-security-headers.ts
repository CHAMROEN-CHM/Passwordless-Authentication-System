// Prints the HTTP headers the production web server must send for the built portal, generated from the
// SAME definition the dev server and `vite preview` use (security-headers.ts). Copy the output into the
// hosting configuration (nginx, Caddy, a CDN, ...). See docs/portal-security-headers.md.
//
// Usage (the four PORTAL_* variables are required in production, exactly as for `npm run build`):
//   PORTAL_API_URL=https://... PORTAL_KEYCLOAK_URL=https://... PORTAL_KEYCLOAK_REALM=... \
//   PORTAL_OIDC_CLIENT_ID=... npm run headers
// `npm run headers -- localhost` prints the local-stack version instead.
import { resolvePortalConfig } from '../portal-env.ts'
import { hostingHeaders } from '../security-headers.ts'

const mode = process.argv[2] ?? 'production'
const portal = resolvePortalConfig(mode, process.env)
const plan = hostingHeaders(
  { apiOrigin: portal.apiOrigin, keycloakOrigin: portal.keycloakOrigin },
  { https: mode === 'production' },
)

function section(title: string, headers: Record<string, string>): string {
  return [`# ${title}`, ...Object.entries(headers).map(([name, value]) => `${name}: ${value}`)].join('\n')
}

process.stdout.write(
  [
    section('index.html - for "/", every portal route (single-page app fallback) and error pages', plan.pages),
    section('/assets/* - content-hashed file names', plan.assets),
  ].join('\n\n') + '\n',
)
