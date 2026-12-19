// canonicalAddress (dev server only): the portal always runs on http://localhost:5173.
//
// Why it exists
//   Keycloak accepts exactly ONE return address for the portal: http://localhost:5173/auth/callback. The portal builds
//   that address from the page it is running on (src/auth/oidc.ts). The dev server listens on 127.0.0.1 only, so Vite
//   prints "Local: http://127.0.0.1:5173/" - and a portal opened through that link sent
//   redirect_uri=http://127.0.0.1:5173/auth/callback, which Keycloak refused ("Invalid parameter: redirect_uri").
//   127.0.0.1 and localhost reach the same server, so this middleware sends every request that arrives as
//   127.0.0.1:5173 to the SAME path on http://localhost:5173, before anything else runs. The browser keeps the part
//   after "#" across the redirect, so invitation links keep working.
//
// Security
//   * The target origin is fixed. Only the request's path and query string are appended, as text - never resolved with
//     new URL(), which would turn "//evil.example" into another site.
//   * Keycloak's rule is not loosened: it still accepts only the localhost address.
//   * 307 (temporary, not cached): nothing is remembered by the browser if this ever changes.
//   * `vite preview` is unchanged: the portal browser tests check that server directly on 127.0.0.1.

import type { IncomingMessage, ServerResponse } from 'node:http'
import type { Plugin } from 'vite'

/** Where a request should be sent instead, or null when it already uses the right address. */
export function canonicalLocation(host: string | undefined, url: string | undefined, port: number): string | null {
  if (host !== `127.0.0.1:${port}`) return null
  const path = url !== undefined && url.startsWith('/') ? url : '/'
  return `http://localhost:${port}${path}`
}

/** Connect middleware: requests to 127.0.0.1:<port> get a 307 to the same path on localhost:<port>. */
export function createCanonicalAddressMiddleware(port: number) {
  return (req: IncomingMessage, res: ServerResponse, next: () => void): void => {
    const location = canonicalLocation(req.headers.host, req.url, port)
    if (location === null) {
      next()
      return
    }
    res.statusCode = 307
    res.setHeader('Location', location)
    res.setHeader('Cache-Control', 'no-store')
    res.end()
  }
}

export function canonicalAddress(defaultPort: number): Plugin {
  return {
    name: 'accesshub:canonical-address',
    apply: 'serve',
    configureServer(server) {
      const port = server.config.server.port ?? defaultPort
      server.middlewares.use(createCanonicalAddressMiddleware(port))
    },
  }
}
