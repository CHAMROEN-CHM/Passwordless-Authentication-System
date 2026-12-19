// The portal's HTTP security headers - ONE definition, used by:
//   * the dev server (npm run dev): every header, with a fresh CSP nonce per page load (csp-plugins.ts);
//   * `vite preview`: every header, no nonce (a production build contains no inline code);
//   * the production build: the CSP is also embedded as a <meta> tag, as a fallback;
//   * production hosting: docs/portal-security-headers.md lists what the real web server must send.
//
// There is deliberately no 'unsafe-inline', 'unsafe-eval' or wildcard anywhere.

export interface CspSources {
  /** The AccessHub API origin (the only place an access token is ever sent). */
  apiOrigin: string
  /** Keycloak's origin (OIDC discovery and the token endpoint). */
  keycloakOrigin: string
  /** Development only: a fresh random value per page load for the tags Vite injects. */
  nonce?: string
  /** Development only: the hot-reload WebSocket origins. */
  devSocketOrigins?: readonly string[]
}

// Strict shapes, so nothing can smuggle a ";" (a new directive) or a space (a new source) into the policy.
const ORIGIN = /^(?:https?|wss?):\/\/[A-Za-z0-9.-]+(?::\d{1,5})?$|^(?:https?|wss?):\/\/\[[0-9A-Fa-f:.]+\](?::\d{1,5})?$/
const NONCE = /^[A-Za-z0-9+/]{22,}={0,2}$/

function origin(value: string): string {
  if (!ORIGIN.test(value)) throw new Error('CSP: refusing a source that is not a plain origin')
  return value
}

export function cspDirectives(sources: CspSources): Array<[directive: string, values: string[]]> {
  if (sources.nonce !== undefined && !NONCE.test(sources.nonce)) throw new Error('CSP: malformed nonce')
  const nonce = sources.nonce === undefined ? [] : [`'nonce-${sources.nonce}'`]
  return [
    ['default-src', ["'self'"]],
    ['script-src', ["'self'", ...nonce]],
    ['style-src', ["'self'", ...nonce]],
    ['img-src', ["'self'"]],
    ['font-src', ["'self'"]],
    [
      'connect-src',
      [
        "'self'",
        origin(sources.apiOrigin),
        origin(sources.keycloakOrigin),
        ...(sources.devSocketOrigins ?? []).map(origin),
      ],
    ],
    ['frame-src', ["'none'"]], // no hidden iframes: OIDC silent renewal and session monitoring stay impossible
    ['worker-src', ["'none'"]],
    ['object-src', ["'none'"]],
    ['base-uri', ["'none'"]],
    ['form-action', ["'none'"]], // the portal never submits an HTML form anywhere
    ['frame-ancestors', ["'none'"]], // nobody may frame the portal (clickjacking) - works ONLY as an HTTP header
  ]
}

function serialize(directives: Array<[string, string[]]>): string {
  return directives.map(([name, values]) => `${name} ${values.join(' ')}`).join('; ')
}

/** The policy for the Content-Security-Policy HTTP header. */
export function contentSecurityPolicy(sources: CspSources): string {
  return serialize(cspDirectives(sources))
}

// Browsers ignore these in a <meta> CSP (and log a warning), so the meta copy leaves them out. That is why
// the HTTP header remains required in every environment.
const HEADER_ONLY_DIRECTIVES = new Set(['frame-ancestors', 'report-uri', 'report-to', 'sandbox'])

/** The policy for the <meta http-equiv="Content-Security-Policy"> fallback in the production build. */
export function metaContentSecurityPolicy(sources: Omit<CspSources, 'nonce' | 'devSocketOrigins'>): string {
  return serialize(cspDirectives(sources).filter(([name]) => !HEADER_ONLY_DIRECTIVES.has(name)))
}

/** Browser features the portal never uses. Passkey ceremonies happen on Keycloak's pages, never in the portal. */
export const PERMISSIONS_POLICY = [
  'camera=()',
  'microphone=()',
  'geolocation=()',
  'payment=()',
  'usb=()',
  'publickey-credentials-create=()',
  'publickey-credentials-get=()',
].join(', ')

/** Every header except the CSP (the dev server adds its CSP per request, with a nonce). */
export function staticSecurityHeaders(): Record<string, string> {
  return {
    'X-Content-Type-Options': 'nosniff',
    'X-Frame-Options': 'DENY', // older browsers' version of frame-ancestors 'none'
    'Referrer-Policy': 'no-referrer',
    'Cross-Origin-Opener-Policy': 'same-origin',
    'Cross-Origin-Resource-Policy': 'same-origin',
    'Permissions-Policy': PERMISSIONS_POLICY,
  }
}

/** The complete header set for a server that serves the built portal (vite preview, production). */
export function securityHeaders(sources: Omit<CspSources, 'nonce' | 'devSocketOrigins'>): Record<string, string> {
  return { 'Content-Security-Policy': contentSecurityPolicy(sources), ...staticSecurityHeaders() }
}

export interface HostingHeaders {
  /** index.html, sent for "/" and for EVERY portal route (/invite, /auth/callback, ...) and error page. */
  pages: Record<string, string>
  /** /assets/* - Vite puts a content hash in every file name, so these may be cached for a year. */
  assets: Record<string, string>
}

/**
 * Exactly what a web server hosting the built portal must send. `npm run headers` prints this for the
 * production configuration (docs/portal-security-headers.md); `vite preview` uses `pages` for everything.
 */
export function hostingHeaders(sources: Omit<CspSources, 'nonce' | 'devSocketOrigins'>, options: { https: boolean }): HostingHeaders {
  const base = securityHeaders(sources)
  // HSTS only makes sense (and is only honoured) over https; the local stack is plain http.
  const hsts: Record<string, string> = options.https ? { 'Strict-Transport-Security': 'max-age=31536000; includeSubDomains' } : {}
  return {
    pages: { ...base, ...hsts, 'Cache-Control': 'no-store' }, // a page may show personal data: never stored
    assets: { ...base, ...hsts, 'Cache-Control': 'public, max-age=31536000, immutable' },
  }
}
