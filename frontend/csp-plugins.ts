// Two small Vite plugins that keep the portal's Content-Security-Policy strict everywhere.
//
// devCspNonce (dev server only)
//   In development, Vite injects inline code into the page: the React hot-reload preamble (<script>) and every
//   CSS file as a <style> element that changes on each edit. A strict CSP blocks inline code, and a hash cannot
//   follow CSS that keeps changing. Instead, every page load gets a FRESH cryptographically random nonce:
//   Vite writes a placeholder into each tag it injects (`html.cspNonce`), this middleware swaps the
//   placeholder for the new nonce and sends the matching CSP header. Vite's client reads the nonce from
//   <meta property="csp-nonce"> for the <style> elements it adds later during hot reload.
//   No 'unsafe-inline' and no 'unsafe-eval' are ever needed.
//
// buildCspMeta (production build only)
//   Fails the build if the final index.html contains ANY inline script, style or event handler (the
//   production CSP allows none), then embeds the CSP as a <meta> fallback.

import { randomBytes } from 'node:crypto'
import type { IncomingMessage, ServerResponse } from 'node:http'
import type { Plugin } from 'vite'
import { contentSecurityPolicy, metaContentSecurityPolicy, type CspSources } from './security-headers.ts'

/** Never a valid nonce (it contains "-"), so a page where it was not replaced is blocked, not opened. */
export const DEV_NONCE_PLACEHOLDER = 'ACCESSHUB-DEV-CSP-NONCE'

/** 18 random bytes = 144 bits from the OS CSPRNG, base64-encoded (24 characters, no padding). */
export function newNonce(): string {
  return randomBytes(18).toString('base64')
}

function isDocumentRequest(req: IncomingMessage): boolean {
  return req.headers['sec-fetch-dest'] === 'document' || (req.headers.accept ?? '').includes('text/html')
}

type DevSources = Omit<CspSources, 'nonce'>

/** Connect middleware: one new nonce per request, the same value in the header and in the HTML. */
export function createDevCspMiddleware(sources: DevSources) {
  return (req: IncomingMessage, res: ServerResponse, next: () => void): void => {
    const nonce = newNonce()
    // A page must never come from the browser cache: cached HTML would carry an OLD nonce that no longer
    // matches the header. Ignore conditional requests for pages, and send no ETag (see below).
    if (isDocumentRequest(req)) delete req.headers['if-none-match']
    res.setHeader('Content-Security-Policy', contentSecurityPolicy({ ...sources, nonce }))

    const originalEnd = res.end
    res.end = function patchedEnd(this: ServerResponse, ...args: unknown[]) {
      const type = String(res.getHeader('Content-Type') ?? '')
      const body = args[0]
      if (type.startsWith('text/html') && (typeof body === 'string' || Buffer.isBuffer(body))) {
        const html = (typeof body === 'string' ? body : body.toString('utf8')).replaceAll(DEV_NONCE_PLACEHOLDER, nonce)
        res.removeHeader('ETag')
        res.setHeader('Cache-Control', 'no-store')
        if (res.hasHeader('Content-Length')) res.setHeader('Content-Length', Buffer.byteLength(html))
        args[0] = html
      }
      return (originalEnd as (...a: unknown[]) => ServerResponse).apply(this, args)
    } as typeof res.end
    next()
  }
}

/** The dev server's hot-reload WebSocket origins (the browser may use either name for this computer). */
export function devSocketOrigins(port: number): string[] {
  return [`ws://localhost:${port}`, `ws://127.0.0.1:${port}`]
}

export function devCspNonce(sources: Omit<CspSources, 'nonce' | 'devSocketOrigins'>, defaultPort: number): Plugin {
  return {
    name: 'accesshub:dev-csp-nonce',
    apply: 'serve',
    config: () => ({ html: { cspNonce: DEV_NONCE_PLACEHOLDER } }),
    configureServer(server) {
      // The port the server really uses (normally 5173), so the CSP always allows its own hot-reload socket.
      const port = server.config.server.port ?? defaultPort
      server.middlewares.use(createDevCspMiddleware({ ...sources, devSocketOrigins: devSocketOrigins(port) }))
    },
  }
}

const INLINE_CODE_CHECKS: Array<[problem: string, pattern: RegExp]> = [
  ['inline <script> (a script tag without src)', /<script\b(?![^>]*\ssrc=)[^>]*>/i],
  ['inline <style> element', /<style\b/i],
  ['style="..." attribute', /<[^>]+\sstyle\s*=/i],
  ['event handler attribute (on...=)', /<[^>]+\son[a-z]+\s*=/i],
  ['URL with the javascript scheme', /javascript\s*:/i],
]

/** Every kind of inline code found in an HTML document (empty when there is none). */
export function inlineCodeProblems(html: string): string[] {
  return INLINE_CODE_CHECKS.filter(([, pattern]) => pattern.test(html)).map(([problem]) => problem)
}

export function buildCspMeta(sources: Omit<CspSources, 'nonce' | 'devSocketOrigins'>): Plugin {
  return {
    name: 'accesshub:build-csp-meta',
    apply: 'build',
    transformIndexHtml: {
      order: 'post', // runs on the final HTML, after Vite has added its script and stylesheet tags
      handler(html) {
        const problems = inlineCodeProblems(html)
        if (problems.length > 0) {
          throw new Error(`index.html contains inline code that the production CSP would block: ${problems.join(', ')}`)
        }
        return [
          {
            tag: 'meta',
            attrs: { 'http-equiv': 'Content-Security-Policy', content: metaContentSecurityPolicy(sources) },
            injectTo: 'head-prepend', // before any script or stylesheet, so it governs all of them
          },
        ]
      },
    },
  }
}
