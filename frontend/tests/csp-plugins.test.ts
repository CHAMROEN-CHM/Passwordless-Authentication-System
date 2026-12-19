// @vitest-environment node
import type { IncomingMessage, ServerResponse } from 'node:http'
import { describe, expect, it } from 'vitest'
import {
  DEV_NONCE_PLACEHOLDER,
  buildCspMeta,
  createDevCspMiddleware,
  devCspNonce,
  devSocketOrigins,
  inlineCodeProblems,
  newNonce,
} from '../csp-plugins.ts'
import { contentSecurityPolicy, metaContentSecurityPolicy } from '../security-headers.ts'

const SOURCES = { apiOrigin: 'http://localhost:8010', keycloakOrigin: 'http://localhost:8080' }
const DEV_SOURCES = { ...SOURCES, devSocketOrigins: ['ws://localhost:5173'] }

// What Vite's dev server sends for index.html when `html.cspNonce` is set (shape taken from Vite 8.3.6).
const DEV_HTML = [
  '<!doctype html><html><head>',
  `<meta property="csp-nonce" nonce="${DEV_NONCE_PLACEHOLDER}" />`,
  `<script type="module" nonce="${DEV_NONCE_PLACEHOLDER}">import { injectIntoGlobalHook } from "/@react-refresh";</script>`,
  `<script type="module" src="/@vite/client" nonce="${DEV_NONCE_PLACEHOLDER}"></script>`,
  '</head><body><div id="root"></div>',
  `<script type="module" src="/src/main.tsx" nonce="${DEV_NONCE_PLACEHOLDER}"></script>`,
  '</body></html>',
].join('\n')

interface FakeResponse {
  res: ServerResponse
  headers: Map<string, unknown>
  body: () => unknown
}

function fakeResponse(): FakeResponse {
  const headers = new Map<string, unknown>()
  let body: unknown
  const res = {
    setHeader(name: string, value: unknown) {
      headers.set(name.toLowerCase(), value)
      return res
    },
    getHeader: (name: string) => headers.get(name.toLowerCase()),
    hasHeader: (name: string) => headers.has(name.toLowerCase()),
    removeHeader: (name: string) => void headers.delete(name.toLowerCase()),
    end(chunk?: unknown) {
      body = chunk
      return res
    },
  }
  return { res: res as unknown as ServerResponse, headers, body: () => body }
}

function fakeRequest(headers: Record<string, string>): IncomingMessage {
  return { headers: { ...headers } } as unknown as IncomingMessage
}

/** Runs the middleware, then answers the way Vite's HTML middleware does. */
function servePage(
  body: string | Buffer = DEV_HTML,
  type = 'text/html',
  requestHeaders: Record<string, string> = { 'sec-fetch-dest': 'document', accept: 'text/html' },
) {
  const req = fakeRequest(requestHeaders)
  const response = fakeResponse()
  let nextCalled = false
  createDevCspMiddleware(DEV_SOURCES)(req, response.res, () => {
    nextCalled = true
  })
  response.res.setHeader('Content-Type', type)
  response.res.setHeader('Cache-Control', 'no-cache')
  response.res.setHeader('Etag', 'W/"123-abc"')
  if (Buffer.isBuffer(body)) response.res.setHeader('Content-Length', String(body.length))
  response.res.end(body)
  const policy = String(response.headers.get('content-security-policy'))
  const nonce = /'nonce-([^']+)'/.exec(policy)?.[1]
  return { req, nextCalled, policy, nonce, headers: response.headers, body: response.body() }
}

describe('newNonce', () => {
  it('is 144 random bits as 24 base64 characters, accepted by the CSP builder', () => {
    const nonce = newNonce()
    expect(nonce).toMatch(/^[A-Za-z0-9+/]{24}$/)
    expect(() => contentSecurityPolicy({ ...SOURCES, nonce })).not.toThrow()
  })

  it('never repeats', () => {
    const values = new Set(Array.from({ length: 2000 }, newNonce))
    expect(values.size).toBe(2000)
  })
})

describe('the dev CSP middleware', () => {
  it('sends a strict CSP header with a fresh nonce and continues to Vite', () => {
    const page = servePage()
    expect(page.nextCalled).toBe(true)
    expect(page.nonce).toMatch(/^[A-Za-z0-9+/]{24}$/)
    expect(page.policy).toBe(contentSecurityPolicy({ ...DEV_SOURCES, nonce: page.nonce }))
    expect(page.policy).not.toContain('unsafe-')
  })

  it('puts the SAME nonce into every tag Vite injected, and leaves no placeholder behind', () => {
    const page = servePage()
    const html = String(page.body)
    expect(html).not.toContain(DEV_NONCE_PLACEHOLDER)
    expect(html.match(/nonce="([^"]+)"/g)).toEqual(Array(4).fill(`nonce="${page.nonce}"`))
  })

  it('uses a different nonce for every page load', () => {
    const nonces = new Set(Array.from({ length: 50 }, () => servePage().nonce))
    expect(nonces.size).toBe(50)
  })

  it('stops the browser from caching the page (a cached page would carry an old nonce)', () => {
    const page = servePage()
    expect(page.headers.get('cache-control')).toBe('no-store')
    expect(page.headers.has('etag')).toBe(false)
  })

  it('ignores If-None-Match on page requests, so they can never be answered with 304', () => {
    const page = servePage(DEV_HTML, 'text/html', { 'sec-fetch-dest': 'document', 'if-none-match': 'W/"123-abc"' })
    expect(page.req.headers['if-none-match']).toBeUndefined()
  })

  it('leaves conditional requests for scripts and styles alone', () => {
    const page = servePage('export {}', 'text/javascript', { 'sec-fetch-dest': 'script', 'if-none-match': 'W/"1"' })
    expect(page.req.headers['if-none-match']).toBe('W/"1"')
    expect(page.body).toBe('export {}')
    expect(page.headers.get('etag')).toBe('W/"123-abc"')
  })

  it('handles a Buffer body and keeps Content-Length correct', () => {
    const page = servePage(Buffer.from(DEV_HTML, 'utf8'))
    expect(String(page.body)).toContain(`nonce="${page.nonce}"`)
    expect(page.headers.get('content-length')).toBe(Buffer.byteLength(String(page.body)))
  })

  it('is a serve-only plugin that tells Vite to write the placeholder', () => {
    const plugin = devCspNonce(SOURCES, 5173)
    expect(plugin.apply).toBe('serve')
    expect((plugin.config as () => unknown)()).toEqual({ html: { cspNonce: DEV_NONCE_PLACEHOLDER } })
  })

  it("allows the hot-reload socket of the server's real port, under both local host names", () => {
    expect(devSocketOrigins(5173)).toEqual(['ws://localhost:5173', 'ws://127.0.0.1:5173'])
  })
})

// A production index.html as Vite 8 writes it.
const BUILT_HTML = [
  '<!doctype html><html lang="en"><head><meta charset="UTF-8" />',
  '<link rel="icon" type="image/svg+xml" href="/favicon.svg" />',
  '<meta name="referrer" content="no-referrer" />',
  '<script type="module" crossorigin src="/assets/index-AbC123.js"></script>',
  '<link rel="stylesheet" crossorigin href="/assets/index-DeF456.css">',
  '</head><body><div id="root"></div></body></html>',
].join('\n')

describe('inlineCodeProblems', () => {
  it('finds nothing in a clean production page', () => {
    expect(inlineCodeProblems(BUILT_HTML)).toEqual([])
  })

  it.each([
    ['<script>alert(1)</script>', 'inline <script> (a script tag without src)'],
    ['<script type="module">import "/x.js"</script>', 'inline <script> (a script tag without src)'],
    ['<style>body{}</style>', 'inline <style> element'],
    ['<div style="color:red">', 'style="..." attribute'],
    ['<img src="/x.png" onerror="alert(1)">', 'event handler attribute (on...=)'],
    ['<a href="javascript:alert(1)">', 'URL with the javascript scheme'],
  ])('finds %j', (snippet, problem) => {
    expect(inlineCodeProblems(BUILT_HTML.replace('</body>', `${snippet}</body>`))).toContain(problem)
  })
})

describe('buildCspMeta', () => {
  const plugin = buildCspMeta(SOURCES)
  const hook = plugin.transformIndexHtml as { order: string; handler: (html: string) => unknown }

  it('is build-only and runs on the final HTML', () => {
    expect(plugin.apply).toBe('build')
    expect(hook.order).toBe('post')
  })

  it('adds the CSP as the first <meta> in <head>, without frame-ancestors', () => {
    expect(hook.handler(BUILT_HTML)).toEqual([
      {
        tag: 'meta',
        attrs: { 'http-equiv': 'Content-Security-Policy', content: metaContentSecurityPolicy(SOURCES) },
        injectTo: 'head-prepend',
      },
    ])
  })

  it('fails the build when the page contains inline code', () => {
    expect(() => hook.handler(BUILT_HTML.replace('</body>', '<script>x()</script></body>'))).toThrow(/inline code/)
  })
})
