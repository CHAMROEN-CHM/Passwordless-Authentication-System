// @vitest-environment node
import { describe, expect, it } from 'vitest'
import {
  contentSecurityPolicy,
  hostingHeaders,
  metaContentSecurityPolicy,
  securityHeaders,
  staticSecurityHeaders,
} from '../security-headers.ts'

const LOCAL = { apiOrigin: 'http://localhost:8010', keycloakOrigin: 'http://localhost:8080' }
const NONCE = 'q1w2e3r4t5y6u7i8o9p0asdf'

const EXPECTED_HEADER_POLICY = [
  "default-src 'self'",
  "script-src 'self'",
  "style-src 'self'",
  "img-src 'self'",
  "font-src 'self'",
  "connect-src 'self' http://localhost:8010 http://localhost:8080",
  "frame-src 'none'",
  "worker-src 'none'",
  "object-src 'none'",
  "base-uri 'none'",
  "form-action 'none'",
  "frame-ancestors 'none'",
].join('; ')

function directives(policy: string): Map<string, string[]> {
  return new Map(
    policy.split('; ').map((part) => {
      const [name, ...values] = part.split(' ')
      return [name, values]
    }),
  )
}

describe('the production CSP header', () => {
  it('is exactly the approved policy', () => {
    expect(contentSecurityPolicy(LOCAL)).toBe(EXPECTED_HEADER_POLICY)
  })

  it('allows connections only to the portal itself, the API and Keycloak', () => {
    expect(directives(contentSecurityPolicy(LOCAL)).get('connect-src')).toEqual([
      "'self'",
      'http://localhost:8010',
      'http://localhost:8080',
    ])
  })
})

describe('no policy variant ever weakens the CSP', () => {
  const variants = {
    header: contentSecurityPolicy(LOCAL),
    meta: metaContentSecurityPolicy(LOCAL),
    dev: contentSecurityPolicy({ ...LOCAL, nonce: NONCE, devSocketOrigins: ['ws://localhost:5173'] }),
  }

  it.each(Object.entries(variants))('%s: no unsafe-*, wildcard, data:, blob: or bare scheme', (_name, policy) => {
    expect(policy).not.toMatch(/unsafe-|\*|data:|blob:|filesystem:|\shttps?:(?:\s|;|$)/)
  })

  it.each(Object.entries(variants))('%s: scripts and styles only from the portal (and the nonce in dev)', (name, policy) => {
    const extra = name === 'dev' ? [`'nonce-${NONCE}'`] : []
    expect(directives(policy).get('script-src')).toEqual(["'self'", ...extra])
    expect(directives(policy).get('style-src')).toEqual(["'self'", ...extra])
    expect(directives(policy).get('object-src')).toEqual(["'none'"])
    expect(directives(policy).get('base-uri')).toEqual(["'none'"])
    expect(directives(policy).get('frame-src')).toEqual(["'none'"])
  })
})

describe('the <meta> fallback', () => {
  it('omits frame-ancestors (browsers ignore it in <meta>), and is otherwise identical to the header', () => {
    const meta = metaContentSecurityPolicy(LOCAL)
    expect(meta).not.toContain('frame-ancestors')
    expect(meta).toBe(EXPECTED_HEADER_POLICY.replace("; frame-ancestors 'none'", ''))
  })
})

describe('the development policy', () => {
  it('adds the nonce to script-src and style-src only, and the hot-reload socket to connect-src', () => {
    const policy = directives(contentSecurityPolicy({ ...LOCAL, nonce: NONCE, devSocketOrigins: ['ws://localhost:5173'] }))
    const withNonce = [...policy].filter(([, values]) => values.includes(`'nonce-${NONCE}'`)).map(([name]) => name)
    expect(withNonce).toEqual(['script-src', 'style-src'])
    expect(policy.get('connect-src')).toContain('ws://localhost:5173')
    expect(policy.get('frame-ancestors')).toEqual(["'none'"])
  })
})

describe('injection safety', () => {
  it.each([
    'http://localhost:8010; script-src *',
    'http://localhost:8010 https://evil.example',
    "http://localhost:8010'",
    '*',
    'http://localhost:8010/path',
    'javascript:alert(1)',
    '',
  ])('refuses the origin %j', (apiOrigin) => {
    expect(() => contentSecurityPolicy({ ...LOCAL, apiOrigin })).toThrow()
  })

  it.each(["abc'; script-src *", 'short', 'has space in it xxxxxxxxxxxx', ''])('refuses the nonce %j', (nonce) => {
    expect(() => contentSecurityPolicy({ ...LOCAL, nonce })).toThrow()
  })

  it('accepts an IPv6 loopback origin', () => {
    expect(contentSecurityPolicy({ ...LOCAL, apiOrigin: 'http://[::1]:8010' })).toContain('http://[::1]:8010')
  })
})

describe('the other headers', () => {
  it('are the approved values', () => {
    expect(staticSecurityHeaders()).toEqual({
      'X-Content-Type-Options': 'nosniff',
      'X-Frame-Options': 'DENY',
      'Referrer-Policy': 'no-referrer',
      'Cross-Origin-Opener-Policy': 'same-origin',
      'Cross-Origin-Resource-Policy': 'same-origin',
      'Permissions-Policy':
        'camera=(), microphone=(), geolocation=(), payment=(), usb=(), publickey-credentials-create=(), publickey-credentials-get=()',
    })
  })

  it('the full set for a server of the built portal includes the CSP header', () => {
    expect(securityHeaders(LOCAL)).toEqual({ 'Content-Security-Policy': EXPECTED_HEADER_POLICY, ...staticSecurityHeaders() })
  })
})

describe('hostingHeaders (what the server of the built portal sends)', () => {
  it('pages: every security header, never stored', () => {
    expect(hostingHeaders(LOCAL, { https: false }).pages).toEqual({ ...securityHeaders(LOCAL), 'Cache-Control': 'no-store' })
  })

  it('assets: the same security headers, cached for a year (their names contain a content hash)', () => {
    expect(hostingHeaders(LOCAL, { https: false }).assets).toEqual({
      ...securityHeaders(LOCAL),
      'Cache-Control': 'public, max-age=31536000, immutable',
    })
  })

  it('adds HSTS only over https', () => {
    expect(hostingHeaders(LOCAL, { https: false }).pages).not.toHaveProperty('Strict-Transport-Security')
    const plan = hostingHeaders(LOCAL, { https: true })
    expect(plan.pages['Strict-Transport-Security']).toBe('max-age=31536000; includeSubDomains')
    expect(plan.assets['Strict-Transport-Security']).toBe('max-age=31536000; includeSubDomains')
  })
})
