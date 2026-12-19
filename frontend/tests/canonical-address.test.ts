// @vitest-environment node
import type { IncomingMessage, ServerResponse } from 'node:http'
import { describe, expect, it } from 'vitest'
import { canonicalAddress, canonicalLocation, createCanonicalAddressMiddleware } from '../canonical-address.ts'

const PORT = 5173

function run(host: string | undefined, url: string) {
  const headers = new Map<string, unknown>()
  const result = { statusCode: 200, ended: false, nextCalled: false, headers }
  const res = {
    set statusCode(value: number) {
      result.statusCode = value
    },
    setHeader(name: string, value: unknown) {
      headers.set(name.toLowerCase(), value)
    },
    end() {
      result.ended = true
    },
  } as unknown as ServerResponse
  const req = { headers: { host }, url } as unknown as IncomingMessage
  createCanonicalAddressMiddleware(PORT)(req, res, () => {
    result.nextCalled = true
  })
  return result
}

describe('canonicalLocation', () => {
  it('sends 127.0.0.1:5173 to the same path on localhost:5173 - the address Keycloak accepts', () => {
    expect(canonicalLocation('127.0.0.1:5173', '/', PORT)).toBe('http://localhost:5173/')
    expect(canonicalLocation('127.0.0.1:5173', '/auth/callback?code=x&state=y', PORT)).toBe(
      'http://localhost:5173/auth/callback?code=x&state=y',
    )
    expect(canonicalLocation('127.0.0.1:5173', '/invite', PORT)).toBe('http://localhost:5173/invite')
  })

  it('leaves the right address, and any other address, alone', () => {
    expect(canonicalLocation('localhost:5173', '/', PORT)).toBeNull()
    expect(canonicalLocation('127.0.0.1:9999', '/', PORT)).toBeNull()
    expect(canonicalLocation('evil.example:5173', '/', PORT)).toBeNull()
    expect(canonicalLocation(undefined, '/', PORT)).toBeNull()
  })

  it('never sends the browser to another site, whatever the path looks like', () => {
    for (const url of ['//evil.example/x', '/\\evil.example', 'http://evil.example/', 'evil.example', '', undefined]) {
      const location = canonicalLocation('127.0.0.1:5173', url, PORT)
      expect(location).not.toBeNull()
      expect(new URL(location as string).origin).toBe('http://localhost:5173')
    }
    expect(canonicalLocation('127.0.0.1:5173', 'http://evil.example/', PORT)).toBe('http://localhost:5173/')
  })
})

describe('the middleware', () => {
  it('answers 127.0.0.1 with a temporary, uncached redirect and stops there', () => {
    const result = run('127.0.0.1:5173', '/account')
    expect(result.statusCode).toBe(307)
    expect(result.headers.get('location')).toBe('http://localhost:5173/account')
    expect(result.headers.get('cache-control')).toBe('no-store')
    expect(result.ended).toBe(true)
    expect(result.nextCalled).toBe(false)
  })

  it('passes localhost requests on unchanged', () => {
    const result = run('localhost:5173', '/account')
    expect(result.nextCalled).toBe(true)
    expect(result.ended).toBe(false)
    expect(result.headers.size).toBe(0)
  })
})

describe('the plugin', () => {
  it('runs on the dev server only: the build and `vite preview` are not changed', () => {
    const plugin = canonicalAddress(PORT)
    expect(plugin.apply).toBe('serve')
    expect(plugin.configureServer).toBeTypeOf('function')
    expect(plugin).not.toHaveProperty('configurePreviewServer')
  })
})
