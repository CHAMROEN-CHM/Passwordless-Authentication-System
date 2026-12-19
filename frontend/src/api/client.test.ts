import { afterEach, beforeEach, describe, expect, it, vi, type Mock } from 'vitest'
import { ApiError, apiRequest, fetchKeycloakJwks } from './client.ts'

const TOKEN = 'eyJhbGciOiJSUzI1NiJ9.secret-access-token-value.signature'
let fetchMock: Mock<(input: URL, init: RequestInit) => Promise<Response>>

function json(status: number, body: unknown): Response {
  return new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json' } })
}

function lastCall(): { url: URL; init: RequestInit; headers: Headers } {
  const [url, init] = fetchMock.mock.calls.at(-1)!
  return { url, init, headers: init.headers as Headers }
}

async function failure(promise: Promise<unknown>): Promise<ApiError> {
  try {
    await promise
  } catch (error) {
    expect(error).toBeInstanceOf(ApiError)
    return error as ApiError
  }
  throw new Error('expected the request to fail')
}

beforeEach(() => {
  fetchMock = vi.fn()
  vi.stubGlobal('fetch', fetchMock)
})

afterEach(() => {
  vi.useRealTimers()
  vi.unstubAllGlobals()
})

describe('apiRequest: what is sent', () => {
  it('sends to the configured API origin with cookies, redirects, caching and Referer all switched off', async () => {
    fetchMock.mockResolvedValue(json(200, { ok: true }))
    await expect(apiRequest({ method: 'GET', path: '/api/v1/me', accessToken: TOKEN })).resolves.toEqual({ ok: true })

    const { url, init, headers } = lastCall()
    expect(url.href).toBe('http://localhost:8010/api/v1/me')
    expect(init).toMatchObject({
      method: 'GET',
      mode: 'cors',
      credentials: 'omit',
      redirect: 'error',
      cache: 'no-store',
      referrerPolicy: 'no-referrer',
    })
    expect(init.body).toBeUndefined()
    expect(headers.get('Authorization')).toBe(`Bearer ${TOKEN}`)
    expect(headers.get('Accept')).toBe('application/json')
    expect(headers.get('Content-Type')).toBeNull()
  })

  it('sends no Authorization header when no token is given', async () => {
    fetchMock.mockResolvedValue(json(200, {}))
    await apiRequest({ method: 'POST', path: '/api/v1/invitations/redeem', json: { token: 'x' } })
    const { init, headers } = lastCall()
    expect(headers.has('Authorization')).toBe(false)
    expect(headers.get('Content-Type')).toBe('application/json')
    expect(init.body).toBe('{"token":"x"}')
  })

  it.each([
    'https://evil.example/api/v1/me',
    '//evil.example/api/v1/me',
    '/api/v1/../admin',
    '/api/v1/me?x=1',
    '/api/v1/me#x',
    '/api/v2/me',
    '/health',
    'api/v1/me',
  ])('refuses the path %j before sending anything', async (path) => {
    await expect(apiRequest({ method: 'GET', path, accessToken: TOKEN })).rejects.toThrow(/fixed \/api\/v1/)
    expect(fetchMock).not.toHaveBeenCalled()
  })
})

describe('apiRequest: how answers are mapped', () => {
  it.each([
    [401, 'unauthorized'],
    [403, 'forbidden'],
    [404, 'not_found'],
    [410, 'gone'],
    [413, 'payload_too_large'],
    [422, 'invalid_request'],
    [429, 'rate_limited'],
    [503, 'unavailable'],
    [500, 'server_error'],
    [502, 'server_error'],
    [400, 'unexpected_response'],
    [418, 'unexpected_response'],
  ])('HTTP %i becomes %j', async (status, kind) => {
    fetchMock.mockResolvedValue(json(status, { detail: 'Some server text' }))
    const error = await failure(apiRequest({ method: 'GET', path: '/api/v1/me', accessToken: TOKEN }))
    expect(error).toMatchObject({ kind, status, code: null })
    expect(error.message).not.toContain('Some server text')
  })

  it('keeps the short machine-readable code of a 409', async () => {
    fetchMock.mockResolvedValue(json(409, { detail: 'sign_in_again' }))
    const error = await failure(apiRequest({ method: 'POST', path: '/api/v1/activation', accessToken: TOKEN }))
    expect(error).toMatchObject({ kind: 'conflict', status: 409, code: 'sign_in_again' })
  })

  it.each([
    ['free text', { detail: 'Something <b>odd</b> happened' }],
    ['a list', { detail: [{ msg: 'x' }] }],
    ['an over-long code', { detail: 'a'.repeat(65) }],
    ['no detail', {}],
  ])('drops a 409 detail that is %s', async (_label, body) => {
    fetchMock.mockResolvedValue(json(409, body))
    const error = await failure(apiRequest({ method: 'POST', path: '/api/v1/activation', accessToken: TOKEN }))
    expect(error).toMatchObject({ kind: 'conflict', code: null })
  })

  it('handles a non-JSON error body (e.g. a plain-text 500)', async () => {
    fetchMock.mockResolvedValue(new Response('Internal Server Error', { status: 500 }))
    const error = await failure(apiRequest({ method: 'GET', path: '/api/v1/me', accessToken: TOKEN }))
    expect(error).toMatchObject({ kind: 'server_error', status: 500 })
  })

  it('treats a 200 that is not JSON as an unexpected response', async () => {
    fetchMock.mockResolvedValue(new Response('<html>', { status: 200 }))
    const error = await failure(apiRequest({ method: 'GET', path: '/api/v1/me', accessToken: TOKEN }))
    expect(error).toMatchObject({ kind: 'unexpected_response', status: 200 })
  })

  it('returns undefined for 204 No Content', async () => {
    fetchMock.mockResolvedValue(new Response(null, { status: 204 }))
    await expect(apiRequest({ method: 'POST', path: '/api/v1/activation', accessToken: TOKEN })).resolves.toBeUndefined()
  })

  // Step 3.7: the backend asks for a recent sign-in (RFC 9470) with a 401 and this challenge - which is NOT an ended
  // session. Any other 401 still is.
  const CHALLENGE = 'Bearer error="insufficient_user_authentication", error_description="A recent sign-in is required", max_age=300'
  const unauthorized = (headers: Record<string, string>) =>
    new Response(JSON.stringify({ detail: 'Some server text' }), { status: 401, headers: { 'Content-Type': 'application/json', ...headers } })

  it('a 401 with the RFC 9470 step-up challenge becomes "step_up_required"', async () => {
    fetchMock.mockResolvedValue(unauthorized({ 'WWW-Authenticate': CHALLENGE }))
    const error = await failure(apiRequest({ method: 'DELETE', path: '/api/v1/me/passkeys/abc', accessToken: TOKEN }))
    expect(error).toMatchObject({ kind: 'step_up_required', status: 401, code: null })
    expect(error.message).not.toContain('Some server text')
  })

  it.each([
    ['no challenge', {}],
    ['an invalid_token challenge', { 'WWW-Authenticate': 'Bearer error="invalid_token"' }],
    ['the error name only in the description', { 'WWW-Authenticate': 'Bearer error_description="insufficient_user_authentication"' }],
    ['a look-alike error name', { 'WWW-Authenticate': 'Bearer error="xinsufficient_user_authentication"' }],
  ])('any other 401 (%s) stays "unauthorized" - the session ends', async (_label, headers) => {
    fetchMock.mockResolvedValue(unauthorized(headers))
    const error = await failure(apiRequest({ method: 'DELETE', path: '/api/v1/me/passkeys/abc', accessToken: TOKEN }))
    expect(error).toMatchObject({ kind: 'unauthorized', status: 401 })
  })

  it('the step-up challenge on a status other than 401 changes nothing', async () => {
    fetchMock.mockResolvedValue(new Response(null, { status: 403, headers: { 'WWW-Authenticate': CHALLENGE } }))
    const error = await failure(apiRequest({ method: 'DELETE', path: '/api/v1/me/passkeys/abc', accessToken: TOKEN }))
    expect(error.kind).toBe('forbidden')
  })

  it('sends a DELETE with no body and no Content-Type, and returns undefined for its 204', async () => {
    fetchMock.mockResolvedValue(new Response(null, { status: 204 }))
    await expect(apiRequest({ method: 'DELETE', path: '/api/v1/me/passkeys/abc', accessToken: TOKEN })).resolves.toBeUndefined()
    const { init, headers } = lastCall()
    expect(init.method).toBe('DELETE')
    expect(init.body).toBeUndefined()
    expect(headers.get('Content-Type')).toBeNull()
    expect(headers.get('Authorization')).toBe(`Bearer ${TOKEN}`)
  })

  it('reports a failed fetch (offline, CORS, refused redirect) as "network", without its message', async () => {
    fetchMock.mockRejectedValue(new TypeError(`Failed to fetch http://localhost:8010 with ${TOKEN}`))
    const error = await failure(apiRequest({ method: 'GET', path: '/api/v1/me', accessToken: TOKEN }))
    expect(error).toMatchObject({ kind: 'network', status: null })
    expect(error.message).not.toContain(TOKEN)
  })
})

describe('apiRequest: timeouts and cancelling', () => {
  function hangUntilAborted() {
    fetchMock.mockImplementation(
      (_url, init) =>
        new Promise((_resolve, reject) => {
          init.signal!.addEventListener('abort', () => reject(new DOMException('Aborted', 'AbortError')))
        }),
    )
  }

  it('gives up after the timeout', async () => {
    vi.useFakeTimers()
    hangUntilAborted()
    const pending = failure(apiRequest({ method: 'GET', path: '/api/v1/me', accessToken: TOKEN, timeoutMs: 1000 }))
    await vi.advanceTimersByTimeAsync(1000)
    expect(await pending).toMatchObject({ kind: 'timeout' })
  })

  it('stops when the caller cancels', async () => {
    hangUntilAborted()
    const controller = new AbortController()
    const pending = failure(apiRequest({ method: 'GET', path: '/api/v1/me', accessToken: TOKEN, signal: controller.signal }))
    controller.abort()
    expect(await pending).toMatchObject({ kind: 'aborted' })
  })

  it('does not even start when the caller has already cancelled', async () => {
    hangUntilAborted()
    const controller = new AbortController()
    controller.abort()
    const error = await failure(apiRequest({ method: 'GET', path: '/api/v1/me', accessToken: TOKEN, signal: controller.signal }))
    expect(error.kind).toBe('aborted')
    expect(fetchMock).not.toHaveBeenCalled()
  })
})

describe('ApiError never carries the access token', () => {
  it.each([401, 403, 409, 500, 503])('HTTP %i', async (status) => {
    fetchMock.mockResolvedValue(json(status, { detail: TOKEN }))
    const error = await failure(apiRequest({ method: 'GET', path: '/api/v1/me', accessToken: TOKEN }))
    const everything = [error.message, String(error), error.stack ?? '', JSON.stringify(error), JSON.stringify(Object.values(error))]
    for (const text of everything) expect(text).not.toContain('secret-access-token-value')
  })
})

describe('fetchKeycloakJwks: the one request for Keycloak public keys (ID-token check)', () => {
  it('GETs exactly the configured realm JWKS: no credentials, token, redirects, cache or Referer', async () => {
    fetchMock.mockResolvedValue(json(200, { keys: [] }))

    expect(await fetchKeycloakJwks()).toEqual({ keys: [] })
    expect(fetchMock).toHaveBeenCalledTimes(1)
    const { url, init, headers } = lastCall()
    expect(url.href).toBe('http://localhost:8080/realms/accesshub/protocol/openid-connect/certs')
    expect(init.method).toBe('GET')
    expect(init.body).toBeUndefined()
    expect(headers.has('Authorization')).toBe(false)
    expect(init).toMatchObject({ mode: 'cors', credentials: 'omit', redirect: 'error', cache: 'no-store', referrerPolicy: 'no-referrer' })
  })

  it('takes no address at all (nothing can point it elsewhere)', () => {
    expect(fetchKeycloakJwks.length).toBe(0) // the only parameter is the optional timeout
  })

  it.each([
    [404, 'not_found'],
    [500, 'server_error'],
    [503, 'unavailable'],
  ] as const)('maps HTTP %i to %s', async (status, kind) => {
    fetchMock.mockResolvedValue(json(status, { error: 'KEYCLOAK-TEXT-not-kept' }))
    const error = await failure(fetchKeycloakJwks())
    expect(error.kind).toBe(kind)
    expect(String(error)).not.toContain('KEYCLOAK-TEXT')
  })

  it('treats a 200 that is not JSON as an unexpected response', async () => {
    fetchMock.mockResolvedValue(new Response('<html>not json</html>', { status: 200 }))
    expect((await failure(fetchKeycloakJwks())).kind).toBe('unexpected_response')
  })

  it('reports a failed fetch as "network", without its message', async () => {
    fetchMock.mockRejectedValue(new TypeError('NETWORK-DETAIL-not-kept'))
    const error = await failure(fetchKeycloakJwks())
    expect(error.kind).toBe('network')
    expect(String(error)).not.toContain('NETWORK-DETAIL')
  })

  it('gives up after the timeout', async () => {
    vi.useFakeTimers()
    fetchMock.mockImplementation(
      (_url, init) =>
        new Promise((_resolve, reject) => {
          init.signal!.addEventListener('abort', () => reject(new DOMException('Aborted', 'AbortError')))
        }),
    )
    const pending = failure(fetchKeycloakJwks(1000))
    await vi.advanceTimersByTimeAsync(1000)
    expect((await pending).kind).toBe('timeout')
  })
})
