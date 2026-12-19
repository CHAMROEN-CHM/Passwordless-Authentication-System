// /auth/callback end to end inside the portal: the REAL app in StrictMode, the REAL OIDC layer (oidc-client-ts,
// step 1), the REAL verifier (Web Crypto, step 2) and the REAL session (step 4). Only Keycloak is faked - its discovery
// document, token endpoint and JWKS, with RSA keys GENERATED here - and the AccessHub API's /me. Every token is built
// at runtime; no real token, key or credential is used.
import { act, fireEvent, render, screen, waitFor } from '@testing-library/react'
import type { INavigator } from 'oidc-client-ts'
import { StrictMode } from 'react'
import { afterEach, beforeAll, beforeEach, describe, expect, it, vi } from 'vitest'

const ISSUER = 'http://localhost:8080/realms/accesshub'
const CLIENT = 'accesshub-portal'
const SUBJECT = '00000000-0000-4000-8000-000000000001'
const ACCESS_TOKEN = `fake-access-token-${'0'.repeat(16)}`
const REFRESH_TOKEN = `fake-refresh-token-${'0'.repeat(16)}`
const CODE = `fake-authorization-code-${'0'.repeat(8)}`
const API = 'http://localhost:8010'
const ME = {
  type: 'employee',
  employee: {
    id: '00000000-0000-4000-8000-0000000000e1',
    first_name: 'Dana',
    last_name: 'Example',
    email: 'dana@example.test',
    job_title: null,
    department_id: null,
    status: 'active',
    created_at: '2026-11-01T09:00:00Z',
    activated_at: '2026-11-02T09:00:00Z',
    offboarded_at: null,
  },
  company: { id: '00000000-0000-4000-8000-0000000000c1', name: 'Example Company', slug: 'example', status: 'active' },
  roles: ['employee'],
  permissions: ['self:read'],
}
const DISCOVERY = {
  issuer: ISSUER,
  authorization_endpoint: `${ISSUER}/protocol/openid-connect/auth`,
  token_endpoint: `${ISSUER}/protocol/openid-connect/token`,
  end_session_endpoint: `${ISSUER}/protocol/openid-connect/logout`,
  jwks_uri: `${ISSUER}/protocol/openid-connect/certs`,
}

let keycloakKey: CryptoKeyPair
let attackerKey: CryptoKeyPair
let publicJwk: JsonWebKey

let sentNonce: string
let claimOverrides: Record<string, unknown>
let signingKey: () => CryptoKey
let tokenAnswer: (() => Promise<Response>) | null
let jwksAnswer: (() => Response) | null
let requests: { token: number; jwks: number }
let apiRequests: Array<{ path: string; authorization: string | null }>
let issued: string[]

function json(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json' } })
}

function b64url(bytes: Uint8Array): string {
  let binary = ''
  for (const byte of bytes) binary += String.fromCharCode(byte)
  return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '')
}

async function signedIdToken(): Promise<string> {
  const now = Math.floor(Date.now() / 1000)
  const claims = { iss: ISSUER, aud: CLIENT, azp: CLIENT, sub: SUBJECT, typ: 'ID', iat: now - 5, exp: now + 295, auth_time: now - 6, nonce: sentNonce, ...claimOverrides }
  const encode = (value: unknown) => b64url(new TextEncoder().encode(JSON.stringify(value)))
  const signingInput = `${encode({ alg: 'RS256', typ: 'JWT', kid: 'kc-key' })}.${encode(claims)}`
  const signature = await crypto.subtle.sign({ name: 'RSASSA-PKCS1-v1_5' }, signingKey(), new TextEncoder().encode(signingInput))
  return `${signingInput}.${b64url(new Uint8Array(signature))}`
}

async function fakeKeycloak(input: RequestInfo | URL, init?: RequestInit): Promise<Response> {
  const url = String(input instanceof Request ? input.url : input)
  if (url === `${API}/api/v1/me`) {
    apiRequests.push({ path: '/api/v1/me', authorization: new Headers(init?.headers).get('Authorization') })
    return json(ME)
  }
  if (url === `${ISSUER}/.well-known/openid-configuration`) return json(DISCOVERY)
  if (url === DISCOVERY.token_endpoint) {
    requests.token += 1
    if (tokenAnswer) return tokenAnswer()
    const idToken = await signedIdToken()
    issued.push(idToken)
    return json({ access_token: ACCESS_TOKEN, refresh_token: REFRESH_TOKEN, id_token: idToken, token_type: 'Bearer', expires_in: 300, scope: 'openid' })
  }
  if (url === DISCOVERY.jwks_uri) {
    requests.jwks += 1
    if (jwksAnswer) return jwksAnswer()
    return json({ keys: [{ kid: 'kc-key', kty: 'RSA', use: 'sig', alg: 'RS256', n: publicJwk.n, e: publicJwk.e }] })
  }
  throw new Error(`unexpected request in the test: ${url}`)
}

/** A fresh page load: new copies of every module (single-flight callback, user manager, key cache). */
async function freshModules() {
  vi.resetModules()
  const oidc = await import('../auth/oidc.ts')
  const { getConfig } = await import('../config.ts')
  return { oidc, getConfig }
}

/** Starts a sign-in the way the portal does and returns the callback address Keycloak would send back. */
async function startSignInAndGetCallback(returnTo = '/'): Promise<string> {
  const { oidc, getConfig } = await freshModules()
  let authUrl = ''
  const navigator: INavigator = {
    prepare: async () => ({ navigate: async ({ url }) => ((authUrl = url), { url }), close: () => {} }),
    callback: async () => {},
  }
  await oidc.startSignIn(returnTo, oidc.createUserManager(getConfig(), window.location.origin, navigator))
  const params = new URL(authUrl).searchParams
  sentNonce = params.get('nonce')!
  return `/auth/callback?${new URLSearchParams({ code: CODE, state: params.get('state')! })}`
}

/** Opens `address` as a new page load and renders the whole app in StrictMode. */
async function openPage(address: string) {
  window.history.replaceState(null, '', address)
  const oidc = await import('../auth/oidc.ts') // the same module copies the app will use
  const { default: App } = await import('../App.tsx')
  const view = render(
    <StrictMode>
      <App />
    </StrictMode>,
  )
  return { view, oidc }
}

async function failurePage() {
  return screen.findByRole('heading', { level: 1, name: 'Sign-in could not be completed' })
}

function everythingVisibleOrStored(): string {
  const dump = (s: Storage) => Array.from({ length: s.length }, (_, i) => `${s.key(i)}=${s.getItem(s.key(i)!)}`).join('\n')
  return [document.body.innerHTML, document.title, window.location.href, document.cookie, dump(window.localStorage), dump(window.sessionStorage)].join('\n')
}

function expectNoTokenAnywhere() {
  const everything = everythingVisibleOrStored()
  for (const secret of [ACCESS_TOKEN, REFRESH_TOKEN, CODE, ...issued]) expect(everything).not.toContain(secret)
}

beforeAll(async () => {
  const generate = () =>
    crypto.subtle.generateKey(
      { name: 'RSASSA-PKCS1-v1_5', modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: 'SHA-256' },
      true,
      ['sign', 'verify'],
    ) as Promise<CryptoKeyPair>
  ;[keycloakKey, attackerKey] = await Promise.all([generate(), generate()])
  publicJwk = await crypto.subtle.exportKey('jwk', keycloakKey.publicKey)
})

beforeEach(() => {
  claimOverrides = {}
  signingKey = () => keycloakKey.privateKey
  tokenAnswer = null
  jwksAnswer = null
  requests = { token: 0, jwks: 0 }
  apiRequests = []
  issued = []
  vi.stubGlobal('fetch', vi.fn(fakeKeycloak))
  for (const name of ['log', 'info', 'warn', 'error', 'debug'] as const) vi.spyOn(console, name)
})

afterEach(() => {
  for (const name of ['log', 'info', 'warn', 'error', 'debug'] as const) expect(console[name]).not.toHaveBeenCalled()
  vi.restoreAllMocks()
  vi.unstubAllGlobals()
  vi.doUnmock('../auth/oidc.ts')
  window.sessionStorage.clear()
  window.localStorage.clear()
  window.history.replaceState(null, '', '/')
})

describe('a successful callback', () => {
  it('exchanges the code, verifies the ID token, and continues to the stored return path - once, in StrictMode', async () => {
    const callback = await startSignInAndGetCallback('/')
    const entries = window.history.length
    const { oidc } = await openPage(callback)

    await waitFor(() => expect(window.location.pathname).toBe('/'))
    expect(await screen.findByRole('heading', { level: 1 })).toHaveTextContent(/passwordless identity/i)
    expect(window.location.search).toBe('')
    expect(window.history.length).toBe(entries) // the callback entry was REPLACED: Back never returns to it
    expect(requests).toEqual({ token: 1, jwks: 1 }) // one code exchange, one key fetch: StrictMode ran it ONCE
    expect((await oidc.userManager().getUser())?.access_token).toBe(ACCESS_TOKEN) // kept - in memory only
    // Step 4: the session asked the AccessHub API who this is - once, with the access token, and nothing else.
    await waitFor(() => expect(screen.getByRole('link', { name: 'Go to your account' })).toBeInTheDocument())
    expect(apiRequests).toEqual([{ path: '/api/v1/me', authorization: `Bearer ${ACCESS_TOKEN}` }])
  })

  it('a sign-in that returns to /account shows the account from /me', async () => {
    const callback = await startSignInAndGetCallback('/account')
    await openPage(callback)

    await waitFor(() => expect(window.location.pathname).toBe('/account'))
    expect(await screen.findByRole('heading', { level: 1, name: 'Your account' })).toBeInTheDocument()
    expect(await screen.findByText('dana@example.test')).toBeInTheDocument()
    expect(screen.getByText('Example Company')).toBeInTheDocument()
    expectNoTokenAnywhere()
  })

  it('leaves no token in storage, cookies, the address or the page, and no transaction behind', async () => {
    const callback = await startSignInAndGetCallback('/')
    await openPage(callback)
    await waitFor(() => expect(window.location.pathname).toBe('/'))

    expect(window.sessionStorage.length).toBe(0)
    expect(window.localStorage.length).toBe(0)
    expectNoTokenAnywhere()
  })

  it('shows a status while it works, without anything secret on the page', async () => {
    let answer!: (response: Response) => void
    tokenAnswer = () => new Promise<Response>((resolve) => (answer = resolve))
    const callback = await startSignInAndGetCallback('/')
    await openPage(callback)

    expect(await screen.findByRole('heading', { level: 1, name: 'Signing you in' })).toBeInTheDocument()
    expect(screen.getByRole('status')).toHaveTextContent('Checking your sign-in…')
    expect(window.location.href).toBe(`${window.location.origin}/auth/callback`) // code and state already gone
    expectNoTokenAnywhere()

    await waitFor(() => expect(requests.token).toBe(1)) // the code exchange has really been sent (after discovery)
    await act(async () => answer(json({ access_token: ACCESS_TOKEN, id_token: await signedIdToken(), token_type: 'Bearer', expires_in: 300 })))
    await waitFor(() => expect(window.location.pathname).toBe('/'))
  })
})

describe('an ID token that fails verification prevents the sign-in', () => {
  it.each<[string, () => void]>([
    ['an invalid signature (an attacker key with Keycloak key id)', () => (signingKey = () => attackerKey.privateKey)],
    ['a wrong issuer', () => (claimOverrides = { iss: 'http://localhost:8080/realms/other' })],
    ['a wrong audience', () => (claimOverrides = { aud: 'accesshub-api' })],
    ['a wrong azp', () => (claimOverrides = { azp: 'someone-else' })],
    ['an expired token', () => (claimOverrides = { iat: Math.floor(Date.now() / 1000) - 400, exp: Math.floor(Date.now() / 1000) - 120 })],
    ['a wrong nonce', () => (claimOverrides = { nonce: `other-transaction-nonce-${'0'.repeat(19)}` })],
  ])('%s: fixed message, no user kept, nothing stored', async (_label, arrange) => {
    arrange()
    const callback = await startSignInAndGetCallback('/')
    const { oidc } = await openPage(callback)

    await failurePage()
    expect(screen.getByRole('alert')).toHaveTextContent('This sign-in could not be completed safely')
    expect(await oidc.userManager().getUser()).toBeNull()
    expect(window.sessionStorage.length).toBe(0)
    expect(window.location.href).toBe(`${window.location.origin}/auth/callback`)
    expect(apiRequests).toEqual([]) // no session: the API was never asked
    expectNoTokenAnywhere()
  })
})

describe('a callback that cannot be completed', () => {
  it.each([
    ['an unknown state', () => `/auth/callback?code=${CODE}&state=${'f'.repeat(32)}`],
    ['only an unknown state', () => `/auth/callback?state=${'f'.repeat(32)}`],
    ['an error with an unknown state', () => `/auth/callback?error=access_denied&state=${'f'.repeat(32)}`],
  ])('%s: refused without any code exchange', async (_label, address) => {
    await startSignInAndGetCallback('/') // a real transaction exists - but this address does not match it
    await openPage(address())

    await failurePage()
    expect(screen.getByRole('alert')).toHaveTextContent('This sign-in could not be completed safely')
    expect(requests.token).toBe(0)
    expect(window.sessionStorage.length).toBe(0) // the tab's transactions are discarded too
  })

  // K21 (step 3.9): Keycloak's "Account updated" page links "Back to application" to this page with nothing in the
  // address. Any address without a state (the library refuses it before anything else) gets the same clean-up as any
  // failure, with a calm message instead of "not safely" - including a code without a state, which cannot belong to
  // any sign-in of this tab.
  it.each([
    ['nothing at all', '/auth/callback'],
    ['only parameters that are not an answer', '/auth/callback?kc_action_status=success'],
    ['a code but no state', `/auth/callback?code=${CODE}`],
  ])('%s (a "Back to application" link): no sign-in to finish, nothing exchanged, the tab cleaned', async (_label, address) => {
    await startSignInAndGetCallback('/') // even with a sign-in in progress in this tab
    const { oidc } = await openPage(address)

    expect(await screen.findByRole('heading', { level: 1, name: 'Sign in to continue' })).toBeInTheDocument()
    expect(screen.getByRole('status')).toHaveTextContent('There is no sign-in to finish here')
    expect(screen.getByRole('status')).toHaveTextContent('If you have just set up your passkey, you can now sign in with it.')
    expect(screen.queryByRole('alert')).toBeNull()
    expect(screen.getByRole('button', { name: 'Sign in' })).toBeEnabled()
    expect(screen.getByRole('link', { name: 'Go to the start page' })).toHaveAttribute('href', '/')
    expect(requests).toEqual({ token: 0, jwks: 0 })
    expect(apiRequests).toEqual([])
    expect(await oidc.userManager().getUser()).toBeNull()
    expect(window.sessionStorage.length).toBe(0) // the tab's transactions are discarded, exactly as on a failure
    expect(window.location.href).toBe(`${window.location.origin}/auth/callback`)
  })

  it('a replayed callback (the same address on a new page load) is refused, with no second code exchange', async () => {
    const callback = await startSignInAndGetCallback('/')
    const first = await openPage(callback)
    await waitFor(() => expect(window.location.pathname).toBe('/'))
    first.view.unmount()

    await freshModules() // a new page load
    const { oidc } = await openPage(callback)

    await failurePage()
    expect(requests.token).toBe(1)
    expect(await oidc.userManager().getUser()).toBeNull()
  })

  it("a Keycloak error (cancelled, expired or refused code): fixed message, never Keycloak's text", async () => {
    const callback = await startSignInAndGetCallback('/')
    const state = new URLSearchParams(callback.split('?')[1]).get('state')!
    await openPage(`/auth/callback?${new URLSearchParams({ error: 'access_denied', error_description: 'KEYCLOAK-TEXT-not-shown', state })}`)

    await failurePage()
    expect(screen.getByRole('alert')).toHaveTextContent('Sign-in was not completed')
    expect(document.body.textContent).not.toContain('KEYCLOAK-TEXT')
    expect(requests.token).toBe(0)
  })

  it('an expired authorization code (invalid_grant from the token endpoint): fixed message, nothing kept', async () => {
    tokenAnswer = async () => json({ error: 'invalid_grant', error_description: 'Code not valid' }, 400)
    const callback = await startSignInAndGetCallback('/')
    const { oidc } = await openPage(callback)

    await failurePage()
    expect(screen.getByRole('alert')).toHaveTextContent('Sign-in was not completed')
    expect(document.body.textContent).not.toContain('Code not valid')
    expect(await oidc.userManager().getUser()).toBeNull()
  })

  it('a network failure during the code exchange: fixed message', async () => {
    tokenAnswer = () => Promise.reject(new TypeError('NETWORK-DETAIL-not-shown'))
    const callback = await startSignInAndGetCallback('/')
    await openPage(callback)

    await failurePage()
    expect(screen.getByRole('alert')).toHaveTextContent('This sign-in could not be completed safely')
    expect(document.body.textContent).not.toContain('NETWORK-DETAIL')
  })

  it("Keycloak's keys cannot be fetched: \"can't reach the sign-in service\", and the tokens are discarded", async () => {
    jwksAnswer = () => json({ error: 'unavailable' }, 503)
    const callback = await startSignInAndGetCallback('/')
    const { oidc } = await openPage(callback)

    await failurePage()
    expect(screen.getByRole('alert')).toHaveTextContent("AccessHub can't reach the sign-in service right now")
    expect(await oidc.userManager().getUser()).toBeNull()
  })
})

describe('the failure page', () => {
  it('moves focus to its heading and offers "Sign in again" and the start page', async () => {
    await openPage(`/auth/callback?code=${CODE}&state=${'f'.repeat(32)}`)

    const heading = await failurePage()
    await waitFor(() => expect(document.activeElement).toBe(heading))
    expect(screen.getByRole('button', { name: 'Sign in again' })).toBeEnabled()
    expect(screen.getByRole('link', { name: 'Go to the start page' })).toHaveAttribute('href', '/')
  })

  it('"Sign in again" starts ONE new sign-in (double clicks included) that returns to the account page', async () => {
    vi.resetModules()
    const startSignIn = vi.fn(() => new Promise<void>(() => {})) // the browser is "leaving": never settles
    vi.doMock('../auth/oidc.ts', async (original) => ({ ...(await original<typeof import('../auth/oidc.ts')>()), startSignIn }))
    await openPage(`/auth/callback?code=${CODE}&state=${'f'.repeat(32)}`)
    await failurePage()

    const button = screen.getByRole('button', { name: 'Sign in again' })
    await act(async () => {
      fireEvent.click(button)
    })
    await act(async () => {
      fireEvent.click(screen.getByRole('button', { name: /Opening the sign-in page/ }))
    })
    expect(startSignIn).toHaveBeenCalledTimes(1)
    expect(startSignIn).toHaveBeenCalledWith('/account', undefined, { reauthenticate: false })
    expect(screen.getByRole('button', { name: /Opening the sign-in page/ })).toHaveAttribute('aria-disabled', 'true')
  })
})

describe('the other routes still work', () => {
  it.each([
    ['/', /passwordless identity/i],
    ['/invite', 'Open the link from your invitation e-mail'],
    ['/account', 'Sign in to see your account'],
    ['/no-such-page', 'Page not found'],
  ])('%s', async (address, heading) => {
    await freshModules()
    await openPage(address)

    expect(await screen.findByRole('heading', { level: 1 })).toHaveTextContent(heading)
    expect(requests).toEqual({ token: 0, jwks: 0 })
    expect(apiRequests).toEqual([])
  })
})
