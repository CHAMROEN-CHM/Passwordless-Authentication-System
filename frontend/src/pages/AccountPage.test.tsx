// The sign-in flow end to end inside the portal (step 3.6.3.4): the REAL app in StrictMode with the REAL OIDC library,
// ID-token verifier, session, router and pages. Faked: Keycloak - discovery, a token endpoint that serves the code
// grant AND the refresh grant (rotating refresh tokens, refusing a reused one, like the dev realm), and JWKS with RSA
// keys GENERATED here - and the AccessHub API (/me, /activation). Leaving the page for Keycloak (startSignIn /
// startSignOut) is replaced by recorders, because jsdom cannot navigate; the real ones are tested in oidc.test.ts.
// Every token is built at runtime and is obviously fake; no real token, key or credential is used.
import { act, fireEvent, render, screen, waitFor, within } from '@testing-library/react'
import type { INavigator } from 'oidc-client-ts'
import { StrictMode } from 'react'
import { afterEach, beforeAll, beforeEach, describe, expect, it, vi } from 'vitest'

const ISSUER = 'http://localhost:8080/realms/accesshub'
const API = 'http://localhost:8010'
const CLIENT = 'accesshub-portal'
const SUBJECT = '00000000-0000-4000-8000-000000000001'
const CODE = `fake-authorization-code-${'0'.repeat(8)}`
const DISCOVERY = {
  issuer: ISSUER,
  authorization_endpoint: `${ISSUER}/protocol/openid-connect/auth`,
  token_endpoint: `${ISSUER}/protocol/openid-connect/token`,
  end_session_endpoint: `${ISSUER}/protocol/openid-connect/logout`,
  jwks_uri: `${ISSUER}/protocol/openid-connect/certs`,
}
const IDS = ['00000000-0000-4000-8000-0000000000e1', '00000000-0000-4000-8000-0000000000c1', '00000000-0000-4000-8000-0000000000d1']
const EMPLOYEE_ME = {
  type: 'employee',
  employee: {
    id: IDS[0],
    first_name: 'Dana',
    last_name: 'Example',
    email: 'dana@example.test',
    job_title: 'Engineer',
    department_id: IDS[2],
    status: 'active',
    created_at: '2026-11-01T09:00:00Z',
    activated_at: '2026-11-02T09:00:00Z',
    offboarded_at: null,
  },
  company: { id: IDS[1], name: 'Example Company', slug: 'example-internal-slug', status: 'active' },
  roles: ['employee', 'company_admin'],
  permissions: ['self:read', 'employees:read'],
}
const ADMIN_ME = { type: 'platform_admin', employee: null, company: null, roles: ['platform_admin'], permissions: [] }
const SIGN_IN_FAILED = "AccessHub couldn't open the sign-in page. Please wait a moment, then try again."
// Step 3.7: what POST /me/passkeys/sync answers by default (public metadata; Keycloak credential ids are UUIDs).
const LAPTOP = { id: '0f1e2d3c-4b5a-4968-8776-655443322110', label: 'Work laptop', created_at: '2026-11-02T09:00:00Z' }
const PHONE = { id: '1a2b3c4d-5e6f-4071-8293-a4b5c6d7e8f9', label: 'Phone', created_at: null }
const TWO_PASSKEYS = { passkeys: [LAPTOP, PHONE], added: 0, removed: 0 }
const STEP_UP_CHALLENGE = 'Bearer error="insufficient_user_authentication", error_description="A recent sign-in is required", max_age=300'

const accessToken = (n: number) => `fake-access-token-${n}-${'0'.repeat(16)}`
const refreshToken = (n: number) => `fake-refresh-token-${n}-${'0'.repeat(16)}`

let keycloakKey: CryptoKeyPair
let publicJwk: JsonWebKey

let sentNonce: string
let authTime: number
let issuedCount: number
let currentRefresh: string | null
let usedRefresh: Set<string>
let grants: string[]
let refreshAnswer: (() => Response) | null
let secrets: string[]
let apiCalls: Array<{ method: string; path: string; authorization: string | null; body: string | null }>
let meAnswers: Array<() => Response>
let activationAnswers: Array<() => Response>
let syncAnswers: Array<() => Response>
let removeAnswers: Array<() => Response>
let signInCalls: unknown[][]
let signInBehaviour: () => Promise<void>
let signOutCalls: Array<{ tokensHeld: boolean }>

function json(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json' } })
}

function b64url(bytes: Uint8Array): string {
  let binary = ''
  for (const byte of bytes) binary += String.fromCharCode(byte)
  return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '')
}

async function signedIdToken(nonce: string | undefined): Promise<string> {
  const now = Math.floor(Date.now() / 1000)
  const claims = { iss: ISSUER, aud: CLIENT, azp: CLIENT, sub: SUBJECT, typ: 'ID', iat: now - 5, exp: now + 295, auth_time: authTime, ...(nonce ? { nonce } : {}) }
  const encode = (value: unknown) => b64url(new TextEncoder().encode(JSON.stringify(value)))
  const signingInput = `${encode({ alg: 'RS256', typ: 'JWT', kid: 'kc-key' })}.${encode(claims)}`
  const signature = await crypto.subtle.sign({ name: 'RSASSA-PKCS1-v1_5' }, keycloakKey.privateKey, new TextEncoder().encode(signingInput))
  return `${signingInput}.${b64url(new Uint8Array(signature))}`
}

/** Keycloak's token endpoint: the code grant, and the refresh grant with single-use, rotating refresh tokens. */
async function tokenEndpoint(body: URLSearchParams): Promise<Response> {
  const grant = body.get('grant_type') ?? ''
  grants.push(grant)
  if (grant === 'refresh_token') {
    if (refreshAnswer) return refreshAnswer()
    const presented = body.get('refresh_token') ?? ''
    if (presented !== currentRefresh || usedRefresh.has(presented)) return json({ error: 'invalid_grant', error_description: 'Token is not active' }, 400)
    usedRefresh.add(presented)
  }
  issuedCount += 1
  currentRefresh = refreshToken(issuedCount)
  const idToken = await signedIdToken(grant === 'authorization_code' ? sentNonce : undefined)
  secrets.push(accessToken(issuedCount), currentRefresh, idToken)
  return json({ access_token: accessToken(issuedCount), refresh_token: currentRefresh, id_token: idToken, token_type: 'Bearer', expires_in: 300, scope: 'openid profile email organization' })
}

async function fakeServers(input: RequestInfo | URL, init?: RequestInit): Promise<Response> {
  const url = String(input instanceof Request ? input.url : input)
  if (url === `${ISSUER}/.well-known/openid-configuration`) return json(DISCOVERY)
  if (url === DISCOVERY.jwks_uri) return json({ keys: [{ kid: 'kc-key', kty: 'RSA', use: 'sig', alg: 'RS256', n: publicJwk.n, e: publicJwk.e }] })
  if (url === DISCOVERY.token_endpoint) return tokenEndpoint(new URLSearchParams(String(init?.body)))
  if (url.startsWith(`${API}/api/v1/`)) {
    const path = new URL(url).pathname
    const method = init?.method ?? 'GET'
    apiCalls.push({ method, path, authorization: new Headers(init?.headers).get('Authorization'), body: init?.body == null ? null : String(init.body) })
    if (method === 'GET' && path === '/api/v1/me') return (meAnswers.shift() ?? (() => json(EMPLOYEE_ME)))()
    if (method === 'POST' && path === '/api/v1/activation') return (activationAnswers.shift() ?? (() => json({ status: 'active' })))()
    // Step 3.7: the account page's passkeys card.
    if (method === 'POST' && path === '/api/v1/me/passkeys/sync') return (syncAnswers.shift() ?? (() => json(TWO_PASSKEYS)))()
    if (method === 'DELETE' && path.startsWith('/api/v1/me/passkeys/')) {
      return (removeAnswers.shift() ?? (() => new Response(null, { status: 204 })))()
    }
  }
  throw new Error(`unexpected request in the test: ${url}`)
}

/** A fresh page load: new module copies, with leaving-for-Keycloak replaced by recorders. */
function freshModules() {
  vi.resetModules()
  vi.doMock('../auth/oidc.ts', async (original) => {
    const real = await original<typeof import('../auth/oidc.ts')>()
    return {
      ...real,
      startSignIn: vi.fn((...args: unknown[]) => {
        signInCalls.push(args)
        return signInBehaviour()
      }),
      startSignOut: vi.fn(async () => {
        signOutCalls.push({ tokensHeld: (await real.currentUser()) !== null })
        await real.discardSignIn() // what the real one does first; settling here = the person came Back
      }),
    }
  })
}

/** Starts a real sign-in transaction (as the portal would) and returns the callback address Keycloak would send back. */
async function callbackFor(returnTo: string): Promise<string> {
  const actual = await vi.importActual<typeof import('../auth/oidc.ts')>('../auth/oidc.ts')
  const { getConfig } = await import('../config.ts')
  let authUrl = ''
  const navigator: INavigator = {
    prepare: async () => ({ navigate: async ({ url }) => ((authUrl = url), { url }), close: () => {} }),
    callback: async () => {},
  }
  await actual.startSignIn(returnTo, actual.createUserManager(getConfig(), window.location.origin, navigator))
  const params = new URL(authUrl).searchParams
  sentNonce = params.get('nonce')!
  return `/auth/callback?${new URLSearchParams({ code: CODE, state: params.get('state')! })}`
}

async function openPage(address: string) {
  window.history.replaceState(null, '', address)
  const { default: App } = await import('../App.tsx')
  return render(
    <StrictMode>
      <App />
    </StrictMode>,
  )
}

/** Signs in through the real callback and waits for `returnTo` to show its first heading. */
async function signInAndOpen(returnTo = '/account') {
  freshModules()
  const view = await openPage(await callbackFor(returnTo))
  await waitFor(() => expect(window.location.pathname).toBe(returnTo))
  return view
}

async function heading(name: string | RegExp) {
  return screen.findByRole('heading', { level: 1, name }, { timeout: 3000 })
}

/** Step 3.7: the account page loads the passkeys right after the account itself - wait for that list. */
async function passkeyList() {
  return screen.findByRole('list', { name: 'Your passkeys' }, { timeout: 3000 })
}

async function tokensInMemory(): Promise<boolean> {
  const oidc = await import('../auth/oidc.ts') // the same module copy the app uses
  return (await oidc.currentUser()) !== null
}

function everythingVisibleOrStored(): string {
  const dump = (s: Storage) => Array.from({ length: s.length }, (_, i) => `${s.key(i)}=${s.getItem(s.key(i)!)}`).join('\n')
  return [document.body.innerHTML, document.title, window.location.href, document.cookie, dump(window.localStorage), dump(window.sessionStorage)].join('\n')
}

function expectNoTokenAnywhere() {
  const everything = everythingVisibleOrStored()
  for (const secret of [CODE, ...secrets]) expect(everything).not.toContain(secret)
}

beforeAll(async () => {
  keycloakKey = (await crypto.subtle.generateKey(
    { name: 'RSASSA-PKCS1-v1_5', modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: 'SHA-256' },
    true,
    ['sign', 'verify'],
  )) as CryptoKeyPair
  publicJwk = await crypto.subtle.exportKey('jwk', keycloakKey.publicKey)
})

beforeEach(() => {
  authTime = Math.floor(Date.now() / 1000) - 6
  issuedCount = 0
  currentRefresh = null
  usedRefresh = new Set()
  grants = []
  refreshAnswer = null
  secrets = []
  apiCalls = []
  meAnswers = []
  activationAnswers = []
  syncAnswers = []
  removeAnswers = []
  signInCalls = []
  signInBehaviour = () => new Promise<void>(() => {}) // the browser leaves for Keycloak
  signOutCalls = []
  vi.stubGlobal('fetch', vi.fn(fakeServers))
  for (const name of ['log', 'info', 'warn', 'error', 'debug'] as const) vi.spyOn(console, name)
})

afterEach(() => {
  for (const name of ['log', 'info', 'warn', 'error', 'debug'] as const) expect(console[name]).not.toHaveBeenCalled()
  vi.useRealTimers()
  vi.restoreAllMocks()
  vi.unstubAllGlobals()
  vi.doUnmock('../auth/oidc.ts')
  window.sessionStorage.clear()
  window.localStorage.clear()
  window.history.replaceState(null, '', '/')
})

describe('signing in: the account page is built from /me', () => {
  it("an active employee sees their own account - and nothing that is not theirs to see", async () => {
    await signInAndOpen('/account')

    expect(await heading('Your account')).toBeInTheDocument()
    expect(await screen.findByText('Dana Example')).toBeInTheDocument()
    expect(screen.getByText('dana@example.test')).toBeInTheDocument()
    expect(screen.getByText('Engineer')).toBeInTheDocument()
    expect(screen.getByText('Example Company')).toBeInTheDocument()
    expect(screen.getByText('Active')).toBeInTheDocument()
    const since = new Intl.DateTimeFormat(undefined, { dateStyle: 'long' }).format(new Date('2026-11-02T09:00:00Z'))
    expect(screen.getByText(since)).toBeInTheDocument()
    const roles = within(screen.getByRole('list', { name: 'Your roles' })).getAllByRole('listitem')
    expect(roles.map((item) => item.textContent)).toEqual(['employee', 'company_admin'])
    await passkeyList()
    const hiddenValues = [...IDS, 'example-internal-slug', 'employees:read', SUBJECT, LAPTOP.id, PHONE.id]
    for (const hidden of hiddenValues) expect(document.body.innerHTML).not.toContain(hidden)
    expect(document.title).toBe('Your account · AccessHub')

    expect(grants).toEqual(['authorization_code'])
    const bearer = `Bearer ${accessToken(1)}`
    expect(apiCalls).toEqual([
      { method: 'GET', path: '/api/v1/me', authorization: bearer, body: null },
      { method: 'POST', path: '/api/v1/me/passkeys/sync', authorization: bearer, body: null }, // step 3.7: no id sent
    ])
    expect(document.querySelector('input[type="password"]')).toBeNull()
    expectNoTokenAnywhere()
  })

  it('first sign-in after the invitation: /me 403 -> POST /activation (no body, the token only) -> /me -> the account', async () => {
    meAnswers = [() => json({ detail: 'Access denied' }, 403)]
    await signInAndOpen('/account')

    expect(await heading('Your account')).toBeInTheDocument()
    expect(await screen.findByText('dana@example.test')).toBeInTheDocument()
    await passkeyList()
    const bearer = `Bearer ${accessToken(1)}`
    expect(apiCalls).toEqual([
      { method: 'GET', path: '/api/v1/me', authorization: bearer, body: null },
      { method: 'POST', path: '/api/v1/activation', authorization: bearer, body: null },
      { method: 'GET', path: '/api/v1/me', authorization: bearer, body: null },
      { method: 'POST', path: '/api/v1/me/passkeys/sync', authorization: bearer, body: null },
    ])
    expectNoTokenAnywhere()
  })

  it.each([
    ['invitation_not_redeemed', 'Accept your invitation first', false],
    ['activation_window_expired', 'The time to finish setting up your account has run out', false],
    ['sign_in_again', 'Please sign in once more', true],
    ['passkey_missing', 'Create your passkey first', true],
    ['account_needs_review', 'Your account needs to be checked', false],
  ] as const)('activation refused (%s): its own message, no retry, tokens dropped', async (code, title, offersSignIn) => {
    meAnswers = [() => json({ detail: 'Access denied' }, 403)]
    activationAnswers = [() => json({ detail: code }, 409)]
    await signInAndOpen('/account')

    expect(await heading('Your account is not ready yet')).toBeInTheDocument()
    expect(screen.getByRole('alert')).toHaveTextContent(title)
    expect(document.body.textContent).not.toContain(code) // the code chooses the message; it is never shown
    expect(apiCalls.map((call) => `${call.method} ${call.path}`)).toEqual(['GET /api/v1/me', 'POST /api/v1/activation'])
    expect(await tokensInMemory()).toBe(false)
    expect(screen.getByRole('button', { name: 'Sign out' })).toBeInTheDocument()

    const signInAgain = screen.queryByRole('button', { name: 'Sign in again' })
    expect(signInAgain !== null).toBe(offersSignIn)
    if (signInAgain) {
      await act(async () => {
        fireEvent.click(signInAgain)
      })
      expect(signInCalls).toEqual([['/account', undefined, { reauthenticate: true }]]) // a fresh passkey check
    }
    expectNoTokenAnywhere()
  })

  it('a platform administrator: exactly the P6 message, no activation, and Sign out', async () => {
    meAnswers = [() => json(ADMIN_ME)]
    await signInAndOpen('/account')

    expect(await heading('Platform administrator')).toBeInTheDocument()
    expect(screen.getByRole('status')).toHaveTextContent('Platform administrator access is not available yet.')
    expect(apiCalls.map((call) => call.path)).toEqual(['/api/v1/me'])
    expect(await tokensInMemory()).toBe(false)
    expect(screen.getByRole('button', { name: 'Sign out' })).toBeInTheDocument()
  })

  it('activation answered 403: "Access denied"', async () => {
    meAnswers = [() => json({ detail: 'Access denied' }, 403)]
    activationAnswers = [() => json({ detail: 'Access denied' }, 403)]
    await signInAndOpen('/account')

    expect(await heading('Access denied')).toBeInTheDocument()
    expect(await tokensInMemory()).toBe(false)
  })

  it('an answer the portal does not understand: "Something went wrong", nothing of it shown, tokens dropped', async () => {
    meAnswers = [() => json({ type: 'employee', employee: '<b>SERVER-TEXT-not-shown</b>' })]
    await signInAndOpen('/account')

    expect(await heading('Something went wrong')).toBeInTheDocument()
    expect(document.body.innerHTML).not.toContain('SERVER-TEXT')
    expect(await tokensInMemory()).toBe(false)
    expect(screen.getByRole('button', { name: 'Sign in again' })).toBeInTheDocument()
  })

  it('30 minutes without activity: the page shows "Your session has ended" by itself, tokens gone', async () => {
    await signInAndOpen('/account')
    await screen.findByText('dana@example.test')
    await passkeyList() // nothing left in flight before the clock is faked
    vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout', 'Date'] })
    const session = await import('../auth/session.ts')
    await session.withAccessToken(async () => undefined) // restarts the 30 minutes on the fake clock

    await act(async () => {
      await vi.advanceTimersByTimeAsync(30 * 60 * 1000)
    })

    expect(screen.getByRole('heading', { level: 1, name: 'Your session has ended' })).toBeInTheDocument()
    expect(screen.queryByText('dana@example.test')).toBeNull()
    expect(await tokensInMemory()).toBe(false)
    expect(grants).toEqual(['authorization_code']) // ended - not renewed
  })

  it('AccessHub unreachable: a fixed message and "Try again", which then shows the account', async () => {
    meAnswers = [() => json({ detail: 'SERVER-TEXT-not-shown' }, 503)]
    await signInAndOpen('/account')

    expect(await screen.findByRole('alert')).toHaveTextContent("AccessHub can't be reached right now")
    expect(document.body.textContent).not.toContain('SERVER-TEXT')
    await act(async () => {
      fireEvent.click(screen.getByRole('button', { name: 'Try again' }))
    })

    expect(await screen.findByText('dana@example.test')).toBeInTheDocument()
    await passkeyList()
    expect(apiCalls.map((call) => `${call.method} ${call.path}`)).toEqual([
      'GET /api/v1/me', // answered 503
      'GET /api/v1/me', // "Try again"
      'POST /api/v1/me/passkeys/sync', // the passkeys card, only once the account is shown
    ])
  })
})

describe('renewal on demand, with the real library and rotating refresh tokens', () => {
  it('"Try again" 4 min 50 s later: ONE refresh first, then /me gets the NEW access token', async () => {
    meAnswers = [() => json({}, 503)]
    await signInAndOpen('/account')
    await screen.findByRole('button', { name: 'Try again' })
    vi.useFakeTimers({ toFake: ['Date'] })
    vi.setSystemTime(Date.now() + 290_000) // 10 s left of the 5-minute token

    await act(async () => {
      fireEvent.click(screen.getByRole('button', { name: 'Try again' }))
    })

    expect(await screen.findByText('dana@example.test')).toBeInTheDocument()
    await passkeyList()
    expect(grants).toEqual(['authorization_code', 'refresh_token'])
    // /me (503), /me after the renewal, then the passkeys card - with the renewed token too.
    expect(apiCalls.map((call) => call.authorization)).toEqual([`Bearer ${accessToken(1)}`, `Bearer ${accessToken(2)}`, `Bearer ${accessToken(2)}`])
    expectNoTokenAnywhere() // the rotated tokens are in memory only, too
  })

  it('two API calls at once share ONE refresh (Keycloak refuses a reused refresh token), and rotation continues', async () => {
    await signInAndOpen('/account')
    await screen.findByText('dana@example.test')
    await passkeyList() // the card's own call is done before the clock moves
    const session = await import('../auth/session.ts')
    vi.useFakeTimers({ toFake: ['Date'] })

    vi.setSystemTime(Date.now() + 290_000)
    const both = await Promise.all([session.withAccessToken(async (t) => t), session.withAccessToken(async (t) => t)])
    expect(both).toEqual([accessToken(2), accessToken(2)])
    expect(grants).toEqual(['authorization_code', 'refresh_token'])

    vi.setSystemTime(Date.now() + 290_000)
    expect(await session.withAccessToken(async (t) => t)).toBe(accessToken(3)) // used the ROTATED refresh token
    expect(grants).toEqual(['authorization_code', 'refresh_token', 'refresh_token'])
    expect(usedRefresh).toEqual(new Set([refreshToken(1), refreshToken(2)]))
  })

  it("a refused refresh ends the session: \"Your session has ended\", tokens gone, never Keycloak's text", async () => {
    meAnswers = [() => json({}, 503)]
    await signInAndOpen('/account')
    await screen.findByRole('button', { name: 'Try again' })
    vi.useFakeTimers({ toFake: ['Date'] })
    vi.setSystemTime(Date.now() + 290_000)
    refreshAnswer = () => json({ error: 'invalid_grant', error_description: 'KEYCLOAK-TEXT-not-shown' }, 400)

    await act(async () => {
      fireEvent.click(screen.getByRole('button', { name: 'Try again' }))
    })

    expect(await heading('Your session has ended')).toBeInTheDocument()
    expect(document.body.textContent).not.toContain('KEYCLOAK-TEXT')
    expect(await tokensInMemory()).toBe(false)
    expect(apiCalls).toHaveLength(1) // the /me of the expired session was never sent
    expect(screen.getByRole('button', { name: 'Sign in again' })).toBeInTheDocument()
  })
})

describe('your passkeys (step 3.7): only your own, through the backend, never an id on screen', () => {
  const ONLY_LAPTOP = { passkeys: [LAPTOP], added: 0, removed: 0 }
  const bearer = () => `Bearer ${accessToken(1)}`
  const calls = () => apiCalls.map((call) => `${call.method} ${call.path}`)

  async function openAccountWithPasskeys() {
    await signInAndOpen('/account')
    await screen.findByText('dana@example.test')
    return passkeyList()
  }

  async function click(name: string) {
    await act(async () => {
      fireEvent.click(screen.getByRole('button', { name }))
    })
  }

  it('lists each passkey by its label and date, with a Remove for each when there are two', async () => {
    const list = await openAccountWithPasskeys()

    const items = within(list).getAllByRole('listitem')
    const added = new Intl.DateTimeFormat(undefined, { dateStyle: 'long' }).format(new Date(LAPTOP.created_at))
    expect(items[0]).toHaveTextContent('Work laptop')
    expect(items[0]).toHaveTextContent(`Added ${added}`)
    expect(items[1]).toHaveTextContent('Phone')
    expect(items[1]).not.toHaveTextContent('Added')
    expect(screen.getByRole('button', { name: 'Remove Work laptop' })).toBeInTheDocument()
    expect(screen.getByRole('button', { name: 'Remove Phone' })).toBeInTheDocument()
    expect(document.body.innerHTML).not.toContain(LAPTOP.id)
    expect(document.body.innerHTML).not.toContain(PHONE.id)
    expect(apiCalls[1]).toEqual({ method: 'POST', path: '/api/v1/me/passkeys/sync', authorization: bearer(), body: null })
    expectNoTokenAnywhere()
  })

  it('a passkey without a label is shown as "Unnamed passkey"', async () => {
    syncAnswers = [() => json({ passkeys: [{ ...LAPTOP, label: null }, PHONE], added: 0, removed: 0 })]
    const list = await openAccountWithPasskeys()

    expect(within(list).getAllByRole('listitem')[0]).toHaveTextContent('Unnamed passkey')
    expect(screen.getByRole('button', { name: 'Remove Unnamed passkey' })).toBeInTheDocument()
  })

  it('only one passkey: no Remove button at all, and it says why', async () => {
    syncAnswers = [() => json(ONLY_LAPTOP)]
    await openAccountWithPasskeys()

    expect(screen.queryByRole('button', { name: /^Remove/ })).toBeNull()
    expect(screen.getByText('This is your only passkey. Add another one before you can remove it.')).toBeInTheDocument()
  })

  it('no passkey at all: an empty list says so, offers no Remove, and still offers Add a passkey', async () => {
    syncAnswers = [() => json({ passkeys: [], added: 0, removed: 0 })]
    await signInAndOpen('/account')
    await screen.findByText('dana@example.test')

    expect(await screen.findByText(/No passkeys are registered for your account\./)).toBeInTheDocument()
    expect(screen.queryByRole('list', { name: 'Your passkeys' })).toBeNull()
    expect(screen.queryByRole('button', { name: /^Remove/ })).toBeNull()
    expect(screen.queryByText(/This is your only passkey/)).toBeNull()
    expect(screen.getByRole('button', { name: 'Add a passkey' })).toBeInTheDocument()
  })

  it('removing: asks first, sends DELETE with only that id, then shows the list again', async () => {
    syncAnswers = [() => json(TWO_PASSKEYS), () => json(ONLY_LAPTOP)]
    await openAccountWithPasskeys()

    await click('Remove Phone')
    expect(screen.getByRole('group', { name: 'Remove Phone?' })).toHaveTextContent('This device will no longer sign you in.')
    expect(calls()).toEqual(['GET /api/v1/me', 'POST /api/v1/me/passkeys/sync']) // nothing sent before confirming
    await click('Remove passkey')

    expect(await screen.findByRole('status')).toHaveTextContent('Passkey removed')
    await waitFor(() => expect(screen.queryByText('Phone')).toBeNull())
    expect(apiCalls).toEqual([
      { method: 'GET', path: '/api/v1/me', authorization: bearer(), body: null },
      { method: 'POST', path: '/api/v1/me/passkeys/sync', authorization: bearer(), body: null },
      { method: 'DELETE', path: `/api/v1/me/passkeys/${PHONE.id}`, authorization: bearer(), body: null },
      { method: 'POST', path: '/api/v1/me/passkeys/sync', authorization: bearer(), body: null },
    ])
    expect(screen.queryByRole('button', { name: /^Remove/ })).toBeNull() // the last one cannot be removed
    expectNoTokenAnywhere()
  })

  it('Cancel removes nothing', async () => {
    await openAccountWithPasskeys()

    await click('Remove Work laptop')
    await click('Cancel')

    expect(screen.queryByRole('group', { name: 'Remove Work laptop?' })).toBeNull()
    expect(screen.getByRole('button', { name: 'Remove Work laptop' })).toBeInTheDocument()
    expect(calls()).toEqual(['GET /api/v1/me', 'POST /api/v1/me/passkeys/sync'])
  })

  it('a sign-in older than 5 minutes (401 + RFC 9470 challenge): asks for a fresh passkey check, the session stays', async () => {
    removeAnswers = [
      () =>
        new Response(JSON.stringify({ detail: 'SERVER-TEXT-not-shown' }), {
          status: 401,
          headers: { 'Content-Type': 'application/json', 'WWW-Authenticate': STEP_UP_CHALLENGE },
        }),
    ]
    await openAccountWithPasskeys()

    await click('Remove Phone')
    await click('Remove passkey')

    expect(await screen.findByRole('alert')).toHaveTextContent("Please confirm it's you")
    expect(document.body.textContent).not.toContain('SERVER-TEXT')
    expect(screen.getByRole('heading', { level: 1, name: 'Your account' })).toBeInTheDocument()
    expect(await tokensInMemory()).toBe(true) // NOT the end of the session
    expect(screen.getByText('Phone')).toBeInTheDocument()
    expect(calls()).toEqual(['GET /api/v1/me', 'POST /api/v1/me/passkeys/sync', `DELETE /api/v1/me/passkeys/${PHONE.id}`])

    await click('Confirm with your passkey')
    expect(signInCalls).toEqual([['/account', undefined, { reauthenticate: true }]]) // max_age=0: a new passkey check
  })

  it('a 401 WITHOUT that challenge still ends the session (the token is no longer accepted)', async () => {
    removeAnswers = [() => json({ detail: 'Not authenticated' }, 401)]
    await openAccountWithPasskeys()

    await click('Remove Phone')
    await click('Remove passkey')

    expect(await heading('Your session has ended')).toBeInTheDocument()
    expect(await tokensInMemory()).toBe(false)
    expect(screen.queryByRole('list', { name: 'Your passkeys' })).toBeNull()
  })

  it('the backend refuses the last passkey (409): a fixed message, never its text, nothing reloaded', async () => {
    removeAnswers = [() => json({ detail: 'SERVER-TEXT-not-shown' }, 409)]
    await openAccountWithPasskeys()

    await click('Remove Work laptop')
    await click('Remove passkey')

    expect(await screen.findByRole('alert')).toHaveTextContent("You can't remove your only passkey")
    expect(document.body.textContent).not.toContain('SERVER-TEXT')
    expect(calls()).toEqual(['GET /api/v1/me', 'POST /api/v1/me/passkeys/sync', `DELETE /api/v1/me/passkeys/${LAPTOP.id}`])
  })

  it('a passkey that is already gone (404): says so and shows the up-to-date list', async () => {
    removeAnswers = [() => json({ detail: 'Not found' }, 404)]
    syncAnswers = [() => json(TWO_PASSKEYS), () => json(ONLY_LAPTOP)]
    await openAccountWithPasskeys()

    await click('Remove Phone')
    await click('Remove passkey')

    expect(await screen.findByRole('alert')).toHaveTextContent('That passkey is already gone')
    await waitFor(() => expect(screen.queryByText('Phone')).toBeNull())
    expect(calls()).toEqual([
      'GET /api/v1/me',
      'POST /api/v1/me/passkeys/sync',
      `DELETE /api/v1/me/passkeys/${PHONE.id}`,
      'POST /api/v1/me/passkeys/sync',
    ])
  })

  it('AccessHub cannot load the passkeys (503): a fixed message and "Try again", which then lists them', async () => {
    syncAnswers = [() => json({ detail: 'SERVER-TEXT-not-shown' }, 503)]
    await signInAndOpen('/account')

    expect(await screen.findByRole('alert')).toHaveTextContent('Your passkeys could not be loaded')
    expect(document.body.textContent).not.toContain('SERVER-TEXT')
    expect(screen.getByText('dana@example.test')).toBeInTheDocument() // the rest of the account still shows
    await click('Try again')

    expect(await passkeyList()).toBeInTheDocument()
    expect(calls()).toEqual(['GET /api/v1/me', 'POST /api/v1/me/passkeys/sync', 'POST /api/v1/me/passkeys/sync'])
  })

  it('"Add a passkey" opens Keycloak\'s own registration (kc_action), returning to /account', async () => {
    await openAccountWithPasskeys()

    await click('Add a passkey')

    expect(signInCalls).toEqual([['/account', undefined, { reauthenticate: false, addPasskey: true }]])
    expect(calls()).toEqual(['GET /api/v1/me', 'POST /api/v1/me/passkeys/sync']) // AccessHub itself never registers one
  })
})

describe('signing out', () => {
  it('ends the session here first - no tokens left when Keycloak is asked - then offers a new sign-in', async () => {
    await signInAndOpen('/account')
    await screen.findByText('dana@example.test')
    await passkeyList()

    await act(async () => {
      fireEvent.click(screen.getByRole('button', { name: 'Sign out' }))
    })

    expect(signOutCalls).toEqual([{ tokensHeld: false }])
    expect(await heading('Sign in to see your account')).toBeInTheDocument()
    expect(screen.queryByText('dana@example.test')).toBeNull()
    expect(screen.queryByRole('list', { name: 'Your passkeys' })).toBeNull()
    expect(await tokensInMemory()).toBe(false)
    expect(apiCalls.map((call) => `${call.method} ${call.path}`)).toEqual(['GET /api/v1/me', 'POST /api/v1/me/passkeys/sync']) // nothing after
    expectNoTokenAnywhere()
  })
})

describe('reloading and visiting directly', () => {
  it('a reload loses the session (tokens live in memory only): /account asks to sign in, and nothing is sent', async () => {
    const view = await signInAndOpen('/account')
    await screen.findByText('dana@example.test')
    await passkeyList()
    view.unmount()

    freshModules() // the reload
    await openPage('/account')

    expect(await heading('Sign in to see your account')).toBeInTheDocument()
    expect(screen.getByRole('button', { name: 'Sign in' })).toBeInTheDocument()
    expect(apiCalls.map((call) => `${call.method} ${call.path}`)).toEqual(['GET /api/v1/me', 'POST /api/v1/me/passkeys/sync']) // all before the reload
    expect(grants).toEqual(['authorization_code'])
    expect(window.sessionStorage.length).toBe(0)
    expect(window.localStorage.length).toBe(0)
  })
})

describe('the start page', () => {
  it('without a session: one sign-in for /account, however often the button is clicked', async () => {
    freshModules()
    await openPage('/')
    const button = await screen.findByRole('button', { name: 'Sign in with your passkey' })

    button.focus()
    await act(async () => {
      fireEvent.click(button)
    })
    const busy = screen.getByRole('button', { name: /Opening the sign-in page/ })
    expect(busy).toHaveAttribute('aria-disabled', 'true')
    expect(document.activeElement).toBe(busy)
    await act(async () => {
      fireEvent.click(busy)
    })

    expect(signInCalls).toEqual([['/account', undefined, { reauthenticate: false }]])
    expect(apiCalls).toEqual([])
  })

  it('if the sign-in page cannot be opened: one fixed sentence, and the button works again', async () => {
    signInBehaviour = () => Promise.reject(new Error('LIBRARY-DETAIL-not-shown'))
    freshModules()
    await openPage('/')

    await act(async () => {
      fireEvent.click(await screen.findByRole('button', { name: 'Sign in with your passkey' }))
    })

    expect(screen.getByRole('alert')).toHaveTextContent(SIGN_IN_FAILED)
    expect(document.body.textContent).not.toContain('LIBRARY-DETAIL')
    expect(screen.getByRole('button', { name: 'Sign in with your passkey' })).not.toHaveAttribute('aria-disabled')
  })

  it('with a session: "Go to your account" instead of a sign-in button', async () => {
    await signInAndOpen('/')

    expect(await screen.findByRole('link', { name: 'Go to your account' })).toHaveAttribute('href', '/account')
    expect(screen.queryByRole('button', { name: 'Sign in with your passkey' })).toBeNull()
  })

  it('the header: AccessHub leads home; "Your account" appears only with a session, marked on the account page', async () => {
    freshModules()
    const signedOut = await openPage('/')
    expect(screen.getByRole('link', { name: 'AccessHub' })).toHaveAttribute('href', '/')
    expect(screen.queryByRole('link', { name: 'Your account' })).toBeNull()
    signedOut.unmount()

    await signInAndOpen('/account')
    await screen.findByText('dana@example.test')
    const header = within(screen.getByRole('navigation', { name: 'Main' }))
    expect(header.getByRole('link', { name: 'Your account' })).toHaveAttribute('href', '/account')
    expect(header.getByRole('link', { name: 'Your account' })).toHaveAttribute('aria-current', 'page')
  })
})
