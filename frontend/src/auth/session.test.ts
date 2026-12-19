// The session (step 3.6.3.4) on its own: the OIDC layer, the callback and the two API endpoints are replaced by
// fakes, so every state change, race and time limit can be driven exactly. The whole flow with the REAL OIDC library,
// verifier, router and pages (only Keycloak and the API faked) is tested in src/pages/AccountPage.test.tsx.
//
// All token values are obviously fake and low-entropy (nothing for a secret scanner).
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import type { MeOut } from '../api/types.ts'

const mocks = vi.hoisted(() => ({
  currentUser: vi.fn(),
  forgetTokens: vi.fn(),
  discardSignIn: vi.fn(),
  renewSignIn: vi.fn(),
  startSignIn: vi.fn(),
  startSignOut: vi.fn(),
  processCallbackOnce: vi.fn(),
  getMe: vi.fn(),
  activateAccount: vi.fn(),
}))

vi.mock('./oidc.ts', () => ({
  currentUser: mocks.currentUser,
  forgetTokens: mocks.forgetTokens,
  discardSignIn: mocks.discardSignIn,
  renewSignIn: mocks.renewSignIn,
  startSignIn: mocks.startSignIn,
  startSignOut: mocks.startSignOut,
}))
vi.mock('./callback.ts', () => ({ processCallbackOnce: mocks.processCallbackOnce }))
vi.mock('../api/endpoints.ts', () => ({ getMe: mocks.getMe, activateAccount: mocks.activateAccount }))

const SUBJECT = '00000000-0000-4000-8000-000000000001'
const OTHER_SUBJECT = '00000000-0000-4000-8000-000000000099'
const ACCESS = `fake-access-token-${'0'.repeat(16)}`
const REFRESH = `fake-refresh-token-${'0'.repeat(16)}`
const ROTATED_ACCESS = `fake-access-token-rotated-${'0'.repeat(8)}`
const ROTATED_REFRESH = `fake-refresh-token-rotated-${'0'.repeat(8)}`
const IDS = ['00000000-0000-4000-8000-0000000000e1', '00000000-0000-4000-8000-0000000000c1', '00000000-0000-4000-8000-0000000000d1']

const EMPLOYEE_ME: MeOut = {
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
  roles: ['employee'],
  permissions: ['self:read'],
  elevations: [],
}
const ADMIN_ME: MeOut = {
  type: 'platform_admin',
  employee: null,
  company: null,
  roles: ['platform_admin'],
  permissions: [],
  elevations: [],
}

interface FakeUser {
  access_token: string
  refresh_token: string
  readonly expires_in: number
  profile: { sub: string }
}

/** Like the library's User: `expires_in` counts down with the clock. */
function fakeUser({ sub = SUBJECT, access = ACCESS, refresh = REFRESH, lifetime = 300 } = {}): FakeUser {
  const expiresAt = Math.floor(Date.now() / 1000) + lifetime
  return {
    access_token: access,
    refresh_token: refresh,
    profile: { sub },
    get expires_in() {
      return expiresAt - Math.floor(Date.now() / 1000)
    },
  }
}

function deferred<T>() {
  let resolve!: (value: T) => void
  let reject!: (error: unknown) => void
  const promise = new Promise<T>((res, rej) => {
    resolve = res
    reject = rej
  })
  return { promise, resolve, reject }
}

/** The tokens the (fake) library holds in memory. */
let held: FakeUser | null
let session: typeof import('./session.ts')
let ApiError: typeof import('../api/client.ts').ApiError
let seen: string[]

/**
 * A fresh page load: new copies of the session module and of ApiError (the session checks errors with instanceof, so
 * every ApiError a test creates must come AFTER this). beforeEach() calls it; idle timers are fake in every test.
 */
async function fresh() {
  vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout'] })
  vi.resetModules()
  ;({ ApiError } = await import('../api/client.ts'))
  session = await import('./session.ts')
  seen = []
  session.subscribeToSession(() => seen.push(session.sessionState().status))
}

/** An ApiError of the CURRENT copy of the API client (fresh() loads a new one per test; the session uses instanceof). */
function apiError(kind: import('../api/client.ts').ApiErrorKind, httpStatus: number | null = null, code: string | null = null) {
  return new ApiError(kind, httpStatus, code)
}

/** Lets every pending promise of the fakes run. */
async function flush() {
  for (let i = 0; i < 100; i += 1) await Promise.resolve()
}

/** The verified callback of this page load starts the session; waits until /me has been answered. */
async function signedIn({ fakeDate = false } = {}) {
  if (fakeDate) vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout', 'Date'] }) // a frozen, controllable clock
  const result = await session.signInFromCallback()
  await flush()
  return result
}

function status() {
  return session.sessionState().status
}

function expectNoTokenInState() {
  const text = JSON.stringify(session.sessionState())
  for (const secret of [ACCESS, REFRESH, ROTATED_ACCESS, ROTATED_REFRESH]) expect(text).not.toContain(secret)
}

beforeEach(async () => {
  vi.resetAllMocks()
  held = fakeUser()
  mocks.currentUser.mockImplementation(async () => held)
  mocks.forgetTokens.mockImplementation(async () => {
    held = null
  })
  mocks.discardSignIn.mockImplementation(async () => {
    held = null
  })
  mocks.renewSignIn.mockImplementation(async () => {
    held = fakeUser({ access: ROTATED_ACCESS, refresh: ROTATED_REFRESH }) // the library stores the rotated tokens
    return held
  })
  mocks.startSignIn.mockImplementation(() => new Promise<void>(() => {})) // the browser leaves: never settles
  mocks.startSignOut.mockImplementation(async () => {
    held = null // the real one discards first; settling = the person came Back
  })
  mocks.processCallbackOnce.mockResolvedValue({
    ok: true,
    returnTo: '/account',
    identity: { subject: SUBJECT, issuedAt: 0, expiresAt: 0, authTime: null, claims: {} },
  })
  mocks.getMe.mockResolvedValue(EMPLOYEE_ME)
  mocks.activateAccount.mockResolvedValue({ status: 'active' })
  for (const name of ['log', 'info', 'warn', 'error', 'debug'] as const) vi.spyOn(console, name)
  await fresh()
})

afterEach(() => {
  for (const name of ['log', 'info', 'warn', 'error', 'debug'] as const) expect(console[name]).not.toHaveBeenCalled()
  vi.clearAllTimers()
  vi.useRealTimers()
  vi.restoreAllMocks()
})

describe('starting a session', () => {
  it('only from the verified callback: binds the held tokens to the verified subject, then asks /me', async () => {
    const result = await signedIn()

    expect(result).toEqual({ ok: true, returnTo: '/account' })
    expect(mocks.processCallbackOnce).toHaveBeenCalledTimes(1)
    expect(mocks.getMe).toHaveBeenCalledTimes(1)
    expect(mocks.getMe).toHaveBeenCalledWith(ACCESS)
    expect(seen).toEqual(['loading', 'signed_in'])
    expect(session.hasSession()).toBe(true)
  })

  it('the account comes from /me, field by field: no internal ids, no permissions, no slug, no token', async () => {
    await signedIn()

    expect(session.sessionState()).toEqual({
      status: 'signed_in',
      account: {
        firstName: 'Dana',
        lastName: 'Example',
        email: 'dana@example.test',
        jobTitle: 'Engineer',
        status: 'active',
        activatedAt: '2026-11-02T09:00:00Z',
        companyName: 'Example Company',
        roles: ['employee'],
        temporaryRoles: [],
      },
    })
    const text = JSON.stringify(session.sessionState())
    for (const hidden of [...IDS, 'example-internal-slug', 'self:read']) expect(text).not.toContain(hidden)
    expectNoTokenInState()
  })

  it('is not started from tokens the library happens to hold, browser storage or the address - nothing is asked', async () => {
    window.sessionStorage.setItem('oidc.user', JSON.stringify({ access_token: ACCESS, profile: { sub: SUBJECT } }))
    window.history.replaceState(null, '', `/account?access_token=${ACCESS}#id_token=x`)
    try {
      await fresh() // a library user exists (held), but no verified callback in this page load
      await flush()

      expect(status()).toBe('signed_out')
      expect(session.hasSession()).toBe(false)
      await session.retryLoadingAccount()
      const call = vi.fn()
      await expect(session.withAccessToken(call)).rejects.toBeInstanceOf(session.SessionEnded)
      expect(call).not.toHaveBeenCalled()
      expect(mocks.getMe).not.toHaveBeenCalled()
      expect(mocks.currentUser).not.toHaveBeenCalled()
    } finally {
      window.sessionStorage.clear()
      window.history.replaceState(null, '', '/')
    }
  })

  it.each(['not_completed', 'invalid', 'unavailable'] as const)('a failed callback (%s): no session, nothing asked', async (failure) => {
    mocks.processCallbackOnce.mockResolvedValue({ ok: false, failure })

    expect(await signedIn()).toEqual({ ok: false, failure })
    expect(status()).toBe('signed_out')
    expect(mocks.getMe).not.toHaveBeenCalled()
  })

  it('refuses when the tokens held belong to ANOTHER subject than the verified ID token: discarded, nothing asked', async () => {
    held = fakeUser({ sub: OTHER_SUBJECT })

    expect(await signedIn()).toEqual({ ok: false, failure: 'invalid' })
    expect(mocks.discardSignIn).toHaveBeenCalledTimes(1)
    expect(held).toBeNull()
    expect(status()).toBe('signed_out')
    expect(mocks.getMe).not.toHaveBeenCalled()
  })

  it('refuses (a fixed failure, never a rejected promise) when the held tokens cannot be read', async () => {
    mocks.currentUser.mockRejectedValue(new Error('STORE-DETAIL-not-shown'))

    expect(await signedIn()).toEqual({ ok: false, failure: 'invalid' })
    expect(mocks.discardSignIn).toHaveBeenCalledTimes(1)
    expect(mocks.getMe).not.toHaveBeenCalled()
  })

  it('refuses when no tokens are held after a "successful" callback', async () => {
    held = null

    expect(await signedIn()).toEqual({ ok: false, failure: 'invalid' })
    expect(mocks.getMe).not.toHaveBeenCalled()
  })

  it('runs once per page load: a second call (StrictMode) gets the same result and asks nothing again', async () => {
    const first = session.signInFromCallback()
    const second = session.signInFromCallback()
    expect(second).toBe(first)
    await first
    await flush()

    expect(mocks.processCallbackOnce).toHaveBeenCalledTimes(1)
    expect(mocks.getMe).toHaveBeenCalledTimes(1)
  })

  it('a sign-out while the callback is still being checked wins: no session starts', async () => {
    const callback = deferred<unknown>()
    mocks.processCallbackOnce.mockReturnValue(callback.promise)
    const result = session.signInFromCallback()
    await session.signOut()
    held = fakeUser() // the library stores the tokens late (a slow code exchange): only the sign-out guard can refuse
    callback.resolve({ ok: true, returnTo: '/account', identity: { subject: SUBJECT } })

    expect(await result).toEqual({ ok: false, failure: 'invalid' })
    await flush()
    expect(status()).toBe('signed_out')
    expect(mocks.discardSignIn).toHaveBeenCalled()
    expect(mocks.getMe).not.toHaveBeenCalled()
  })
})

describe('first-time activation (/me 403)', () => {
  it('asks the backend ONCE to finish the onboarding, then /me again', async () => {
    mocks.getMe.mockRejectedValueOnce(apiError('forbidden', 403)).mockResolvedValueOnce(EMPLOYEE_ME)

    await signedIn()

    expect(mocks.activateAccount).toHaveBeenCalledTimes(1)
    expect(mocks.activateAccount).toHaveBeenCalledWith(ACCESS)
    expect(mocks.getMe).toHaveBeenCalledTimes(2)
    expect(seen).toEqual(['loading', 'activating', 'signed_in'])
  })

  it.each([
    'invitation_not_redeemed',
    'activation_window_expired',
    'sign_in_again',
    'passkey_missing',
    'account_needs_review',
  ] as const)('409 %s: that refusal, no retry, tokens dropped', async (code) => {
    mocks.getMe.mockRejectedValue(apiError('forbidden', 403))
    mocks.activateAccount.mockRejectedValue(apiError('conflict', 409, code))

    await signedIn()

    expect(session.sessionState()).toEqual({ status: 'activation_refused', reason: code })
    expect(mocks.activateAccount).toHaveBeenCalledTimes(1)
    expect(mocks.getMe).toHaveBeenCalledTimes(1)
    expect(held).toBeNull()
    expect(session.hasSession()).toBe(false)
  })

  it('409 with a code the portal does not know: "failed", never the code itself', async () => {
    mocks.getMe.mockRejectedValue(apiError('forbidden', 403))
    mocks.activateAccount.mockRejectedValue(apiError('conflict', 409, 'something_new'))

    await signedIn()

    expect(session.sessionState()).toEqual({ status: 'failed' })
    expect(held).toBeNull()
  })

  it('403 from activation: access denied, tokens dropped', async () => {
    mocks.getMe.mockRejectedValue(apiError('forbidden', 403))
    mocks.activateAccount.mockRejectedValue(apiError('forbidden', 403))

    await signedIn()

    expect(status()).toBe('access_denied')
    expect(held).toBeNull()
  })

  it('activation succeeds but /me still refuses: access denied - never a second activation (no loop)', async () => {
    mocks.getMe.mockRejectedValue(apiError('forbidden', 403))

    await signedIn()

    expect(status()).toBe('access_denied')
    expect(mocks.activateAccount).toHaveBeenCalledTimes(1)
    expect(mocks.getMe).toHaveBeenCalledTimes(2)
  })

  it('503 from activation: "unavailable", the session is KEPT, and only the person\'s "Try again" asks again', async () => {
    mocks.getMe.mockRejectedValueOnce(apiError('forbidden', 403))
    mocks.activateAccount.mockRejectedValueOnce(apiError('unavailable', 503))

    await signedIn()
    expect(status()).toBe('unavailable')
    expect(held).not.toBeNull()
    expect(mocks.activateAccount).toHaveBeenCalledTimes(1)

    mocks.getMe.mockRejectedValueOnce(apiError('forbidden', 403)).mockResolvedValueOnce(EMPLOYEE_ME)
    await session.retryLoadingAccount()

    expect(status()).toBe('signed_in')
    expect(mocks.activateAccount).toHaveBeenCalledTimes(2)
  })

  it('a platform administrator: the P6 state, never an activation, tokens dropped', async () => {
    mocks.getMe.mockResolvedValue(ADMIN_ME)

    await signedIn()

    expect(session.sessionState()).toEqual({ status: 'platform_admin' })
    expect(mocks.activateAccount).not.toHaveBeenCalled()
    expect(held).toBeNull()
  })

  it('an employee answer without employee or company: "failed"', async () => {
    mocks.getMe.mockResolvedValue({ ...EMPLOYEE_ME, company: null })

    await signedIn()

    expect(status()).toBe('failed')
  })
})

describe('loading the account: other answers', () => {
  it.each([
    ['network', null],
    ['timeout', null],
    ['unavailable', 503],
    ['server_error', 500],
    ['rate_limited', 429],
  ] as const)('%s: "unavailable" with the session kept; "Try again" then works', async (kind, httpStatus) => {
    mocks.getMe.mockRejectedValueOnce(apiError(kind, httpStatus))

    await signedIn()
    expect(status()).toBe('unavailable')
    expect(session.hasSession()).toBe(true)

    await session.retryLoadingAccount()
    expect(status()).toBe('signed_in')
    expect(seen).toEqual(['loading', 'unavailable', 'loading', 'signed_in'])
  })

  it('401: the API no longer accepts the session - expired, tokens dropped', async () => {
    mocks.getMe.mockRejectedValue(apiError('unauthorized', 401))

    await signedIn()

    expect(status()).toBe('expired')
    expect(held).toBeNull()
  })

  it.each([['unexpected_response'], ['not_found'], ['invalid_request']] as const)('%s: "failed", tokens dropped', async (kind) => {
    mocks.getMe.mockRejectedValue(apiError(kind, 200))

    await signedIn()

    expect(status()).toBe('failed')
    expect(held).toBeNull()
  })

  it('"Try again" does nothing unless the last attempt was a temporary failure', async () => {
    await signedIn()
    await session.retryLoadingAccount()

    expect(mocks.getMe).toHaveBeenCalledTimes(1)
  })

  it('"Try again" clicked twice: one request', async () => {
    mocks.getMe.mockRejectedValueOnce(apiError('network'))
    await signedIn()
    const answer = deferred<MeOut>()
    mocks.getMe.mockReturnValueOnce(answer.promise)

    const first = session.retryLoadingAccount()
    const second = session.retryLoadingAccount()
    answer.resolve(EMPLOYEE_ME)
    await Promise.all([first, second])

    expect(mocks.getMe).toHaveBeenCalledTimes(2)
    expect(status()).toBe('signed_in')
  })

  it('an answer that arrives after the session ended changes nothing', async () => {
    const answer = deferred<MeOut>()
    mocks.getMe.mockReturnValue(answer.promise)
    await signedIn()
    expect(status()).toBe('loading')

    await session.signOut()
    answer.resolve(EMPLOYEE_ME)
    await flush()

    expect(status()).toBe('signed_out')
  })
})

describe('Phase 6: asking /me again (refreshAccount)', () => {
  const RUNNING = { access_request_id: '0f0e0d0c-0b0a-4908-8706-050403020100', role: 'hr_manager', permissions: ['department:manage', 'employee:create', 'employee:invite', 'employee:offboard', 'employee:reactivate', 'employee:read', 'employee:suspend', 'employee:update', 'role:read'], expires_at: '2026-12-07T10:35:00Z', seconds_left: 1500 }

  it('shows the temporary roles /me now reports - role and times only, never the request id', async () => {
    await signedIn()
    mocks.getMe.mockResolvedValueOnce({ ...EMPLOYEE_ME, elevations: [RUNNING] })

    await session.refreshAccount()

    const state = session.sessionState()
    expect(state.status === 'signed_in' && state.account.temporaryRoles).toEqual([
      { role: 'hr_manager', permissions: ['department:manage', 'employee:create', 'employee:invite', 'employee:offboard', 'employee:reactivate', 'employee:read', 'employee:suspend', 'employee:update', 'role:read'], expiresAt: '2026-12-07T10:35:00Z', secondsLeft: 1500 },
    ])
    expect(JSON.stringify(state)).not.toContain(RUNNING.access_request_id)
    expect(mocks.getMe).toHaveBeenCalledTimes(2)
  })

  it('two refreshes at once: one request', async () => {
    await signedIn()
    const answer = deferred<MeOut>()
    mocks.getMe.mockReturnValueOnce(answer.promise)

    const first = session.refreshAccount()
    const second = session.refreshAccount()
    answer.resolve(EMPLOYEE_ME)
    await Promise.all([first, second])

    expect(mocks.getMe).toHaveBeenCalledTimes(2)
  })

  it('a temporary failure keeps the account as it is', async () => {
    await signedIn()
    const before = session.sessionState()
    mocks.getMe.mockRejectedValueOnce(apiError('network'))

    await session.refreshAccount()

    expect(session.sessionState()).toBe(before)
  })

  it('403 (no longer an active employee - suspended meanwhile): access denied, tokens dropped', async () => {
    await signedIn()
    mocks.getMe.mockRejectedValueOnce(apiError('forbidden', 403))

    await session.refreshAccount()

    expect(status()).toBe('access_denied')
    expect(held).toBeNull()
    expect(mocks.activateAccount).not.toHaveBeenCalled() // never an activation from a refresh
  })

  it('does nothing without a signed-in account', async () => {
    await session.refreshAccount()
    expect(mocks.getMe).not.toHaveBeenCalled()
  })
})

describe('renewing on demand', () => {
  it('a token with more than 30 seconds left is used as it is', async () => {
    await signedIn({ fakeDate: true })
    held = fakeUser({ lifetime: 31 })
    const call = vi.fn(async (token: string) => token)

    expect(await session.withAccessToken(call)).toBe(ACCESS)
    expect(mocks.renewSignIn).not.toHaveBeenCalled()
  })

  it('a token with 30 seconds or less left is renewed first; the call gets the NEW token', async () => {
    await signedIn({ fakeDate: true })
    held = fakeUser({ lifetime: 30 })

    expect(await session.withAccessToken(async (token) => token)).toBe(ROTATED_ACCESS)
    expect(mocks.renewSignIn).toHaveBeenCalledTimes(1)
    expect(await session.withAccessToken(async (token) => token)).toBe(ROTATED_ACCESS) // still fresh: no second renewal
    expect(mocks.renewSignIn).toHaveBeenCalledTimes(1)
  })

  it('ONE renewal for concurrent calls (a rotated refresh token is single-use): both get the new token', async () => {
    await signedIn({ fakeDate: true })
    held = fakeUser({ lifetime: 5 })
    const renewal = deferred<FakeUser>()
    mocks.renewSignIn.mockReturnValue(renewal.promise)

    const first = session.withAccessToken(async (token) => token)
    const second = session.withAccessToken(async (token) => token)
    await flush()
    expect(mocks.renewSignIn).toHaveBeenCalledTimes(1)
    held = fakeUser({ access: ROTATED_ACCESS, refresh: ROTATED_REFRESH })
    renewal.resolve(held)

    expect(await Promise.all([first, second])).toEqual([ROTATED_ACCESS, ROTATED_ACCESS])
    expect(mocks.renewSignIn).toHaveBeenCalledTimes(1)
  })

  it('a failed renewal ends the session: expired, tokens dropped, the call never made', async () => {
    await signedIn({ fakeDate: true })
    held = fakeUser({ lifetime: 0 })
    mocks.renewSignIn.mockRejectedValue(new Error('renewal_failed'))
    const call = vi.fn()

    await expect(session.withAccessToken(call)).rejects.toBeInstanceOf(session.SessionEnded)
    expect(call).not.toHaveBeenCalled()
    expect(status()).toBe('expired')
    expect(held).toBeNull()
  })

  it('a renewal that returns ANOTHER subject ends the session', async () => {
    await signedIn({ fakeDate: true })
    held = fakeUser({ lifetime: 0 })
    mocks.renewSignIn.mockResolvedValue(fakeUser({ sub: OTHER_SUBJECT }))
    const call = vi.fn()

    await expect(session.withAccessToken(call)).rejects.toBeInstanceOf(session.SessionEnded)
    expect(call).not.toHaveBeenCalled()
    expect(status()).toBe('expired')
  })

  it('tokens of another subject in memory (never expected): the session ends instead of using them', async () => {
    await signedIn()
    held = fakeUser({ sub: OTHER_SUBJECT })
    const call = vi.fn()

    await expect(session.withAccessToken(call)).rejects.toBeInstanceOf(session.SessionEnded)
    expect(call).not.toHaveBeenCalled()
    expect(status()).toBe('expired')
  })

  it('nothing renews by itself: no renewal however much time passes without a request', async () => {
    await signedIn({ fakeDate: true })
    await vi.advanceTimersByTimeAsync(20 * 60 * 1000) // four token lifetimes

    expect(mocks.renewSignIn).not.toHaveBeenCalled()
  })

  it('a 401 from an API call ends the session', async () => {
    await signedIn()

    await expect(session.withAccessToken(() => Promise.reject(apiError('unauthorized', 401)))).rejects.toBeInstanceOf(
      session.SessionEnded,
    )
    expect(status()).toBe('expired')
    expect(held).toBeNull()
  })
})

describe('30 minutes without activity (decision P3)', () => {
  it('ends the session after 30 minutes unused, even without a request', async () => {
    await signedIn({ fakeDate: true })
    await vi.advanceTimersByTimeAsync(session.IDLE_LIMIT_MS - 1000)
    expect(status()).toBe('signed_in')

    await vi.advanceTimersByTimeAsync(1000)
    expect(status()).toBe('expired')
    expect(held).toBeNull()
    expect(session.IDLE_LIMIT_MS).toBe(30 * 60 * 1000)
  })

  it('using the session restarts the 30 minutes', async () => {
    await signedIn({ fakeDate: true })
    await vi.advanceTimersByTimeAsync(20 * 60 * 1000)
    await session.withAccessToken(async () => undefined)
    await vi.advanceTimersByTimeAsync(20 * 60 * 1000)

    expect(status()).toBe('signed_in')
  })

  it('a request after 30 minutes (a sleeping computer: the timer did not fire) is refused and ends the session', async () => {
    await signedIn({ fakeDate: true })
    vi.setSystemTime(Date.now() + session.IDLE_LIMIT_MS) // the clock moves on; no timer runs
    const call = vi.fn()

    await expect(session.withAccessToken(call)).rejects.toBeInstanceOf(session.SessionEnded)
    expect(call).not.toHaveBeenCalled()
    expect(mocks.renewSignIn).not.toHaveBeenCalled()
    expect(status()).toBe('expired')
  })
})

describe('signing in', () => {
  it('sends the browser to Keycloak for /account by default, without forcing a new passkey check', async () => {
    void session.signIn()

    expect(mocks.startSignIn).toHaveBeenCalledWith('/account', undefined, { reauthenticate: false })
  })

  it('passes the return path and the "fresh passkey check" request', async () => {
    void session.signIn('/invite', { reauthenticate: true })

    expect(mocks.startSignIn).toHaveBeenCalledWith('/invite', undefined, { reauthenticate: true })
  })

  it('step 3.7: passes "add a passkey" on only when asked, exactly as true', async () => {
    void session.signIn('/account', { addPasskey: true })
    expect(mocks.startSignIn).toHaveBeenLastCalledWith('/account', undefined, { reauthenticate: false, addPasskey: true })
  })

  it.each([{}, { addPasskey: false }, { reauthenticate: true }])('no "add a passkey" for the options %j', async (options) => {
    void session.signIn('/account', options)
    const [, , passed] = mocks.startSignIn.mock.lastCall!
    expect(passed).not.toHaveProperty('addPasskey')
  })

  it('one sign-in at a time: further calls get the same promise, and every button sees it is pending', async () => {
    const first = session.signIn()
    const second = session.signIn('/elsewhere', { reauthenticate: true })

    expect(second).toBe(first)
    expect(mocks.startSignIn).toHaveBeenCalledTimes(1)
    expect(session.signInPending()).toBe(true)
  })

  it("a failure: 'failed' (never the error), no longer pending, and the next click tries again", async () => {
    mocks.startSignIn.mockRejectedValueOnce(new Error('LIBRARY-DETAIL-not-shown'))

    expect(await session.signIn()).toBe('failed')
    expect(session.signInPending()).toBe(false)
    void session.signIn()
    expect(mocks.startSignIn).toHaveBeenCalledTimes(2)
  })

  it('even a failure thrown at once (not as a rejected promise) leaves the buttons usable again', async () => {
    mocks.startSignIn.mockImplementationOnce(() => {
      throw new Error('LIBRARY-DETAIL-not-shown')
    })

    expect(await session.signIn()).toBe('failed')
    expect(session.signInPending()).toBe(false)
  })

  it("coming Back from Keycloak (the redirect settles): 'left' and no longer pending", async () => {
    mocks.startSignIn.mockResolvedValueOnce(undefined)
    let notified = 0
    session.subscribeToSession(() => (notified += 1))

    expect(await session.signIn()).toBe('left')
    expect(session.signInPending()).toBe(false)
    expect(notified).toBe(2) // pending, then not pending
  })
})

describe('signing out (Option A)', () => {
  it('ends the session HERE first - state and tokens - before Keycloak is involved', async () => {
    await signedIn()
    let heldWhenLeaving: unknown = 'not called'
    mocks.startSignOut.mockImplementation(() => {
      heldWhenLeaving = held
      return new Promise<void>(() => {}) // the browser leaves
    })

    void session.signOut()
    expect(status()).toBe('signing_out') // at once, before anything is awaited
    await flush()

    expect(mocks.forgetTokens).toHaveBeenCalled()
    expect(heldWhenLeaving).toBeNull()
    expect(mocks.startSignOut).toHaveBeenCalledTimes(1)
    expect(session.hasSession()).toBe(false)
  })

  it('a second click does not start a second logout', async () => {
    await signedIn()
    mocks.startSignOut.mockReturnValue(new Promise<void>(() => {}))

    const first = session.signOut()
    const second = session.signOut()
    await flush()

    expect(second).toBe(first)
    expect(mocks.startSignOut).toHaveBeenCalledTimes(1)
  })

  it('a renewal in flight cannot put tokens back: the logout waits for it, and its tokens are dropped', async () => {
    await signedIn({ fakeDate: true })
    held = fakeUser({ lifetime: 5 })
    const renewal = deferred<FakeUser>()
    mocks.renewSignIn.mockReturnValue(renewal.promise)
    let heldWhenLeaving: unknown = 'not called'
    mocks.startSignOut.mockImplementation(async () => {
      heldWhenLeaving = held
    })
    const call = vi.fn()
    const request = session.withAccessToken(call)
    await flush()

    const leaving = session.signOut()
    await flush()
    expect(mocks.startSignOut).not.toHaveBeenCalled() // waiting for Keycloak's refresh answer
    held = fakeUser({ access: ROTATED_ACCESS, refresh: ROTATED_REFRESH }) // the library stores the late answer...
    renewal.resolve(held)
    await leaving

    expect(heldWhenLeaving).toBeNull() // ...and it is gone again before the logout address is built
    expect(held).toBeNull()
    await expect(request).rejects.toBeInstanceOf(session.SessionEnded)
    expect(call).not.toHaveBeenCalled()
  })

  it('if Keycloak cannot be reached, this tab is signed out anyway - quietly', async () => {
    await signedIn()
    mocks.startSignOut.mockRejectedValue(new Error('LIBRARY-DETAIL-not-shown'))

    await expect(session.signOut()).resolves.toBeUndefined()
    expect(status()).toBe('signed_out')
    expect(held).toBeNull()
  })

  it('works without a session (e.g. from the platform administrator message)', async () => {
    mocks.getMe.mockResolvedValue(ADMIN_ME)
    await signedIn()

    await session.signOut()

    expect(mocks.startSignOut).toHaveBeenCalledTimes(1)
    expect(status()).toBe('signed_out')
  })

  it('after signing out, nothing can use the old session', async () => {
    await signedIn()
    await session.signOut()
    const call = vi.fn()

    await expect(session.withAccessToken(call)).rejects.toBeInstanceOf(session.SessionEnded)
    expect(call).not.toHaveBeenCalled()
    await vi.advanceTimersByTimeAsync(session.IDLE_LIMIT_MS)
    expect(status()).toBe('signed_out') // the old idle timer is gone too
  })
})

describe('the state pages see', () => {
  it('never contains a token, in any state', async () => {
    const statuses = new Set<string>()
    const check = () => {
      statuses.add(status())
      expectNoTokenInState()
    }
    await signedIn()
    check()
    await fresh() // a new page load
    mocks.getMe.mockRejectedValue(apiError('forbidden', 403))
    mocks.activateAccount.mockRejectedValue(apiError('conflict', 409, 'sign_in_again'))
    held = fakeUser()
    await signedIn()
    check()
    await fresh()
    mocks.getMe.mockResolvedValue(ADMIN_ME)
    held = fakeUser()
    await signedIn()
    check()

    expect(statuses).toEqual(new Set(['signed_in', 'activation_refused', 'platform_admin']))
  })

  it('keeps the same object while nothing changes (required by useSyncExternalStore)', async () => {
    await signedIn()
    expect(session.sessionState()).toBe(session.sessionState())
  })
})
