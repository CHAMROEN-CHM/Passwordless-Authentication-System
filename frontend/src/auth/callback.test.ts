// The callback flow with the OIDC layer (step 1) and the verifier (step 2) MOCKED: what is called, in which order,
// with which data, and what happens on every kind of failure. The real layers are exercised end to end in
// src/pages/CallbackPage.test.tsx; their own cryptographic tests are unchanged.
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import type { CompletedSignIn } from './oidc.ts'
import type { VerifiedIdToken } from './idToken.ts'

vi.mock('./oidc.ts', async (original) => ({
  ...(await original<typeof import('./oidc.ts')>()),
  completeSignIn: vi.fn(),
  discardSignIn: vi.fn(async () => {}),
}))
vi.mock('./idToken.ts', async (original) => ({
  ...(await original<typeof import('./idToken.ts')>()),
  verifySignIn: vi.fn(),
}))

const TRANSACTION_NONCE = `stored-transaction-nonce-${'0'.repeat(18)}`
const IDENTITY = { subject: '00000000-0000-4000-8000-000000000001', issuedAt: 1, expiresAt: 2, authTime: 1, claims: {} } as VerifiedIdToken

/** A fresh page load: new copies of the modules (the callback runs once per page load). */
async function load() {
  vi.resetModules()
  const oidc = await import('./oidc.ts')
  const idToken = await import('./idToken.ts')
  const callback = await import('./callback.ts')
  return {
    callback,
    complete: vi.mocked(oidc.completeSignIn),
    discard: vi.mocked(oidc.discardSignIn),
    verify: vi.mocked(idToken.verifySignIn),
    SignInError: oidc.SignInError,
    IdTokenError: idToken.IdTokenError,
  }
}

function completed(returnTo = '/account'): CompletedSignIn {
  return { user: { id_token: 'opaque-in-this-test' } as CompletedSignIn['user'], returnTo, transactionNonce: TRANSACTION_NONCE }
}

beforeEach(() => {
  window.history.replaceState(null, '', '/auth/callback?code=fake-code&state=fake-state')
})

afterEach(() => {
  vi.clearAllMocks()
  window.history.replaceState(null, '', '/')
})

describe('a successful callback', () => {
  it('completes the sign-in FIRST, then verifies exactly that result (with its transaction nonce)', async () => {
    const { callback, complete, verify, discard } = await load()
    const done = completed()
    complete.mockResolvedValue(done)
    verify.mockResolvedValue(IDENTITY)

    const outcome = await callback.processCallbackOnce()

    expect(outcome).toEqual({ ok: true, returnTo: '/account', identity: IDENTITY })
    expect(complete).toHaveBeenCalledTimes(1)
    expect(verify).toHaveBeenCalledTimes(1)
    expect(complete.mock.invocationCallOrder[0]).toBeLessThan(verify.mock.invocationCallOrder[0])
    expect(verify.mock.calls[0][0]).toBe(done) // the very object completeSignIn returned
    expect(verify.mock.calls[0][0].transactionNonce).toBe(TRANSACTION_NONCE)
    expect(discard).not.toHaveBeenCalled()
  })

  it('cleans the address right after the library has read it - code and state leave the address bar', async () => {
    const { callback, complete, verify } = await load()
    let addressSeenByTheLibrary = ''
    complete.mockImplementation(async () => {
      addressSeenByTheLibrary = window.location.href // what signinRedirectCallback() reads, synchronously
      return completed()
    })
    verify.mockResolvedValue(IDENTITY)

    const pending = callback.processCallbackOnce()
    expect(window.location.href).toBe(`${window.location.origin}/auth/callback`) // already clean, before any await
    await pending

    expect(addressSeenByTheLibrary).toContain('code=fake-code')
    expect(addressSeenByTheLibrary).toContain('state=fake-state')
  })

  it('runs only once per page load: a second call (StrictMode, re-render) gets the same outcome', async () => {
    const { callback, complete, verify } = await load()
    complete.mockResolvedValue(completed())
    verify.mockResolvedValue(IDENTITY)

    const first = callback.processCallbackOnce()
    const second = callback.processCallbackOnce()

    expect(second).toBe(first)
    await first
    await callback.processCallbackOnce()
    expect(complete).toHaveBeenCalledTimes(1)
    expect(verify).toHaveBeenCalledTimes(1)
  })
})

describe('a failed verification discards the whole sign-in', () => {
  it.each(['bad_signature', 'wrong_issuer', 'wrong_audience', 'wrong_azp', 'expired', 'nonce_mismatch', 'unknown_kid', 'malformed'] as const)(
    'ID token %s: no identity, sign-in discarded (tokens and transactions)',
    async (kind) => {
      const { callback, complete, verify, discard, IdTokenError } = await load()
      complete.mockResolvedValue(completed())
      verify.mockRejectedValue(new IdTokenError(kind))

      const outcome = await callback.processCallbackOnce()

      expect(outcome).toEqual({ ok: false, failure: 'invalid' })
      expect(discard).toHaveBeenCalledTimes(1)
    },
  )

  it("Keycloak's keys unavailable: 'unavailable', sign-in discarded", async () => {
    const { callback, complete, verify, discard, IdTokenError } = await load()
    complete.mockResolvedValue(completed())
    verify.mockRejectedValue(new IdTokenError('keys_unavailable'))

    expect(await callback.processCallbackOnce()).toEqual({ ok: false, failure: 'unavailable' })
    expect(discard).toHaveBeenCalledTimes(1)
  })
})

describe('a failed callback is never verified and is discarded', () => {
  it('invalid or missing state, or a replayed callback: "invalid", verifier never called', async () => {
    const { callback, complete, verify, discard, SignInError } = await load()
    complete.mockRejectedValue(new SignInError('invalid_callback'))

    expect(await callback.processCallbackOnce()).toEqual({ ok: false, failure: 'invalid' })
    expect(verify).not.toHaveBeenCalled()
    expect(discard).toHaveBeenCalledTimes(1)
  })

  it('a Keycloak error (cancelled, expired or refused code): "not_completed"', async () => {
    const { callback, complete, verify, SignInError } = await load()
    complete.mockRejectedValue(new SignInError('keycloak_error'))

    expect(await callback.processCallbackOnce()).toEqual({ ok: false, failure: 'not_completed' })
    expect(verify).not.toHaveBeenCalled()
  })

  it('anything unexpected (e.g. a network TypeError): "invalid", its message never kept', async () => {
    const { callback, complete } = await load()
    complete.mockRejectedValue(new TypeError('NETWORK-DETAIL-not-kept'))

    const outcome = await callback.processCallbackOnce()
    expect(outcome).toEqual({ ok: false, failure: 'invalid' })
    expect(JSON.stringify(outcome)).not.toContain('NETWORK-DETAIL')
  })

  it('a failure while discarding still ends in a failure outcome (never an exception, never a session)', async () => {
    const { callback, complete, discard, SignInError } = await load()
    complete.mockRejectedValue(new SignInError('invalid_callback'))
    discard.mockRejectedValue(new Error('storage broken'))

    await expect(callback.processCallbackOnce()).resolves.toEqual({ ok: false, failure: 'invalid' })
  })

  it('no state in the address at all (K21: "Back to application"): "no_sign_in" - still discarded, never verified', async () => {
    const { callback, complete, verify, discard, SignInError } = await load()
    complete.mockRejectedValue(new SignInError('no_answer'))

    expect(await callback.processCallbackOnce()).toEqual({ ok: false, failure: 'no_sign_in' })
    expect(complete).toHaveBeenCalledTimes(1) // the library decides; only the message differs
    expect(verify).not.toHaveBeenCalled()
    expect(discard).toHaveBeenCalledTimes(1)
  })

  it('the address is cleaned on failure too', async () => {
    const { callback, complete, SignInError } = await load()
    complete.mockRejectedValue(new SignInError('invalid_callback'))
    await callback.processCallbackOnce()

    expect(window.location.search).toBe('')
    expect(window.location.pathname).toBe('/auth/callback')
  })
})

describe('the return path', () => {
  it.each([
    ['/account', '/account'],
    ['/', '/'],
    ['/account?tab=keys', '/account?tab=keys'],
    ['https://evil.example/', '/'],
    ['//evil.example', '/'],
    ['/\\evil.example', '/'],
    ['javascript:alert(1)', '/'],
    ['account', '/'],
    ['/auth/callback', '/'],
    ['/auth/callback?code=x&state=y', '/'],
    ['/auth/callback#x', '/'],
  ])('%s -> %s', async (input, expected) => {
    const { callback } = await load()
    expect(callback.safeReturnPath(input)).toBe(expected)
  })

  it('an external return path from a (somehow) tampered transaction never leaves the site', async () => {
    const { callback, complete, verify } = await load()
    complete.mockResolvedValue(completed('https://evil.example/'))
    verify.mockResolvedValue(IDENTITY)

    expect(await callback.processCallbackOnce()).toMatchObject({ ok: true, returnTo: '/' })
  })
})
