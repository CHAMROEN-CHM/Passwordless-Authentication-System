// The OIDC foundation (step 3.6.3.1) against a FAKE Keycloak: fetch() answers the discovery document and the token
// endpoint, and a fake redirect navigator records where the browser would be sent. Every token value here is
// obviously fake and low-entropy (nothing for a secret scanner); the ID token is unsigned on purpose - this step does
// not check signatures yet (the ID-token verifier is a later step).
import type { INavigator } from 'oidc-client-ts'
import { afterEach, beforeEach, describe, expect, it, vi, type Mock } from 'vitest'
import { parsePortalConfig } from '../portalConfig.ts'
import {
  ABANDONED_AFTER_SECONDS,
  ADD_PASSKEY_ACTION,
  CALLBACK_PATH,
  OIDC_SCOPE,
  STORAGE_PREFIX,
  SignInError,
  buildUserManager,
  callbackUrl,
  cleanUpAbandonedSignIns,
  completeSignIn,
  createUserManager,
  currentUser,
  discardSignIn,
  forgetTokens,
  oidcSettings,
  renewSignIn,
  signedOutUrl,
  startSignIn,
  startSignOut,
} from './oidc.ts'

const CONFIG = parsePortalConfig({
  apiUrl: 'http://localhost:8010',
  keycloakUrl: 'http://localhost:8080',
  keycloakRealm: 'accesshub',
  oidcClientId: 'accesshub-portal',
})
const ORIGIN = 'http://localhost:5173'
const ISSUER = 'http://localhost:8080/realms/accesshub'
const DISCOVERY = {
  issuer: ISSUER,
  authorization_endpoint: `${ISSUER}/protocol/openid-connect/auth`,
  token_endpoint: `${ISSUER}/protocol/openid-connect/token`,
  end_session_endpoint: `${ISSUER}/protocol/openid-connect/logout`,
  jwks_uri: `${ISSUER}/protocol/openid-connect/certs`,
  userinfo_endpoint: `${ISSUER}/protocol/openid-connect/userinfo`,
}
const ACCESS_TOKEN = `fake-access-token-${'0'.repeat(16)}`
const REFRESH_TOKEN = `fake-refresh-token-${'0'.repeat(16)}`
const CODE = `fake-authorization-code-${'0'.repeat(8)}`
const SUBJECT = '00000000-0000-4000-8000-000000000001'

let fetchMock: Mock<(input: RequestInfo | URL, init?: RequestInit) => Promise<Response>>
let navigated: string[]
let tokenRequests: URLSearchParams[]
let idTokenNonce: (sent: string) => string
let tokenAnswer: (() => Response) | null
let issuedIdTokens: string[]
let storageWrites: Array<[string, string]>

function json(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json' } })
}

function b64url(value: unknown): string {
  return btoa(JSON.stringify(value)).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '')
}

/** An unsigned, obviously fake ID token (signature checks come in a later step). */
function fakeIdToken(nonce: string): string {
  const now = Math.floor(Date.now() / 1000)
  const claims = { iss: ISSUER, aud: 'accesshub-portal', azp: 'accesshub-portal', sub: SUBJECT, nonce, iat: now, exp: now + 300, typ: 'ID' }
  return `${b64url({ alg: 'RS256', typ: 'JWT', kid: 'fake-key' })}.${b64url(claims)}.fake-signature`
}

async function s256(verifier: string): Promise<string> {
  const digest = new Uint8Array(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(verifier)))
  return btoa(String.fromCharCode(...digest)).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '')
}

const fakeRedirect: INavigator = {
  prepare: async () => ({
    navigate: async ({ url }) => {
      navigated.push(url)
      return { url }
    },
    close: () => {},
  }),
  callback: async () => {},
}

function manager() {
  return createUserManager(CONFIG, ORIGIN, fakeRedirect)
}

/** Starts a sign-in and returns the parameters of the address the browser would be sent to. */
async function begin(m = manager(), returnTo = '/account') {
  await startSignIn(returnTo, m)
  const url = new URL(navigated[navigated.length - 1])
  return { m, url, params: url.searchParams }
}

/** Puts the browser on the callback address, as Keycloak's redirect would. */
function arriveAtCallback(query: Record<string, string>) {
  window.history.replaceState(null, '', `${CALLBACK_PATH}?${new URLSearchParams(query)}`)
}

function allStorageText(): string {
  const dump = (s: Storage) => Array.from({ length: s.length }, (_, i) => `${s.key(i)}=${s.getItem(s.key(i)!)}`).join('\n')
  return `${dump(window.localStorage)}\n${dump(window.sessionStorage)}\n${document.cookie}`
}

beforeEach(() => {
  navigated = []
  tokenRequests = []
  issuedIdTokens = []
  storageWrites = []
  tokenAnswer = null
  idTokenNonce = (sent) => sent
  fetchMock = vi.fn(async (input, init) => {
    const url = String(input instanceof Request ? input.url : input)
    if (url === `${ISSUER}/.well-known/openid-configuration`) return json(DISCOVERY)
    if (url === DISCOVERY.token_endpoint) {
      const body = new URLSearchParams(String(init?.body))
      tokenRequests.push(body)
      if (tokenAnswer) return tokenAnswer()
      const sentNonce = new URL(navigated[navigated.length - 1]).searchParams.get('nonce') ?? ''
      const idToken = fakeIdToken(idTokenNonce(sentNonce))
      issuedIdTokens.push(idToken)
      return json({ access_token: ACCESS_TOKEN, refresh_token: REFRESH_TOKEN, id_token: idToken, token_type: 'Bearer', expires_in: 300, scope: OIDC_SCOPE })
    }
    throw new Error(`unexpected request in the test: ${url}`)
  })
  vi.stubGlobal('fetch', fetchMock)
  const realSetItem = Storage.prototype.setItem
  vi.spyOn(Storage.prototype, 'setItem').mockImplementation(function (this: Storage, key: string, value: string) {
    storageWrites.push([key, value])
    realSetItem.call(this, key, value)
  })
  for (const name of ['log', 'info', 'warn', 'error', 'debug'] as const) vi.spyOn(console, name)
})

afterEach(() => {
  for (const name of ['log', 'info', 'warn', 'error', 'debug'] as const) expect(console[name]).not.toHaveBeenCalled()
  vi.restoreAllMocks()
  vi.unstubAllGlobals()
  vi.useRealTimers()
  window.sessionStorage.clear()
  window.localStorage.clear()
  window.history.replaceState(null, '', '/')
})

describe('settings', () => {
  it('Authorization Code flow, PKCE required, the exact registered callback URL and the approved scopes', () => {
    const settings = oidcSettings(CONFIG, ORIGIN)

    expect(settings.authority).toBe(ISSUER)
    expect(settings.client_id).toBe('accesshub-portal')
    expect(settings.redirect_uri).toBe('http://localhost:5173/auth/callback')
    expect(settings.response_type).toBe('code')
    expect(settings.scope).toBe('openid profile email organization')
    expect(settings.disablePKCE).toBe(false)
    expect(settings.post_logout_redirect_uri).toBe('http://localhost:5173/') // registered in Keycloak
  })

  it('no automatic renewal, no session-monitor iframe, no userinfo call', () => {
    const settings = oidcSettings(CONFIG, ORIGIN)

    expect(settings.automaticSilentRenew).toBe(false)
    expect(settings.monitorSession).toBe(false)
    expect(settings.loadUserInfo).toBe(false)
    expect(settings.staleStateAgeInSeconds).toBe(ABANDONED_AFTER_SECONDS)
    expect(manager().settings.automaticSilentRenew).toBe(false)
  })

  it('builds the callback URL from the origin, with nothing else in it', () => {
    expect(callbackUrl('http://localhost:5173')).toBe('http://localhost:5173/auth/callback')
    expect(callbackUrl('http://localhost:5173/')).toBe('http://localhost:5173/auth/callback')
  })

  it('builds the post-logout URL from the origin: the start page, nothing else', () => {
    expect(signedOutUrl('http://localhost:5173')).toBe('http://localhost:5173/')
  })
})

describe('starting a sign-in', () => {
  it('sends the browser to Keycloak with code + PKCE S256 + state + nonce, and nothing secret in the address', async () => {
    const { url, params } = await begin()

    expect(`${url.origin}${url.pathname}`).toBe(DISCOVERY.authorization_endpoint)
    expect(params.get('client_id')).toBe('accesshub-portal')
    expect(params.get('redirect_uri')).toBe('http://localhost:5173/auth/callback')
    expect(params.get('response_type')).toBe('code')
    expect(params.get('scope')).toBe(OIDC_SCOPE)
    expect(params.get('code_challenge_method')).toBe('S256')
    expect(params.get('code_challenge')).toMatch(/^[A-Za-z0-9_-]{43}$/)
    expect(params.get('state')).toMatch(/^[0-9a-f]{32}$/)
    expect(params.get('nonce')).toMatch(/^[A-Za-z0-9_-]{43}$/) // 32 random bytes
    expect(params.has('code_verifier')).toBe(false)
    expect([...params.keys()].sort()).toEqual(['client_id', 'code_challenge', 'code_challenge_method', 'nonce', 'redirect_uri', 'response_type', 'scope', 'state'])
  })

  it('every sign-in gets a new state, nonce and PKCE challenge', async () => {
    const first = (await begin()).params
    const second = (await begin()).params

    for (const name of ['state', 'nonce', 'code_challenge']) expect(first.get(name)).not.toBe(second.get(name))
  })

  it('keeps ONLY the transaction in sessionStorage - code_verifier, nonce, return path - and nothing in localStorage', async () => {
    const { params } = await begin()

    expect(window.sessionStorage.length).toBe(1)
    expect(window.sessionStorage.key(0)).toBe(`${STORAGE_PREFIX}${params.get('state')}`)
    const transaction = JSON.parse(window.sessionStorage.getItem(`${STORAGE_PREFIX}${params.get('state')}`)!)
    expect(await s256(transaction.code_verifier)).toBe(params.get('code_challenge'))
    expect(transaction.nonce).toBe(params.get('nonce'))
    expect(transaction.data).toEqual({ returnTo: '/account', nonce: params.get('nonce') })
    expect(window.localStorage.length).toBe(0)
    expect(document.cookie).toBe('')
  })

  it('reauthenticate: asks Keycloak for a new passkey check (max_age=0); a normal sign-in does not', async () => {
    const normal = (await begin()).params
    await startSignIn('/account', manager(), { reauthenticate: true })
    const forced = new URL(navigated[navigated.length - 1]).searchParams

    expect(normal.has('max_age')).toBe(false)
    expect(normal.has('prompt')).toBe(false)
    expect(forced.get('max_age')).toBe('0')
    expect(forced.has('prompt')).toBe(false)
    expect(forced.get('code_challenge_method')).toBe('S256') // everything else unchanged
    expect(forced.get('nonce')).toMatch(/^[A-Za-z0-9_-]{43}$/)
  })

  it("addPasskey (step 3.7): Keycloak's own registration action, and only that - still a full, checked sign-in", async () => {
    await startSignIn('/account', manager(), { addPasskey: true })
    const params = new URL(navigated[navigated.length - 1]).searchParams

    expect(ADD_PASSKEY_ACTION).toBe('webauthn-register-passwordless')
    expect(params.get('kc_action')).toBe(ADD_PASSKEY_ACTION)
    expect(params.has('max_age')).toBe(false) // Keycloak itself requires a recent sign-in for this action (K7)
    expect(params.has('prompt')).toBe(false)
    expect([...params.keys()].sort()).toEqual([
      'client_id',
      'code_challenge',
      'code_challenge_method',
      'kc_action',
      'nonce',
      'redirect_uri',
      'response_type',
      'scope',
      'state',
    ])
    const transaction = JSON.parse(window.sessionStorage.getItem(`${STORAGE_PREFIX}${params.get('state')}`)!)
    expect(transaction.data).toEqual({ returnTo: '/account', nonce: params.get('nonce') }) // same transaction, same checks
  })

  it('a normal sign-in, or addPasskey: false, never carries kc_action', async () => {
    const normal = (await begin()).params
    await startSignIn('/account', manager(), { addPasskey: false, reauthenticate: true })
    const notAdding = new URL(navigated[navigated.length - 1]).searchParams

    expect(normal.has('kc_action')).toBe(false)
    expect(notAdding.has('kc_action')).toBe(false)
  })

  it.each(['https://evil.example/', '//evil.example', 'javascript:alert(1)', 'account', '/\\evil.example'])(
    'refuses to come back to %s: nothing stored, nowhere navigated',
    async (returnTo) => {
      await expect(startSignIn(returnTo, manager())).rejects.toEqual(new SignInError('invalid_return_path'))
      expect(navigated).toEqual([])
      expect(window.sessionStorage.length).toBe(0)
    },
  )
})

describe('completing a sign-in', () => {
  it('exchanges the code with the PKCE code_verifier, returns the transaction nonce and return path, keeps tokens in memory', async () => {
    const { m, params } = await begin(manager(), '/account')
    arriveAtCallback({ code: CODE, state: params.get('state')! })

    const done = await completeSignIn(m)

    expect(tokenRequests).toHaveLength(1)
    const request = tokenRequests[0]
    expect(request.get('grant_type')).toBe('authorization_code')
    expect(request.get('code')).toBe(CODE)
    expect(request.get('client_id')).toBe('accesshub-portal')
    expect(request.get('redirect_uri')).toBe('http://localhost:5173/auth/callback')
    expect(await s256(request.get('code_verifier')!)).toBe(params.get('code_challenge'))
    expect(done.returnTo).toBe('/account')
    expect(done.transactionNonce).toBe(params.get('nonce'))
    expect(done.user.access_token).toBe(ACCESS_TOKEN)
    expect((await m.getUser())?.access_token).toBe(ACCESS_TOKEN) // held by the in-memory store
  })

  it('removes the transaction and leaves no token in sessionStorage, localStorage or cookies', async () => {
    const { m, params } = await begin()
    arriveAtCallback({ code: CODE, state: params.get('state')! })
    await completeSignIn(m)

    expect(window.sessionStorage.length).toBe(0)
    expect(window.localStorage.length).toBe(0)
    expect(document.cookie).toBe('')
    for (const secret of [ACCESS_TOKEN, REFRESH_TOKEN, ...issuedIdTokens]) {
      expect(allStorageText()).not.toContain(secret)
      expect(storageWrites.filter(([, value]) => value.includes(secret))).toEqual([]) // never written, not even briefly
    }
  })

  it('nothing survives a page reload: a new client (a new page) has no user', async () => {
    const { m, params } = await begin()
    arriveAtCallback({ code: CODE, state: params.get('state')! })
    await completeSignIn(m)

    expect(await manager().getUser()).toBeNull()
  })

  it('uses the stored transaction nonce, never one supplied in the callback address', async () => {
    const { m, params } = await begin()
    arriveAtCallback({ code: CODE, state: params.get('state')!, nonce: 'attacker-chosen-nonce-value' })

    const done = await completeSignIn(m)
    expect(done.transactionNonce).toBe(params.get('nonce'))
  })
})

describe('state validation', () => {
  it('refuses a callback whose state matches no transaction, without any token request', async () => {
    const { m } = await begin()
    arriveAtCallback({ code: CODE, state: 'f'.repeat(32) })

    await expect(completeSignIn(m)).rejects.toEqual(new SignInError('invalid_callback'))
    expect(tokenRequests).toHaveLength(0)
  })

  // Step 3.9 (K21): refused all the same, as "no_answer" - the REAL library's refusal of an address without a state
  // (this pins its wording: a library update that changes it fails here, not silently in the portal).
  it.each([
    ['no state', { code: CODE }],
    ['nothing at all (e.g. a "back to application" link)', {}],
    ['an error but no state', { error: 'access_denied' }],
  ])('refuses a callback with %s as "no_answer", without any token request', async (_label, query) => {
    const { m } = await begin()
    arriveAtCallback(query)

    await expect(completeSignIn(m)).rejects.toEqual(new SignInError('no_answer'))
    expect(tokenRequests).toHaveLength(0)
    expect(await currentUser(m)).toBeNull()
  })

  it('a callback works once: replaying the same address is refused and sends no second token request', async () => {
    const { m, params } = await begin()
    arriveAtCallback({ code: CODE, state: params.get('state')! })
    await completeSignIn(m)

    await expect(completeSignIn(manager())).rejects.toEqual(new SignInError('invalid_callback'))
    expect(tokenRequests).toHaveLength(1)
  })

  it('refuses a transaction whose stored return path was tampered with, and keeps no user', async () => {
    const { m, params } = await begin()
    const key = `${STORAGE_PREFIX}${params.get('state')}`
    const stored = JSON.parse(window.sessionStorage.getItem(key)!)
    window.sessionStorage.setItem(key, JSON.stringify({ ...stored, data: { ...stored.data, returnTo: 'https://evil.example/' } }))
    arriveAtCallback({ code: CODE, state: params.get('state')! })

    await expect(completeSignIn(m)).rejects.toEqual(new SignInError('invalid_callback'))
    expect(await m.getUser()).toBeNull()
  })
})

describe('nonce validation', () => {
  it('refuses an ID token whose nonce is not the transaction nonce; the transaction is gone and no user is kept', async () => {
    idTokenNonce = () => `x${'0'.repeat(42)}`
    const { m, params } = await begin()
    arriveAtCallback({ code: CODE, state: params.get('state')! })

    await expect(completeSignIn(m)).rejects.toEqual(new SignInError('invalid_callback'))
    expect(window.sessionStorage.length).toBe(0)
    expect(await m.getUser()).toBeNull()
  })
})

describe('errors', () => {
  it('a Keycloak error in the callback: fixed message only (never the description), transaction removed', async () => {
    const { m, params } = await begin()
    arriveAtCallback({ error: 'access_denied', error_description: '<b>KEYCLOAK-TEXT-not-shown</b>', state: params.get('state')! })

    const error = await completeSignIn(m).catch((e: unknown) => e)
    expect(error).toEqual(new SignInError('keycloak_error'))
    expect(String((error as Error).message)).not.toContain('KEYCLOAK-TEXT')
    expect(tokenRequests).toHaveLength(0)
    expect(window.sessionStorage.length).toBe(0)
  })

  it('a refused code exchange (e.g. invalid_grant): fixed message, no user, transaction removed', async () => {
    tokenAnswer = () => json({ error: 'invalid_grant', error_description: 'TOKEN-ENDPOINT-TEXT-not-shown' }, 400)
    const { m, params } = await begin()
    arriveAtCallback({ code: CODE, state: params.get('state')! })

    const error = await completeSignIn(m).catch((e: unknown) => e)
    expect(error).toEqual(new SignInError('keycloak_error'))
    expect(String((error as Error).message)).not.toContain('TOKEN-ENDPOINT-TEXT')
    expect(await m.getUser()).toBeNull()
    expect(window.sessionStorage.length).toBe(0)
  })
})

describe('no automatic renewal, no hidden frames, no pop-ups', () => {
  it('does not renew the tokens by itself when they expire', async () => {
    vi.useFakeTimers({ toFake: ['setTimeout', 'setInterval', 'Date'] })
    tokenAnswer = null
    const { m, params } = await begin()
    arriveAtCallback({ code: CODE, state: params.get('state')! })
    await completeSignIn(m)

    await vi.advanceTimersByTimeAsync(10 * 60 * 1000) // twice the 5-minute token lifetime
    expect(tokenRequests).toHaveLength(1) // only the code exchange - no refresh_token request
  })

  it('refuses hidden-iframe and pop-up sign-in even if their redirect URIs were configured', async () => {
    const openSpy = vi.spyOn(window, 'open')
    const m = buildUserManager({
      ...oidcSettings(CONFIG, ORIGIN),
      silent_redirect_uri: `${ORIGIN}/silent`,
      popup_redirect_uri: `${ORIGIN}/popup`,
    })

    await expect(m.signinSilent()).rejects.toEqual(new SignInError('not_allowed'))
    await expect(m.signinPopup()).rejects.toEqual(new SignInError('not_allowed'))
    expect(document.querySelectorAll('iframe')).toHaveLength(0)
    expect(openSpy).not.toHaveBeenCalled()
  })
})

describe('discarding a sign-in (step 3: failed callback or unverified ID token)', () => {
  it('removes the user and its tokens from memory and every transaction of this tab', async () => {
    const first = await begin() // stays unfinished: a second transaction in the same tab
    const { m, params } = await begin(first.m) // the fake Keycloak answers with THIS sign-in's nonce
    arriveAtCallback({ code: CODE, state: params.get('state')! })
    await completeSignIn(m)
    expect((await m.getUser())?.access_token).toBe(ACCESS_TOKEN)
    expect(window.sessionStorage.length).toBe(1)

    await discardSignIn(m)

    expect(await m.getUser()).toBeNull()
    expect(window.sessionStorage.length).toBe(0)
    expect(window.localStorage.length).toBe(0)
  })

  it('is harmless when there is nothing to discard', async () => {
    const m = manager()
    await expect(discardSignIn(m)).resolves.toBeUndefined()
    expect(await m.getUser()).toBeNull()
  })
})

/** A completed sign-in whose tokens are in `m`'s in-memory store. */
async function signedIn(m = manager()) {
  const { params } = await begin(m)
  arriveAtCallback({ code: CODE, state: params.get('state')! })
  await completeSignIn(m)
  window.history.replaceState(null, '', '/')
  return m
}

const ROTATED_ACCESS = `fake-access-token-rotated-${'0'.repeat(8)}`
const ROTATED_REFRESH = `fake-refresh-token-rotated-${'0'.repeat(8)}`

function rotatedAnswer(idToken = fakeIdToken('not-checked-on-refresh')): Response {
  return json({ access_token: ROTATED_ACCESS, refresh_token: ROTATED_REFRESH, id_token: idToken, token_type: 'Bearer', expires_in: 300 })
}

describe('renewing on demand (refresh token only)', () => {
  it('sends ONE refresh_token request with the current refresh token; the rotated tokens replace the old ones in memory', async () => {
    const m = await signedIn()
    tokenAnswer = () => rotatedAnswer()

    const renewed = await renewSignIn(m)

    expect(tokenRequests).toHaveLength(2) // the code exchange, then exactly one refresh
    expect(tokenRequests[1].get('grant_type')).toBe('refresh_token')
    expect(tokenRequests[1].get('refresh_token')).toBe(REFRESH_TOKEN)
    expect(tokenRequests[1].get('client_id')).toBe('accesshub-portal')
    expect(renewed.access_token).toBe(ROTATED_ACCESS)
    expect((await currentUser(m))?.refresh_token).toBe(ROTATED_REFRESH) // rotated: the old one is gone from memory
    expect(document.querySelectorAll('iframe')).toHaveLength(0)
    expect(window.sessionStorage.length).toBe(0)
    expect(window.localStorage.length).toBe(0)
    for (const secret of [ROTATED_ACCESS, ROTATED_REFRESH]) {
      expect(storageWrites.filter(([, value]) => value.includes(secret))).toEqual([])
    }
  })

  it('without a refresh token in memory: refused before any request (never the iframe path)', async () => {
    await expect(renewSignIn(manager())).rejects.toEqual(new SignInError('renewal_failed'))
    expect(fetchMock).not.toHaveBeenCalled()
    expect(document.querySelectorAll('iframe')).toHaveLength(0)
  })

  it("a refused refresh (e.g. a reused or expired refresh token): fixed error, never Keycloak's text", async () => {
    const m = await signedIn()
    tokenAnswer = () => json({ error: 'invalid_grant', error_description: 'KEYCLOAK-REFRESH-TEXT-not-shown' }, 400)

    const error = await renewSignIn(m).catch((e: unknown) => e)
    expect(error).toEqual(new SignInError('renewal_failed'))
    expect(String((error as Error).message)).not.toContain('KEYCLOAK-REFRESH-TEXT')
  })

  it('a network failure during the refresh: the same fixed error', async () => {
    const m = await signedIn()
    tokenAnswer = () => {
      throw new TypeError('NETWORK-DETAIL-not-shown')
    }
    const error = await renewSignIn(m).catch((e: unknown) => e)
    expect(error).toEqual(new SignInError('renewal_failed'))
    expect(String((error as Error).message)).not.toContain('NETWORK-DETAIL')
  })

  it('a renewed ID token for ANOTHER subject is refused, and the original user is not replaced', async () => {
    const m = await signedIn()
    const now = Math.floor(Date.now() / 1000)
    const otherClaims = { iss: ISSUER, aud: 'accesshub-portal', azp: 'accesshub-portal', sub: '00000000-0000-4000-8000-000000000099', iat: now, exp: now + 300, typ: 'ID' }
    tokenAnswer = () => rotatedAnswer(`${b64url({ alg: 'RS256', typ: 'JWT', kid: 'fake-key' })}.${b64url(otherClaims)}.fake-signature`)

    await expect(renewSignIn(m)).rejects.toEqual(new SignInError('renewal_failed'))
    expect((await currentUser(m))?.access_token).toBe(ACCESS_TOKEN)
  })
})

describe('forgetting the tokens', () => {
  it('removes the user from memory but leaves OIDC transactions alone', async () => {
    const m = await signedIn()
    await begin(m) // a new sign-in has started in this tab: its transaction must survive

    await forgetTokens(m)

    expect(await currentUser(m)).toBeNull()
    expect(window.sessionStorage.length).toBe(1)
  })
})

describe('signing out (Option A: no id_token_hint)', () => {
  it('removes the tokens BEFORE leaving, and the logout address holds only client_id and the post-logout URI', async () => {
    let userWhenLeaving: unknown = 'not navigated yet'
    let transactionsWhenLeaving = -1
    const leaving: INavigator = {
      prepare: async () => ({
        navigate: async ({ url }) => {
          if (url.startsWith(DISCOVERY.end_session_endpoint)) {
            userWhenLeaving = await m.getUser()
            transactionsWhenLeaving = window.sessionStorage.length
          }
          navigated.push(url)
          return { url }
        },
        close: () => {},
      }),
      callback: async () => {},
    }
    const m = createUserManager(CONFIG, ORIGIN, leaving)
    await signedIn(m)
    await begin(m) // an unfinished sign-in in this tab: its transaction is discarded too
    expect(window.sessionStorage.length).toBe(1)

    await startSignOut(m)

    expect(userWhenLeaving).toBeNull()
    expect(transactionsWhenLeaving).toBe(0)
    expect(await m.getUser()).toBeNull()
    const url = new URL(navigated[navigated.length - 1])
    expect(`${url.origin}${url.pathname}`).toBe(DISCOVERY.end_session_endpoint)
    expect([...url.searchParams.keys()].sort()).toEqual(['client_id', 'post_logout_redirect_uri'])
    expect(url.searchParams.get('client_id')).toBe('accesshub-portal')
    expect(url.searchParams.get('post_logout_redirect_uri')).toBe('http://localhost:5173/')
    for (const secret of [ACCESS_TOKEN, REFRESH_TOKEN, ...issuedIdTokens]) expect(url.href).not.toContain(secret)
    expect(window.sessionStorage.length).toBe(0) // and no logout state was stored
    expect(tokenRequests).toHaveLength(1) // only the code exchange: no revocation, no refresh
  })

  it('works with nothing signed in, and still sends no id_token_hint', async () => {
    await startSignOut(manager())
    const url = new URL(navigated[navigated.length - 1])
    expect(url.searchParams.has('id_token_hint')).toBe(false)
    expect([...url.searchParams.keys()].sort()).toEqual(['client_id', 'post_logout_redirect_uri'])
  })
})

describe('abandoned sign-ins', () => {
  it('a sign-in that never came back is deleted after 15 minutes; a recent one is kept', async () => {
    vi.useFakeTimers({ toFake: ['Date'] })
    vi.setSystemTime(new Date('2026-12-01T10:00:00Z'))
    const m = manager()
    await begin(m)
    vi.setSystemTime(new Date('2026-12-01T10:14:00Z'))
    await begin(m)
    expect(window.sessionStorage.length).toBe(2)

    vi.setSystemTime(new Date('2026-12-01T10:16:00Z'))
    await cleanUpAbandonedSignIns(m)
    expect(window.sessionStorage.length).toBe(1) // the 10:00 one is gone, the 10:14 one is kept
  })
})
