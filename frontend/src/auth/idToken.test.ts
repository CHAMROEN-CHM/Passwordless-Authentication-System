// The ID-token verifier against tokens signed at test time with GENERATED RSA keys (Web Crypto). No real token, key
// or credential appears anywhere; tokens are built at runtime, so no token-shaped literal is in this file either.
import { afterEach, beforeAll, beforeEach, describe, expect, it, vi } from 'vitest'
import {
  ALLOWED_ALGORITHM,
  CLOCK_TOLERANCE_SECONDS,
  IdTokenError,
  JWKS_CACHE_SECONDS,
  JwksKeyStore,
  MAX_LIFETIME_SECONDS,
  MAX_TOKEN_BYTES,
  expectationsFor,
  verifyIdToken,
  verifySignIn,
  type IdTokenErrorKind,
  type IdTokenExpectations,
} from './idToken.ts'
import type { CompletedSignIn } from './oidc.ts'

const ISSUER = 'http://localhost:8080/realms/accesshub'
const CLIENT = 'accesshub-portal'
const NONCE = `test-transaction-nonce-${'0'.repeat(20)}` // 43 characters, obviously fake
const SUBJECT = '00000000-0000-4000-8000-000000000001'
const NOW = Date.parse('2026-12-01T10:00:00Z')
const NOW_S = NOW / 1000
const EXPECTED: IdTokenExpectations = { issuer: ISSUER, clientId: CLIENT, nonce: NONCE }

type Pair = CryptoKeyPair
let keycloakA: Pair
let keycloakB: Pair
let attacker: Pair
let weak: Pair

async function rsa(bits: number): Promise<Pair> {
  return crypto.subtle.generateKey(
    { name: 'RSASSA-PKCS1-v1_5', modulusLength: bits, publicExponent: new Uint8Array([1, 0, 1]), hash: 'SHA-256' },
    true,
    ['sign', 'verify'],
  ) as Promise<Pair>
}

async function publicJwk(pair: Pair, kid: string, extra: Record<string, unknown> = {}) {
  const jwk = await crypto.subtle.exportKey('jwk', pair.publicKey)
  return { kid, kty: 'RSA', use: 'sig', alg: 'RS256', n: jwk.n, e: jwk.e, ...extra }
}

function b64url(bytes: Uint8Array): string {
  let binary = ''
  for (const byte of bytes) binary += String.fromCharCode(byte)
  return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '')
}

const encodeJson = (value: unknown) => b64url(new TextEncoder().encode(JSON.stringify(value)))

function claims(overrides: Record<string, unknown> = {}): Record<string, unknown> {
  const base: Record<string, unknown> = {
    iss: ISSUER,
    aud: CLIENT,
    azp: CLIENT,
    sub: SUBJECT,
    typ: 'ID',
    iat: NOW_S - 10,
    exp: NOW_S - 10 + MAX_LIFETIME_SECONDS,
    auth_time: NOW_S - 12,
    nonce: NONCE,
    ...overrides,
  }
  for (const [name, value] of Object.entries(base)) if (value === undefined) delete base[name] // undefined = missing
  return base
}

async function signed(payload: unknown, header: Record<string, unknown> = {}, key: CryptoKey = keycloakA.privateKey): Promise<string> {
  const head = encodeJson({ alg: 'RS256', typ: 'JWT', kid: 'key-a', ...header })
  const body = typeof payload === 'string' ? payload : encodeJson(payload)
  const signature = await crypto.subtle.sign({ name: 'RSASSA-PKCS1-v1_5' }, key, new TextEncoder().encode(`${head}.${body}`))
  return `${head}.${body}.${b64url(new Uint8Array(signature))}`
}

/** A key store whose JWKS loader answers the given documents in turn (the last one repeats). */
function storeWith(...documents: unknown[]) {
  let call = 0
  const loader = vi.fn(async () => documents[Math.min(call++, documents.length - 1)])
  let clock = NOW
  const store = new JwksKeyStore(loader, () => clock)
  return { store, loader, advance: (ms: number) => (clock += ms) }
}

async function jwksA() {
  return { keys: [await publicJwk(keycloakA, 'key-a')] }
}

async function kindOf(promise: Promise<unknown>): Promise<IdTokenErrorKind | 'accepted'> {
  try {
    await promise
    return 'accepted'
  } catch (error) {
    if (error instanceof IdTokenError) {
      expect(error.message).toBe('The sign-in could not be verified.') // one fixed message, no token data
      return error.kind
    }
    throw error
  }
}

beforeAll(async () => {
  ;[keycloakA, keycloakB, attacker, weak] = await Promise.all([rsa(2048), rsa(2048), rsa(2048), rsa(1024)])
})

beforeEach(() => {
  vi.stubGlobal('fetch', vi.fn(() => Promise.reject(new Error('the verifier must not fetch anything itself in tests'))))
  for (const name of ['log', 'info', 'warn', 'error', 'debug'] as const) vi.spyOn(console, name)
})

afterEach(() => {
  for (const name of ['log', 'info', 'warn', 'error', 'debug'] as const) expect(console[name]).not.toHaveBeenCalled()
  vi.restoreAllMocks()
  vi.unstubAllGlobals()
})

describe('policy values (the backend uses the same: backend/app/auth/tokens.py and jwks.py)', () => {
  it('RS256 only, 8 KiB, 30 s clock tolerance, 300 s lifetime, keys cached 300 s', () => {
    // Literals on purpose: the tests below compute with these constants, so only this test notices a loosened limit.
    expect(ALLOWED_ALGORITHM).toBe('RS256')
    expect(MAX_TOKEN_BYTES).toBe(8192)
    expect(CLOCK_TOLERANCE_SECONDS).toBe(30)
    expect(MAX_LIFETIME_SECONDS).toBe(300)
    expect(JWKS_CACHE_SECONDS).toBe(300)
  })

  it('a token just under 8 KiB is still accepted (the limit is not stricter than documented)', async () => {
    const { store } = storeWith(await jwksA())
    const token = await signed(claims({ padding: 'x'.repeat(5000) }))
    expect(new TextEncoder().encode(token).length).toBeLessThan(8192)
    expect(await kindOf(verifyIdToken(token, EXPECTED, store, NOW))).toBe('accepted')
  })
})

describe('a valid ID token', () => {
  it('is accepted: RS256 signature from Keycloak key, exact issuer, audience, azp, typ, times and transaction nonce', async () => {
    const { store, loader } = storeWith(await jwksA())

    const verified = await verifyIdToken(await signed(claims()), EXPECTED, store, NOW)

    expect(verified.subject).toBe(SUBJECT)
    expect(verified.issuedAt).toBe(NOW_S - 10)
    expect(verified.expiresAt).toBe(NOW_S - 10 + MAX_LIFETIME_SECONDS)
    expect(verified.authTime).toBe(NOW_S - 12)
    expect(verified.claims.nonce).toBe(NONCE)
    expect(Object.isFrozen(verified.claims)).toBe(true)
    expect(loader).toHaveBeenCalledTimes(1)
  })

  it('an audience array with exactly the portal is accepted', async () => {
    const { store } = storeWith(await jwksA())
    expect(await kindOf(verifyIdToken(await signed(claims({ aud: [CLIENT] })), EXPECTED, store, NOW))).toBe('accepted')
  })

  it(`the documented ${CLOCK_TOLERANCE_SECONDS} s clock tolerance: just expired and slightly early are accepted`, async () => {
    const { store } = storeWith(await jwksA())
    const lateButTolerated = claims({ iat: NOW_S - 300, exp: NOW_S - CLOCK_TOLERANCE_SECONDS + 1 })
    const earlyButTolerated = claims({ iat: NOW_S + CLOCK_TOLERANCE_SECONDS, exp: NOW_S + CLOCK_TOLERANCE_SECONDS + 60 })

    expect(await kindOf(verifyIdToken(await signed(lateButTolerated), EXPECTED, store, NOW))).toBe('accepted')
    expect(await kindOf(verifyIdToken(await signed(earlyButTolerated), EXPECTED, store, NOW))).toBe('accepted')
  })
})

describe('claims (every token below has a VALID signature)', () => {
  it.each<[string, Record<string, unknown>, IdTokenErrorKind]>([
    ['wrong issuer', { iss: 'http://localhost:8080/realms/other' }, 'wrong_issuer'],
    ['issuer with a trailing slash', { iss: `${ISSUER}/` }, 'wrong_issuer'],
    ['issuer in another case', { iss: ISSUER.toUpperCase() }, 'wrong_issuer'],
    ['issuer of another origin', { iss: 'http://127.0.0.1:8080/realms/accesshub' }, 'wrong_issuer'],
    ['wrong audience', { aud: 'accesshub-api' }, 'wrong_audience'],
    ['missing audience', { aud: undefined }, 'wrong_audience'],
    ['an extra audience', { aud: [CLIENT, 'accesshub-api'] }, 'wrong_audience'],
    ['an empty audience list', { aud: [] }, 'wrong_audience'],
    ['a numeric audience', { aud: 42 }, 'wrong_audience'],
    ['wrong azp', { azp: 'accesshub-admin' }, 'wrong_azp'],
    ['missing azp', { azp: undefined }, 'wrong_azp'],
    ['a malformed (non-string) azp', { azp: [CLIENT] }, 'wrong_azp'],
    ['an access token (typ Bearer)', { typ: 'Bearer' }, 'wrong_type'],
    ['missing typ', { typ: undefined }, 'wrong_type'],
    ['expired beyond the tolerance', { iat: NOW_S - CLOCK_TOLERANCE_SECONDS - 100, exp: NOW_S - CLOCK_TOLERANCE_SECONDS }, 'expired'],
    ['issued in the future beyond the tolerance', { iat: NOW_S + CLOCK_TOLERANCE_SECONDS + 1, exp: NOW_S + 200 }, 'issued_in_future'],
    ['a lifetime above 300 s', { iat: NOW_S - 10, exp: NOW_S - 10 + MAX_LIFETIME_SECONDS + 1 }, 'lifetime_too_long'],
    ['exp not after iat', { iat: NOW_S, exp: NOW_S }, 'invalid_claims'],
    ['missing iat', { iat: undefined }, 'invalid_claims'],
    ['missing exp', { exp: undefined }, 'invalid_claims'],
    ['iat as a string', { iat: String(NOW_S - 10) }, 'invalid_claims'],
    ['iat as a fraction', { iat: NOW_S - 10.5 }, 'invalid_claims'],
    ['a negative exp', { exp: -1 }, 'invalid_claims'],
    ['auth_time as a string', { auth_time: 'yesterday' }, 'invalid_claims'],
    ['missing issuer', { iss: undefined }, 'invalid_claims'],
    ['missing subject', { sub: undefined }, 'invalid_claims'],
    ['a subject that is not a Keycloak user id', { sub: 'admin' }, 'invalid_claims'],
    ['a numeric subject', { sub: 12345 }, 'invalid_claims'],
    ['wrong nonce', { nonce: `other-transaction-nonce-${'0'.repeat(19)}` }, 'nonce_mismatch'],
    ['missing nonce', { nonce: undefined }, 'nonce_mismatch'],
    ['a non-string nonce', { nonce: 12345 }, 'nonce_mismatch'],
  ])('refuses %s', async (_label, overrides, kind) => {
    const { store } = storeWith(await jwksA())
    expect(await kindOf(verifyIdToken(await signed(claims(overrides)), EXPECTED, store, NOW))).toBe(kind)
  })

  it.each([
    ['empty', ''],
    ['too short', 'short-nonce'],
  ])('refuses everything when the transaction nonce is %s - and fetches no keys', async (_label, nonce) => {
    const { store, loader } = storeWith(await jwksA())
    expect(await kindOf(verifyIdToken(await signed(claims({ nonce })), { ...EXPECTED, nonce }, store, NOW))).toBe('nonce_mismatch')
    expect(loader).not.toHaveBeenCalled()
  })
})

describe('algorithm, key id and signature', () => {
  it('refuses alg "none" (unsigned) without fetching keys', async () => {
    const { store, loader } = storeWith(await jwksA())
    const unsigned = `${encodeJson({ alg: 'none', typ: 'JWT' })}.${encodeJson(claims())}.`

    expect(await kindOf(verifyIdToken(unsigned, EXPECTED, store, NOW))).toBe('algorithm_not_allowed')
    expect(loader).not.toHaveBeenCalled()
  })

  it.each(['HS256', 'RS512', 'PS256', 'ES256', 'EdDSA', 'rs256', ''])('refuses alg %j without fetching keys', async (alg) => {
    const { store, loader } = storeWith(await jwksA())
    expect(await kindOf(verifyIdToken(await signed(claims(), { alg }), EXPECTED, store, NOW))).toBe('algorithm_not_allowed')
    expect(loader).not.toHaveBeenCalled()
  })

  it('refuses a missing or malformed kid', async () => {
    const { store } = storeWith(await jwksA())
    for (const kid of [undefined, 42, '', 'has spaces']) {
      expect(await kindOf(verifyIdToken(await signed(claims(), { kid }), EXPECTED, store, NOW))).toBe('missing_kid')
    }
  })

  it('refuses a payload changed after signing', async () => {
    const { store } = storeWith(await jwksA())
    const [head, , signature] = (await signed(claims())).split('.')
    const forged = `${head}.${encodeJson(claims({ sub: '00000000-0000-4000-8000-000000000002' }))}.${signature}`

    expect(await kindOf(verifyIdToken(forged, EXPECTED, store, NOW))).toBe('bad_signature')
  })

  it("refuses an attacker's key that reuses Keycloak's kid", async () => {
    const { store } = storeWith(await jwksA())
    expect(await kindOf(verifyIdToken(await signed(claims(), {}, attacker.privateKey), EXPECTED, store, NOW))).toBe('bad_signature')
  })

  it('refuses a truncated signature', async () => {
    const { store } = storeWith(await jwksA())
    const token = await signed(claims())
    expect(await kindOf(verifyIdToken(token.slice(0, -10), EXPECTED, store, NOW))).toBe('bad_signature')
  })

  it('never follows keys or key URLs named in the token header (jku, x5u, jwk, x5c)', async () => {
    const { store, loader } = storeWith(await jwksA())
    const embedded = await publicJwk(attacker, 'key-a')
    const header = { jku: 'https://evil.example/jwks', x5u: 'https://evil.example/cert', jwk: embedded, x5c: ['AAAA'] }

    expect(await kindOf(verifyIdToken(await signed(claims(), header, attacker.privateKey), EXPECTED, store, NOW))).toBe('bad_signature')
    expect(loader).toHaveBeenCalledTimes(1) // only the configured JWKS
    expect(fetch).not.toHaveBeenCalled()
  })
})

describe('JWKS: cache, unknown kid, refresh', () => {
  it('uses the cached keys for the next token (no second fetch)', async () => {
    const { store, loader } = storeWith(await jwksA())
    await verifyIdToken(await signed(claims()), EXPECTED, store, NOW)
    await verifyIdToken(await signed(claims()), EXPECTED, store, NOW)

    expect(loader).toHaveBeenCalledTimes(1)
  })

  it('re-reads the keys once the cache is 5 minutes old', async () => {
    const { store, loader, advance } = storeWith(await jwksA())
    await verifyIdToken(await signed(claims()), EXPECTED, store, NOW)
    advance(5 * 60 * 1000)
    await verifyIdToken(await signed(claims()), EXPECTED, store, NOW)

    expect(loader).toHaveBeenCalledTimes(2)
  })

  it('an unknown kid makes exactly ONE refresh, which finds a rotated key', async () => {
    const rotated = { keys: [await publicJwk(keycloakA, 'key-a'), await publicJwk(keycloakB, 'key-b')] }
    const { store, loader } = storeWith(await jwksA(), rotated)
    await verifyIdToken(await signed(claims()), EXPECTED, store, NOW) // caches key-a

    const token = await signed(claims(), { kid: 'key-b' }, keycloakB.privateKey)
    expect(await kindOf(verifyIdToken(token, EXPECTED, store, NOW))).toBe('accepted')
    expect(loader).toHaveBeenCalledTimes(2)
  })

  it('a kid still unknown after that one refresh is refused - no second refresh, no other key tried', async () => {
    const { store, loader } = storeWith(await jwksA())
    await verifyIdToken(await signed(claims()), EXPECTED, store, NOW)

    const token = await signed(claims(), { kid: 'key-b' }, keycloakB.privateKey)
    expect(await kindOf(verifyIdToken(token, EXPECTED, store, NOW))).toBe('unknown_kid')
    expect(loader).toHaveBeenCalledTimes(2)
  })

  it('an unknown kid on the first verification: one fetch, then refused', async () => {
    const { store, loader } = storeWith(await jwksA())
    const token = await signed(claims(), { kid: 'key-z' }, keycloakB.privateKey)

    expect(await kindOf(verifyIdToken(token, EXPECTED, store, NOW))).toBe('unknown_kid')
    expect(loader).toHaveBeenCalledTimes(1)
  })

  it('never uses an encryption key, a key for another algorithm, a weak key or an ambiguous kid', async () => {
    const cases: Array<[string, unknown]> = [
      ['use=enc', { keys: [await publicJwk(keycloakA, 'key-a', { use: 'enc', alg: 'RSA-OAEP' })] }],
      ['no use', { keys: [await publicJwk(keycloakA, 'key-a', { use: undefined })] }],
      ['alg RS512', { keys: [await publicJwk(keycloakA, 'key-a', { alg: 'RS512' })] }],
      ['1024-bit key', { keys: [await publicJwk(weak, 'key-a')] }],
      ['two keys with one kid', { keys: [await publicJwk(keycloakA, 'key-a'), await publicJwk(attacker, 'key-a')] }],
      ['a broken modulus', { keys: [{ ...(await publicJwk(keycloakA, 'key-a')), n: 'not*base64url' }] }],
      ['kty EC', { keys: [{ ...(await publicJwk(keycloakA, 'key-a')), kty: 'EC' }] }],
    ]
    for (const [label, jwks] of cases) {
      const { store } = storeWith(jwks)
      const token = await signed(claims(), {}, label === '1024-bit key' ? weak.privateKey : keycloakA.privateKey)
      expect([label, await kindOf(verifyIdToken(token, EXPECTED, store, NOW))]).toEqual([label, 'unknown_kid'])
    }
  })

  it.each<[string, unknown]>([
    ['null', null],
    ['an array', []],
    ['a string', 'not a jwks'],
    ['no keys', {}],
    ['keys not an array', { keys: 'x' }],
  ])('refuses when the JWKS document is %s', async (_label, document) => {
    const { store } = storeWith(document)
    expect(await kindOf(verifyIdToken(await signed(claims()), EXPECTED, store, NOW))).toBe('keys_unavailable')
  })

  it('refuses when the JWKS cannot be fetched (network failure), without passing the error on', async () => {
    const store = new JwksKeyStore(() => Promise.reject(new TypeError('NETWORK-DETAIL-not-shown')), () => NOW)
    const error = await verifyIdToken(await signed(claims()), EXPECTED, store, NOW).catch((e: unknown) => e)

    expect(error).toBeInstanceOf(IdTokenError)
    expect((error as IdTokenError).kind).toBe('keys_unavailable')
    expect(String(error)).not.toContain('NETWORK-DETAIL')
  })
})

describe('token structure', () => {
  it.each<[string, () => Promise<unknown> | unknown]>([
    ['not a string', () => 42],
    ['empty', () => ''],
    ['two parts', async () => (await signed(claims())).split('.').slice(0, 2).join('.')],
    ['four parts', async () => `${await signed(claims())}.extra`],
    ['a header that is not base64url', async () => `!!!.${(await signed(claims())).split('.').slice(1).join('.')}`],
    ['a header that is not JSON', async () => `${b64url(new TextEncoder().encode('not json'))}.${(await signed(claims())).split('.').slice(1).join('.')}`],
    ['a header that is a JSON array', async () => `${encodeJson(['RS256'])}.${(await signed(claims())).split('.').slice(1).join('.')}`],
    ['a payload that is not JSON', () => signed(b64url(new TextEncoder().encode('{"sub": broken')))],
    ['a payload that is JSON null', () => signed(encodeJson(null))],
    ['a payload that is not UTF-8', () => signed(b64url(new Uint8Array([0x7b, 0xff, 0x7d])))],
    ['an empty signature', async () => `${(await signed(claims())).split('.').slice(0, 2).join('.')}.`],
    ['a signature that is not base64url', async () => `${(await signed(claims())).split('.').slice(0, 2).join('.')}.@@@`],
    ['a critical header extension', () => signed(claims(), { crit: ['exp'] })],
    ['larger than 8 KiB', () => signed(claims({ padding: 'x'.repeat(8 * 1024) }))], // a literal: a raised limit must fail this
  ])('refuses %s as malformed', async (_label, make) => {
    const { store } = storeWith(await jwksA())
    expect(await kindOf(verifyIdToken(await make(), EXPECTED, store, NOW))).toBe('malformed')
  })
})

describe('connection to step 1 (completeSignIn)', () => {
  it('verifySignIn expects the TRANSACTION nonce - the nonce inside the token is never the expectation', async () => {
    const { store } = storeWith(await jwksA())
    const token = await signed(claims({ nonce: NONCE }))
    const done = (transactionNonce: string): CompletedSignIn => ({
      user: { id_token: token } as CompletedSignIn['user'],
      returnTo: '/account',
      transactionNonce,
    })

    expect(await kindOf(verifySignIn(done(NONCE), store, NOW))).toBe('accepted')
    expect(await kindOf(verifySignIn(done(`other-transaction-nonce-${'0'.repeat(19)}`), store, NOW))).toBe('nonce_mismatch')
  })

  it('a completed sign-in without an ID token is refused', async () => {
    const { store } = storeWith(await jwksA())
    const done: CompletedSignIn = { user: { id_token: undefined } as CompletedSignIn['user'], returnTo: '/', transactionNonce: NONCE }

    expect(await kindOf(verifySignIn(done, store, NOW))).toBe('malformed')
  })

  it('takes the issuer and client id from the configuration, never from the token', () => {
    expect(expectationsFor(NONCE)).toEqual({ issuer: ISSUER, clientId: CLIENT, nonce: NONCE })
  })
})
