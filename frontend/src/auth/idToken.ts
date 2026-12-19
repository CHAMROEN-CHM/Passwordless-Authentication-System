// Independent verification of the OIDC ID token in the browser (step 3.6.3.2, Phase A decision 1).
//
// Why: oidc-client-ts only DECODES the ID token (it checks `sub` and the nonce, never the signature, issuer, audience
// or expiry). This module verifies it completely with the browser's own Web Crypto API and Keycloak's public keys
// (JWKS) - no JWT library. It is for the ID token ONLY: every API request's access token is verified by the backend.
//
// Trust: the expected issuer, client id and JWKS address come from the portal's configuration; the expected nonce
// comes from the stored OIDC transaction (step 1's `transactionNonce`). Nothing that only the token or the callback
// address says is trusted: header fields such as jku, x5u, jwk or x5c are never read, and the payload is not used
// for anything until the signature has been verified. Every failure ends in an IdTokenError (fail closed) whose
// message is fixed - never the token, a claim, a key or Keycloak's text.
//
// The limits are the backend's (backend/app/auth/tokens.py and jwks.py), so both ends agree:
// RS256 only; at most 8 KiB; 30 s clock tolerance for exp and iat; exp - iat at most 300 s (Keycloak's token
// lifespan, which the ID token shares; the backend's access_token_max_lifetime_seconds); JWKS keys only with
// use=sig, kty=RSA, alg=RS256 (Keycloak also publishes an RSA-OAEP ENCRYPTION key - never used here).
import { fetchKeycloakJwks } from '../api/client.ts'
import { getConfig } from '../config.ts'
import type { PortalConfig } from '../portalConfig.ts'
import type { CompletedSignIn } from './oidc.ts'

export const ALLOWED_ALGORITHM = 'RS256'
export const MAX_TOKEN_BYTES = 8 * 1024
export const CLOCK_TOLERANCE_SECONDS = 30
export const MAX_LIFETIME_SECONDS = 300
/** Keys are re-read after this long (the backend's JWKS cache TTL). */
export const JWKS_CACHE_SECONDS = 300
const MIN_RSA_BITS = 2048
/** The transaction nonce is 32 random bytes, base64url: 43 characters (src/auth/oidc.ts). */
const MIN_NONCE_LENGTH = 43

const BASE64URL = /^[A-Za-z0-9_-]+$/
const KEY_ID = /^[\x21-\x7e]{1,200}$/ // printable ASCII, no spaces
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/ // Keycloak user ids (the backend's rule)

export type IdTokenErrorKind =
  | 'malformed' // not a compact JWS with JSON header and payload, too large, or an unsupported critical header
  | 'algorithm_not_allowed' // anything but RS256, including "none"
  | 'missing_kid'
  | 'unknown_kid' // no usable RS256 signing key with this id, even after one JWKS refresh
  | 'keys_unavailable' // the JWKS could not be fetched, or is not a JWKS document
  | 'bad_signature'
  | 'invalid_claims' // a required claim is missing or has the wrong type, or exp is not after iat
  | 'wrong_issuer'
  | 'wrong_audience'
  | 'wrong_azp'
  | 'wrong_type' // not an ID token (Keycloak marks ID tokens typ "ID", access tokens "Bearer")
  | 'expired'
  | 'issued_in_future'
  | 'lifetime_too_long'
  | 'nonce_mismatch' // missing, malformed or not the transaction's nonce

/** One fixed message for every failure; the kind is for the code that handles it, never shown with token data. */
export class IdTokenError extends Error {
  readonly kind: IdTokenErrorKind

  constructor(kind: IdTokenErrorKind) {
    super('The sign-in could not be verified.')
    this.name = 'IdTokenError'
    this.kind = kind
  }
}

export interface IdTokenExpectations {
  /** Exactly the configured issuer, e.g. "http://localhost:8080/realms/accesshub". */
  issuer: string
  /** The portal's client id: the only accepted audience and authorized party. */
  clientId: string
  /** The nonce of the OIDC transaction this token completes. */
  nonce: string
}

export interface VerifiedIdToken {
  subject: string
  issuedAt: number
  expiresAt: number
  /** When the person last actually authenticated (seconds since 1970), if Keycloak included it. */
  authTime: number | null
  /** All claims, read-only - available only after every check passed. */
  claims: Readonly<Record<string, unknown>>
}

// ------------------------------------------------------------------------------------------------ JWKS

type JwksLoader = () => Promise<unknown>

/**
 * Keycloak's RS256 signing keys, imported as Web Crypto keys and cached for JWKS_CACHE_SECONDS. A key id that is not
 * in the cache (a rotated key) makes it fetch the JWKS ONCE; if the id is still unknown the answer is "no key". Never
 * a fallback to another key or algorithm.
 */
export class JwksKeyStore {
  private keys = new Map<string, CryptoKey>()
  private loadedAt: number | null = null
  private readonly load: JwksLoader
  private readonly clock: () => number

  constructor(load: JwksLoader, clock: () => number = Date.now) {
    this.load = load
    this.clock = clock
  }

  /** The key for `kid`, or null. At most one JWKS fetch per call. */
  async keyFor(kid: string): Promise<CryptoKey | null> {
    const fresh = this.loadedAt !== null && this.clock() - this.loadedAt < JWKS_CACHE_SECONDS * 1000
    if (fresh && this.keys.has(kid)) return this.keys.get(kid)!
    await this.reload() // the cache is old or empty, or the key is new: exactly one fetch
    return this.keys.get(kid) ?? null
  }

  private async reload(): Promise<void> {
    let document: unknown
    try {
      document = await this.load()
    } catch {
      throw new IdTokenError('keys_unavailable') // the network error itself is not passed on
    }
    this.keys = await importSigningKeys(document)
    this.loadedAt = this.clock()
  }
}

/** The usable keys of a JWKS document: RS256 signing keys of at least 2048 bits. Everything else is skipped. */
async function importSigningKeys(document: unknown): Promise<Map<string, CryptoKey>> {
  if (!isPlainObject(document) || !Array.isArray(document.keys)) throw new IdTokenError('keys_unavailable')
  const keys = new Map<string, CryptoKey>()
  const ambiguous = new Set<string>()
  for (const entry of document.keys) {
    if (!isPlainObject(entry)) continue
    const { kid, kty, use, alg, n, e } = entry
    if (use !== 'sig' || kty !== 'RSA' || alg !== ALLOWED_ALGORITHM) continue // e.g. the RSA-OAEP encryption key
    if (typeof kid !== 'string' || !KEY_ID.test(kid)) continue
    if (typeof n !== 'string' || typeof e !== 'string' || !BASE64URL.test(n) || !BASE64URL.test(e)) continue
    const modulus = decodeBase64Url(n)
    if (modulus === null || modulus.length * 8 < MIN_RSA_BITS) continue
    if (keys.has(kid) || ambiguous.has(kid)) {
      ambiguous.add(kid) // two keys with one id: neither is used
      keys.delete(kid)
      continue
    }
    try {
      const key = await crypto.subtle.importKey(
        'jwk',
        { kty: 'RSA', n, e, alg: ALLOWED_ALGORITHM, ext: false },
        { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' },
        false,
        ['verify'],
      )
      keys.set(kid, key)
    } catch {
      // not a valid RSA public key: skipped
    }
  }
  return keys
}

let defaultStore: JwksKeyStore | undefined

/** The portal's key store: Keycloak's JWKS at the configured realm (fetched by src/api/client.ts). */
export function keycloakKeyStore(): JwksKeyStore {
  defaultStore ??= new JwksKeyStore(() => fetchKeycloakJwks())
  return defaultStore
}

// ------------------------------------------------------------------------------------------------ verification

/** The expectations for the configured realm and client, with the transaction's nonce. */
export function expectationsFor(nonce: string, config: PortalConfig = getConfig()): IdTokenExpectations {
  return { issuer: config.authority, clientId: config.oidcClientId, nonce }
}

/**
 * Verifies the ID token of a completed sign-in (step 1's completeSignIn): its own `transactionNonce` is the expected
 * nonce. Throws IdTokenError; on failure the caller must discard the sign-in.
 */
export async function verifySignIn(done: CompletedSignIn, keys: JwksKeyStore = keycloakKeyStore(), now: number = Date.now()): Promise<VerifiedIdToken> {
  return verifyIdToken(done.user.id_token, expectationsFor(done.transactionNonce), keys, now)
}

/** Verifies `token` completely (see the top of this file). `now` is in milliseconds. */
export async function verifyIdToken(
  token: unknown,
  expected: IdTokenExpectations,
  keys: JwksKeyStore = keycloakKeyStore(),
  now: number = Date.now(),
): Promise<VerifiedIdToken> {
  // 0. Without a proper transaction nonce nothing can be accepted (and nothing is fetched).
  if (typeof expected.nonce !== 'string' || expected.nonce.length < MIN_NONCE_LENGTH) throw new IdTokenError('nonce_mismatch')

  // 1. Shape: header.payload.signature, base64url, JSON objects, within the size limit.
  if (typeof token !== 'string' || token.length === 0 || new TextEncoder().encode(token).length > MAX_TOKEN_BYTES) {
    throw new IdTokenError('malformed')
  }
  const parts = token.split('.')
  if (parts.length !== 3) throw new IdTokenError('malformed')
  const [encodedHeader, encodedPayload, encodedSignature] = parts
  const header = parseJsonPart(encodedHeader)

  // 2. Algorithm and key id, from the header - the only header fields that are read.
  if (header.alg !== ALLOWED_ALGORITHM) throw new IdTokenError('algorithm_not_allowed')
  if ('crit' in header) throw new IdTokenError('malformed') // critical extensions are not supported
  const kid = header.kid
  if (typeof kid !== 'string' || !KEY_ID.test(kid)) throw new IdTokenError('missing_kid')
  const payload = parseJsonPart(encodedPayload) // structure only: not trusted before the signature check
  const signature = BASE64URL.test(encodedSignature) ? decodeBase64Url(encodedSignature) : null
  if (signature === null || signature.length === 0) throw new IdTokenError('malformed')

  // 3. Signature, with Keycloak's key for this kid.
  const key = await keys.keyFor(kid)
  if (key === null) throw new IdTokenError('unknown_kid')
  let valid = false
  try {
    valid = await crypto.subtle.verify(
      { name: 'RSASSA-PKCS1-v1_5' },
      key,
      signature,
      new TextEncoder().encode(`${encodedHeader}.${encodedPayload}`),
    )
  } catch {
    valid = false
  }
  if (!valid) throw new IdTokenError('bad_signature')

  // 4. Claims - only now.
  return checkClaims(payload, expected, Math.floor(now / 1000))
}

function checkClaims(claims: Record<string, unknown>, expected: IdTokenExpectations, nowSeconds: number): VerifiedIdToken {
  const { iss, sub, aud, azp, exp, iat, nonce, typ } = claims
  const authTime = claims.auth_time

  if (typeof iss !== 'string' || typeof sub !== 'string' || !UUID.test(sub)) throw new IdTokenError('invalid_claims')
  if (!isNumericDate(exp) || !isNumericDate(iat)) throw new IdTokenError('invalid_claims')
  if (authTime !== undefined && !isNumericDate(authTime)) throw new IdTokenError('invalid_claims')

  if (iss !== expected.issuer) throw new IdTokenError('wrong_issuer')
  // The portal must be THE audience: a string, or an array with exactly that one entry (no other audiences).
  const audienceOk = aud === expected.clientId || (Array.isArray(aud) && aud.length === 1 && aud[0] === expected.clientId)
  if (!audienceOk) throw new IdTokenError('wrong_audience')
  if (typeof azp !== 'string' || azp !== expected.clientId) throw new IdTokenError('wrong_azp')
  if (typ !== 'ID') throw new IdTokenError('wrong_type')

  if (exp <= iat) throw new IdTokenError('invalid_claims')
  if (exp - iat > MAX_LIFETIME_SECONDS) throw new IdTokenError('lifetime_too_long')
  if (iat > nowSeconds + CLOCK_TOLERANCE_SECONDS) throw new IdTokenError('issued_in_future')
  if (exp + CLOCK_TOLERANCE_SECONDS <= nowSeconds) throw new IdTokenError('expired')

  if (typeof nonce !== 'string' || nonce !== expected.nonce) throw new IdTokenError('nonce_mismatch')

  return {
    subject: sub,
    issuedAt: iat,
    expiresAt: exp,
    authTime: isNumericDate(authTime) ? authTime : null,
    claims: Object.freeze({ ...claims }),
  }
}

// ------------------------------------------------------------------------------------------------ helpers

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value)
}

/** A JWT NumericDate as Keycloak writes it: a positive whole number of seconds. */
function isNumericDate(value: unknown): value is number {
  return typeof value === 'number' && Number.isSafeInteger(value) && value > 0
}

function decodeBase64Url(text: string): Uint8Array<ArrayBuffer> | null {
  if (text.length % 4 === 1) return null // never a valid base64 length
  try {
    const binary = atob(text.replace(/-/g, '+').replace(/_/g, '/') + '='.repeat((4 - (text.length % 4)) % 4))
    return Uint8Array.from(binary, (char) => char.charCodeAt(0))
  } catch {
    return null
  }
}

/** A base64url JSON object (header or payload); anything else is "malformed". */
function parseJsonPart(part: string): Record<string, unknown> {
  const bytes = BASE64URL.test(part) ? decodeBase64Url(part) : null
  if (bytes === null) throw new IdTokenError('malformed')
  let value: unknown
  try {
    value = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(bytes))
  } catch {
    throw new IdTokenError('malformed')
  }
  if (!isPlainObject(value)) throw new IdTokenError('malformed')
  return value
}
