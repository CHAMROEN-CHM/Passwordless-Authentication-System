// The ONE function that talks to the AccessHub API (apiRequest), and the one request to Keycloak's public-key
// endpoint (fetchKeycloakJwks, for the browser's ID-token check). No other module calls fetch().
//
// Security rules it enforces:
// * Requests go only to the configured API origin, and only to /api/v1/... paths. An access token, when
//   given, is therefore never sent anywhere else.
// * No cookies (credentials: 'omit'), no redirects followed (redirect: 'error'), nothing cached
//   (cache: 'no-store'), no Referer header (referrerPolicy: 'no-referrer').
// * Errors carry only a kind, the HTTP status and - for a 409 - the backend's short machine-readable code.
//   Never the token, request headers, the request body or the server's free text.
import { getConfig } from '../config.ts'

export type ApiErrorKind =
  | 'network' // no answer: offline, server down, CORS refusal, or a redirect we refused to follow
  | 'timeout'
  | 'aborted' // the caller cancelled (e.g. the page was left)
  | 'unauthorized' // 401: missing, invalid or expired token
  | 'step_up_required' // 401 with an RFC 9470 challenge: the token is fine, but the last sign-in is too old
  | 'forbidden' // 403: "Access denied" - the same answer for every reason, by design
  | 'not_found' // 404
  | 'conflict' // 409: see ApiError.code
  | 'gone' // 410: e.g. an invitation link that is no longer valid
  | 'payload_too_large' // 413
  | 'invalid_request' // 422
  | 'rate_limited' // 429
  | 'unavailable' // 503: "Please try again in a few minutes."
  | 'server_error' // any other 5xx
  | 'unexpected_response' // a status or body the portal does not understand

const KIND_BY_STATUS: Readonly<Record<number, ApiErrorKind>> = {
  401: 'unauthorized',
  403: 'forbidden',
  404: 'not_found',
  409: 'conflict',
  410: 'gone',
  413: 'payload_too_large',
  422: 'invalid_request',
  429: 'rate_limited',
  503: 'unavailable',
}

export class ApiError extends Error {
  readonly kind: ApiErrorKind
  readonly status: number | null
  /** Only for a 409: the backend's code, e.g. "sign_in_again". Null otherwise. */
  readonly code: string | null

  constructor(kind: ApiErrorKind, status: number | null = null, code: string | null = null) {
    super(status === null ? `API request failed: ${kind}` : `API request failed: ${kind} (HTTP ${status})`)
    this.name = 'ApiError'
    this.kind = kind
    this.status = status
    this.code = code
  }
}

const API_PATH = /^\/api\/v1(?:\/[a-z0-9_-]+)+$/
/** RFC 9470: `Bearer error="insufficient_user_authentication"` - readable because the API exposes the header. */
const STEP_UP = /\berror="insufficient_user_authentication"/
const CONFLICT_CODE = /^[a-z][a-z0-9_]{0,63}$/
export const REQUEST_TIMEOUT_MS = 15_000

export interface ApiRequest {
  /** PUT (Phase 5): granting a role - `PUT /api/v1/employees/{id}/roles/{role}`. */
  method: 'GET' | 'POST' | 'PUT' | 'DELETE'
  /** e.g. "/api/v1/me" - fixed paths only (no query strings, no ".."). */
  path: string
  /** Sent as "Authorization: Bearer ..." to the API origin. Omit for public endpoints. */
  accessToken?: string
  /** A JSON body. Omit to send no body at all. */
  json?: Record<string, unknown>
  signal?: AbortSignal
  timeoutMs?: number
}

async function errorFor(response: Response): Promise<ApiError> {
  const kind = KIND_BY_STATUS[response.status] ?? (response.status >= 500 ? 'server_error' : 'unexpected_response')
  if (response.status === 401 && STEP_UP.test(response.headers.get('WWW-Authenticate') ?? '')) {
    return new ApiError('step_up_required', 401) // the session is fine: only a fresh sign-in is needed (RFC 9470)
  }
  if (response.status !== 409) return new ApiError(kind, response.status)
  // A 409 carries {"detail": "<code>"}. Only a short snake_case code is kept; anything else is dropped.
  let detail: unknown = null
  try {
    detail = ((await response.json()) as { detail?: unknown } | null)?.detail
  } catch {
    // not JSON: no code
  }
  const code = typeof detail === 'string' && CONFLICT_CODE.test(detail) ? detail : null
  return new ApiError(kind, response.status, code)
}

/** Keycloak's JWKS endpoint under the realm (the backend builds the same path: backend/app/core/config.py). */
const JWKS_PATH = '/protocol/openid-connect/certs'

/**
 * GET the realm's public keys (JWKS) from Keycloak, for the ID-token check in src/auth/idToken.ts ONLY. The address
 * is built HERE from the configuration - it cannot be passed in, so neither a token nor a caller can point it
 * anywhere else. No credentials, no token, no redirects, no cache, no Referer; the same timeout as the API. Returns
 * the parsed JSON unchecked (the caller validates every key). Throws ApiError - never fetch()'s own message.
 */
export async function fetchKeycloakJwks(timeoutMs: number = REQUEST_TIMEOUT_MS): Promise<unknown> {
  const { authority, keycloakOrigin } = getConfig()
  const url = new URL(`${authority}${JWKS_PATH}`)
  if (url.origin !== keycloakOrigin) throw new Error('fetchKeycloakJwks() refused a URL outside the Keycloak origin')

  const controller = new AbortController()
  let timedOut = false
  const timer = setTimeout(() => {
    timedOut = true
    controller.abort()
  }, timeoutMs)
  try {
    const response = await fetch(url, {
      method: 'GET',
      headers: new Headers({ Accept: 'application/json' }),
      mode: 'cors',
      credentials: 'omit',
      redirect: 'error',
      cache: 'no-store',
      referrerPolicy: 'no-referrer',
      signal: controller.signal,
    })
    if (!response.ok) {
      throw new ApiError(KIND_BY_STATUS[response.status] ?? (response.status >= 500 ? 'server_error' : 'unexpected_response'), response.status)
    }
    try {
      return (await response.json()) as unknown
    } catch (error) {
      if (controller.signal.aborted) throw error
      throw new ApiError('unexpected_response', response.status)
    }
  } catch (error) {
    if (error instanceof ApiError) throw error
    if (timedOut) throw new ApiError('timeout')
    throw new ApiError('network')
  } finally {
    clearTimeout(timer)
  }
}

/** Sends one request and returns the parsed JSON body (undefined for 204). Throws ApiError on any failure. */
export async function apiRequest(request: ApiRequest): Promise<unknown> {
  if (!API_PATH.test(request.path)) throw new Error('apiRequest() only accepts fixed /api/v1/... paths')
  const { apiOrigin } = getConfig()
  const url = new URL(request.path, apiOrigin)
  if (url.origin !== apiOrigin) throw new Error('apiRequest() refused a URL outside the API origin')

  const headers = new Headers({ Accept: 'application/json' })
  if (request.accessToken !== undefined) headers.set('Authorization', `Bearer ${request.accessToken}`)
  if (request.json !== undefined) headers.set('Content-Type', 'application/json')

  if (request.signal?.aborted) throw new ApiError('aborted') // cancelled before it started: send nothing

  const controller = new AbortController()
  let timedOut = false
  const timer = setTimeout(() => {
    timedOut = true
    controller.abort()
  }, request.timeoutMs ?? REQUEST_TIMEOUT_MS)
  const onCallerAbort = () => controller.abort()
  request.signal?.addEventListener('abort', onCallerAbort, { once: true })

  try {
    const response = await fetch(url, {
      method: request.method,
      headers,
      body: request.json === undefined ? undefined : JSON.stringify(request.json),
      mode: 'cors',
      credentials: 'omit',
      redirect: 'error',
      cache: 'no-store',
      referrerPolicy: 'no-referrer',
      signal: controller.signal,
    })
    if (!response.ok) throw await errorFor(response)
    if (response.status === 204) return undefined
    try {
      return (await response.json()) as unknown
    } catch (error) {
      if (controller.signal.aborted) throw error // timeout or caller abort while reading the body
      throw new ApiError('unexpected_response', response.status)
    }
  } catch (error) {
    if (error instanceof ApiError) throw error
    if (timedOut) throw new ApiError('timeout')
    if (request.signal?.aborted) throw new ApiError('aborted')
    throw new ApiError('network') // fetch() itself failed; its own message is deliberately not kept
  } finally {
    clearTimeout(timer)
    request.signal?.removeEventListener('abort', onCallerAbort)
  }
}
