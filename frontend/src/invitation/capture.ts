// The invitation link from the e-mail: <portal>/invite#<token> (backend/app/invitations/tokens.py).
//
// Why the token is handled here, and only here:
// * It sits in the URL FRAGMENT, which browsers never send to any server (no access logs, no Referer).
// * main.tsx calls captureInvitationFromUrl() ONCE, before React starts: the token is copied into the private
//   variable below and the address is immediately rewritten to plain "/invite" with history.replaceState, so
//   the token is no longer in the address bar or in this tab's Back/Forward history.
// * Nothing is sent until the person clicks "Continue" (redeemCapturedInvitation). E-mail link scanners that
//   only open the link therefore cannot use it up; the backend also refuses GET with 405.
// * There is deliberately NO getter: the token can leave this module only as the body of
//   POST /api/v1/invitations/redeem. It is never rendered, logged, put in React state, a URL or storage.
// * It is forgotten after a final answer (accepted, no longer valid, or a request the server refused) and
//   kept only for a retry after a temporary failure (rate limit, 503, network failure, timeout).
// * The OUTCOME (is a request running, and the last result) is kept here too, for the whole page load, so
//   leaving /invite inside the portal and coming back shows the same screen - never the token, only a result.
import { ApiError, type ApiErrorKind } from '../api/client.ts'
import { redeemInvitation } from '../api/endpoints.ts'

export const INVITE_PATH = '/invite'

/** secrets.token_urlsafe(32) in the backend: 32 random bytes as URL-safe base64 without padding = 43 chars. */
const TOKEN_SHAPE = /^[A-Za-z0-9_-]{43}$/

/** What the link looked like when the page was opened. */
export type InvitationLink = 'ready' | 'incomplete' | 'missing'

/** The outcome of one click on "Continue". Never contains the token or any server text. */
export type RedeemResult =
  | 'check_email' // 200: Keycloak e-mailed a passkey set-up link
  | 'sign_in' // 200: a passkey already exists, the next step is signing in
  | 'invalid' // 410: unknown, used, expired or cancelled - one generic answer by design (nothing to enumerate)
  | 'rate_limited' // 429: too many attempts from this network - the token is kept for a retry
  | 'unavailable' // 503, other 5xx, network failure, timeout - the token is kept for a retry
  | 'failed' // any other answer - the token is dropped
  | 'no_token' // nothing to send (no link, already used up, or already forgotten)

/** What the invitation page shows. It holds an outcome, never the token. */
export interface RedemptionState {
  /** A request is running right now. */
  readonly sending: boolean
  /** The result of the last finished click in this page load, or null before the first one. */
  readonly result: RedeemResult | null
}

const KEEP_FOR_RETRY: ReadonlySet<ApiErrorKind> = new Set(['rate_limited', 'unavailable', 'server_error', 'network', 'timeout', 'aborted'])

let captured = false
let token: string | null = null
let link: InvitationLink = 'missing'
let inFlight: Promise<RedeemResult> | null = null
let state: RedemptionState = { sending: false, result: null }
const listeners = new Set<() => void>()

function setState(next: RedemptionState): void {
  state = next
  for (const listener of listeners) listener()
}

/**
 * Reads the invitation token from the URL fragment, once per page load, and removes it (and any query
 * string) from the address. Does nothing on any path other than exactly "/invite". A query string such as
 * "?token=..." is never used as a token.
 */
export function captureInvitationFromUrl(): void {
  if (captured) return
  captured = true
  const { pathname, hash } = window.location
  if (pathname !== INVITE_PATH) return

  // Always, not only when a fragment is visible: "/invite#" has an empty location.hash but still shows a "#".
  // This also drops any query string, which is never read.
  window.history.replaceState(null, '', INVITE_PATH)
  const candidate = hash.startsWith('#') ? hash.slice(1) : hash
  if (TOKEN_SHAPE.test(candidate)) {
    token = candidate
    link = 'ready'
  } else {
    link = candidate === '' ? 'missing' : 'incomplete'
  }
}

/** How the invitation page should start. Says nothing about the token itself. */
export function invitationLink(): InvitationLink {
  return link
}

function resultFor(error: unknown): RedeemResult {
  if (!(error instanceof ApiError)) return 'failed'
  if (error.kind === 'gone') return 'invalid'
  if (error.kind === 'rate_limited') return 'rate_limited'
  return KEEP_FOR_RETRY.has(error.kind) ? 'unavailable' : 'failed'
}

function keepsToken(error: unknown): boolean {
  return error instanceof ApiError && KEEP_FOR_RETRY.has(error.kind)
}

async function redeem(value: string): Promise<RedeemResult> {
  try {
    const { next_step } = await redeemInvitation(value)
    token = null
    return next_step
  } catch (error) {
    if (!keepsToken(error)) token = null
    return resultFor(error)
  }
}

/**
 * Sends the captured token to POST /api/v1/invitations/redeem. Call ONLY from the "Continue" click.
 * At most one request at a time: a second call while one is running gets the same result. Never throws.
 * The outcome is also published through redemptionState(); "no_token" changes nothing.
 */
export function redeemCapturedInvitation(): Promise<RedeemResult> {
  if (inFlight) return inFlight
  if (token === null) return Promise.resolve('no_token')
  setState({ sending: true, result: state.result }) // the previous message stays visible while retrying
  inFlight = redeem(token).then((result) => {
    inFlight = null
    setState({ sending: false, result })
    return result
  })
  return inFlight
}

/** The current outcome (the same object until it changes, as useSyncExternalStore needs). */
export function redemptionState(): RedemptionState {
  return state
}

/** Calls `listener` (with no arguments) whenever redemptionState() changes. Returns the unsubscribe function. */
export function subscribeToRedemption(listener: () => void): () => void {
  listeners.add(listener)
  return () => {
    listeners.delete(listener)
  }
}

/** True while a token is held. */
export function hasInvitationToken(): boolean {
  return token !== null
}
