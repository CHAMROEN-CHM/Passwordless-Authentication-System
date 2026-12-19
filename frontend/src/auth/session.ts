// The portal's sign-in session (step 3.6.3.4): the ONE place that holds a signed-in person's session in this tab.
//
// How a session starts - only one way:
//   signInFromCallback() on /auth/callback takes the result of step 3's processCallbackOnce(): a callback the library
//   completed (state, PKCE, single use) AND whose ID token passed step 2's independent check (signature, issuer,
//   audience, azp, type, times, transaction nonce). Nothing else can start a session: not a library user object, not
//   an unverified or decoded token, not the address, not browser storage, not anything typed in.
//
// Who the person is, which company, whether they are active, what they may do: ONLY the AccessHub API's /me answer.
// The ID token's claims are never used for that. If /me refuses (403), the backend is asked ONCE to finish the
// onboarding (POST /activation, no body - the backend alone decides), then /me is asked again. Never a blind retry.
//
// Tokens: in memory only, inside the OIDC library's in-memory store (src/auth/oidc.ts). This module reads the access
// token only to hand it to an API call; it never puts a token into the state that pages see.
//
// Renewal: on demand only. Before an API call, an access token with 30 seconds or less left is renewed with the
// refresh token (one renewal at a time: Keycloak rotates refresh tokens and refuses a reused one). No timers renew
// anything, no hidden iframe. A failed renewal ends the session. 30 minutes without using the session also ends it
// (decision P3; Keycloak's own idle limit is 30 minutes too).
//
// Sign-out (Option A): the session is ended HERE first - state, tokens, timers - and only then is the browser sent to
// Keycloak's logout page, with no token and no id_token_hint (see startSignOut in oidc.ts).
import { ApiError, type ApiErrorKind } from '../api/client.ts'
import { activateAccount, getMe } from '../api/endpoints.ts'
import { ACTIVATION_REFUSAL_CODES, type ActivationRefusalCode, type MeOut } from '../api/types.ts'
import { processCallbackOnce, type CallbackFailure } from './callback.ts'
import {
  currentUser,
  discardSignIn,
  forgetTokens,
  renewSignIn,
  startSignIn,
  startSignOut,
  type SignInOptions,
} from './oidc.ts'

/** Where a person lands after signing in from the portal's own buttons. */
export const ACCOUNT_PATH = '/account'

/** Decision P3: a session not used for 30 minutes ends (Keycloak's SSO idle timeout is 30 minutes as well). */
export const IDLE_LIMIT_MS = 30 * 60 * 1000

/** An access token with this many seconds or fewer left is renewed before use (Keycloak issues 5-minute tokens). */
export const RENEW_BEFORE_SECONDS = 30

/**
 * A temporary grant that counted when /me last answered: a whole role (Phase 6) or, with `role` null, specific
 * permissions (Phase 7). For DISPLAY only: the backend decides on every request, by the database clock, whether it still
 * counts - the portal never does.
 */
export interface TemporaryRole {
  role: string | null
  /** Exactly what it gives (from /me): the role's permissions, or the approved list. */
  permissions: readonly string[]
  /** When the database will stop counting it (ISO 8601). */
  expiresAt: string
  /** Seconds left by the database clock when /me answered. */
  secondsLeft: number
}

/** What the account page shows - copied field by field from /me. No internal ids, no token. */
export interface Account {
  firstName: string
  lastName: string
  email: string
  jobTitle: string | null
  status: string
  activatedAt: string | null
  companyName: string
  /** Standing roles. */
  roles: readonly string[]
  /** Temporary grants (roles or specific permissions) running when /me answered (empty when there are none). */
  temporaryRoles: readonly TemporaryRole[]
}

export type SessionState =
  | { status: 'signed_out' } // no session in this tab (also after a page reload: tokens are in memory only)
  | { status: 'loading' } // signed in; asking AccessHub (/me) who this is
  | { status: 'activating' } // /me refused; asking the backend to finish the onboarding (once)
  | { status: 'signed_in'; account: Account }
  | { status: 'platform_admin' } // no portal features for platform administrators yet (decision P6)
  | { status: 'activation_refused'; reason: ActivationRefusalCode }
  | { status: 'access_denied' }
  | { status: 'expired' } // 30 minutes unused, renewal failed, or the API no longer accepts the token
  | { status: 'unavailable' } // a temporary failure; the session is kept and "Try again" is offered
  | { status: 'failed' } // an answer the portal does not understand
  | { status: 'signing_out' }

export type CallbackResult = { ok: true; returnTo: string } | { ok: false; failure: CallbackFailure }

/** 'left': the browser was sent to Keycloak (in a real browser this resolves only if the person comes Back). */
export type SignInResult = 'left' | 'failed'

const SIGNED_OUT: SessionState = { status: 'signed_out' }
const LOADING: SessionState = { status: 'loading' }
const ACTIVATING: SessionState = { status: 'activating' }
const PLATFORM_ADMIN: SessionState = { status: 'platform_admin' }
const ACCESS_DENIED: SessionState = { status: 'access_denied' }
const EXPIRED: SessionState = { status: 'expired' }
const UNAVAILABLE: SessionState = { status: 'unavailable' }
const FAILED: SessionState = { status: 'failed' }
const SIGNING_OUT: SessionState = { status: 'signing_out' }

/** Failures worth a "Try again": nothing is wrong with the session itself. */
const TEMPORARY: ReadonlySet<ApiErrorKind> = new Set(['network', 'timeout', 'unavailable', 'server_error', 'rate_limited'])

let state: SessionState = SIGNED_OUT
/** The subject of THIS tab's session, from the verified ID token. null: no session. */
let subject: string | null = null
/** Bumped whenever a session starts or ends: work that belongs to an older session can never change anything. */
let generation = 0
let lastUsed = 0
let idleTimer: ReturnType<typeof setTimeout> | undefined
let renewal: Promise<Awaited<ReturnType<typeof renewSignIn>>> | null = null
let establishing: Promise<CallbackResult> | null = null
let signingIn: Promise<SignInResult> | null = null
let signingOut: Promise<void> | null = null
let refreshing: Promise<void> | null = null
const listeners = new Set<() => void>()

/** There is no usable session (any more): ended, expired, or never started. Carries a fixed message only. */
export class SessionEnded extends Error {
  constructor() {
    super('The session has ended.')
    this.name = 'SessionEnded'
  }
}

function notify(): void {
  for (const listener of [...listeners]) listener()
}

function setState(next: SessionState): void {
  state = next
  notify()
}

/** For useSyncExternalStore: the current state (a new object only when it changes). */
export function sessionState(): SessionState {
  return state
}

/** For useSyncExternalStore: true while a sign-in is sending the browser to Keycloak (every sign-in button is busy). */
export function signInPending(): boolean {
  return signingIn !== null
}

export function subscribeToSession(listener: () => void): () => void {
  listeners.add(listener)
  return () => {
    listeners.delete(listener)
  }
}

/** True while this tab holds a session that is (or may become) usable. */
export function hasSession(value: SessionState = state): boolean {
  return value.status === 'loading' || value.status === 'activating' || value.status === 'signed_in' || value.status === 'unavailable'
}

function markUsed(gen: number): void {
  lastUsed = Date.now()
  clearTimeout(idleTimer)
  idleTimer = setTimeout(() => {
    if (gen === generation) void endSession(EXPIRED)
  }, IDLE_LIMIT_MS)
}

/** Ends this tab's session: state first, then the tokens leave memory. Work of the old session is ignored from now on. */
async function endSession(next: SessionState): Promise<void> {
  generation += 1
  subject = null
  clearTimeout(idleTimer)
  idleTimer = undefined
  setState(next)
  try {
    await forgetTokens()
  } catch {
    // An in-memory store; there is nothing more that could be done.
  }
}

/** Renews the tokens - one renewal at a time, shared by every caller that needs it. */
async function renew(gen: number) {
  if (gen !== generation) throw new SessionEnded()
  renewal ??= renewSignIn().finally(() => {
    renewal = null
  })
  let renewed: Awaited<ReturnType<typeof renewSignIn>>
  try {
    renewed = await renewal
  } catch {
    if (gen === generation) await endSession(EXPIRED)
    throw new SessionEnded()
  }
  if (gen !== generation) {
    // The session ended while Keycloak was answering: the library has just stored the new tokens - remove them again.
    if (subject === null) await forgetTokens()
    throw new SessionEnded()
  }
  if (renewed.profile.sub !== subject) {
    await endSession(EXPIRED)
    throw new SessionEnded()
  }
  return renewed
}

/**
 * Runs one API call with a usable access token. The token goes only into `call` (an api/endpoints.ts function, which
 * sends it only to the AccessHub API's origin). A 401 means the API no longer accepts this session: it ends.
 */
async function withToken<T>(gen: number, call: (accessToken: string) => Promise<T>): Promise<T> {
  if (gen !== generation || subject === null) throw new SessionEnded()
  if (Date.now() - lastUsed >= IDLE_LIMIT_MS) {
    await endSession(EXPIRED)
    throw new SessionEnded()
  }
  let user = await currentUser()
  if (gen !== generation) throw new SessionEnded()
  if (user === null || user.profile.sub !== subject) {
    await endSession(EXPIRED)
    throw new SessionEnded()
  }
  const left = user.expires_in
  if (left === undefined || left <= RENEW_BEFORE_SECONDS) user = await renew(gen)
  markUsed(gen)
  try {
    return await call(user.access_token)
  } catch (error) {
    if (error instanceof ApiError && error.kind === 'unauthorized' && gen === generation) {
      await endSession(EXPIRED)
      throw new SessionEnded()
    }
    throw error
  }
}

/**
 * Runs `call` with a usable access token of this tab's session (renewed on demand first if it is about to expire).
 * For API code only - a static rule keeps it out of pages and components, so the UI never touches a token. Throws
 * SessionEnded when there is no usable session.
 */
export function withAccessToken<T>(call: (accessToken: string) => Promise<T>): Promise<T> {
  return withToken(generation, call)
}

/** /me, or null when the backend answers 403 (not an active employee - which does NOT mean activation is allowed). */
async function meOrNull(gen: number): Promise<MeOut | null> {
  try {
    return await withToken(gen, (accessToken) => getMe(accessToken))
  } catch (error) {
    if (error instanceof ApiError && error.kind === 'forbidden') return null
    throw error
  }
}

function accountOf(me: MeOut): Account | null {
  if (me.type !== 'employee' || me.employee === null || me.company === null) return null
  const { employee, company } = me
  return {
    firstName: employee.first_name,
    lastName: employee.last_name,
    email: employee.email,
    jobTitle: employee.job_title,
    status: employee.status,
    activatedAt: employee.activated_at,
    companyName: company.name,
    roles: [...me.roles],
    temporaryRoles: me.elevations.map((e) => ({
      role: e.role,
      permissions: [...e.permissions],
      expiresAt: e.expires_at,
      secondsLeft: e.seconds_left,
    })),
  }
}

function refusalOf(error: unknown): ActivationRefusalCode | null {
  if (!(error instanceof ApiError) || error.kind !== 'conflict') return null
  return ACTIVATION_REFUSAL_CODES.find((code) => code === error.code) ?? null
}

function showIfCurrent(gen: number, next: SessionState): void {
  if (gen === generation) setState(next)
}

/** A final answer about this session: show it and drop the tokens (they are of no further use here). */
async function finish(gen: number, next: SessionState): Promise<void> {
  if (gen === generation) await endSession(next)
}

async function load(gen: number): Promise<void> {
  showIfCurrent(gen, LOADING)
  try {
    let me = await meOrNull(gen)
    if (me === null) {
      // 403 from /me. Only the backend can tell whether this person may finish an onboarding: ask it, once.
      showIfCurrent(gen, ACTIVATING)
      await withToken(gen, (accessToken) => activateAccount(accessToken))
      me = await meOrNull(gen)
      if (me === null) return await finish(gen, ACCESS_DENIED) // activated, yet still refused: never loop
    }
    if (me.type === 'platform_admin') return await finish(gen, PLATFORM_ADMIN)
    const account = accountOf(me)
    if (account === null) return await finish(gen, FAILED)
    showIfCurrent(gen, { status: 'signed_in', account })
  } catch (error) {
    if (error instanceof SessionEnded || gen !== generation) return
    const reason = refusalOf(error)
    if (reason !== null) return await finish(gen, { status: 'activation_refused', reason })
    if (error instanceof ApiError && error.kind === 'forbidden') return await finish(gen, ACCESS_DENIED)
    if (error instanceof ApiError && TEMPORARY.has(error.kind)) return showIfCurrent(gen, UNAVAILABLE)
    await finish(gen, FAILED)
  }
}

async function establish(): Promise<CallbackResult> {
  const before = generation
  const outcome = await processCallbackOnce()
  if (!outcome.ok) return { ok: false, failure: outcome.failure }
  // The tokens the library holds must belong to the person whose ID token was just verified.
  const user = await currentUser().catch(() => null)
  if (generation !== before || user === null || user.profile.sub !== outcome.identity.subject) {
    try {
      await discardSignIn()
    } catch {
      // Nothing more can be done; the sign-in is refused either way.
    }
    return { ok: false, failure: 'invalid' }
  }
  generation += 1
  subject = outcome.identity.subject
  const gen = generation
  markUsed(gen)
  void load(gen)
  return { ok: true, returnTo: outcome.returnTo }
}

/** On /auth/callback: starts this tab's session from the verified callback - at most once per page load. */
export function signInFromCallback(): Promise<CallbackResult> {
  establishing ??= establish()
  return establishing
}

/**
 * "Try again" after a temporary failure: asks /me again (and, if it still refuses, the backend once more). Only from
 * the "unavailable" state - which loading leaves at once, so a second click cannot start a second request.
 */
export function retryLoadingAccount(): Promise<void> {
  if (subject === null || state.status !== 'unavailable') return Promise.resolve()
  return load(generation)
}

/**
 * Phase 6: asks /me again for the signed-in person - after a temporary role was approved, ended or ran out - so the
 * navigation and the account page show what the backend allows NOW. Only from 'signed_in'; one refresh at a time. A
 * temporary failure keeps the account as it was; a 403 (no longer an active employee) ends the session.
 */
export function refreshAccount(): Promise<void> {
  if (subject === null || state.status !== 'signed_in') return Promise.resolve()
  refreshing ??= (async () => {
    const gen = generation
    try {
      const me = await meOrNull(gen)
      if (me === null) return await finish(gen, ACCESS_DENIED)
      const account = accountOf(me)
      if (account === null) return await finish(gen, FAILED)
      if (state.status === 'signed_in') showIfCurrent(gen, { status: 'signed_in', account })
    } catch {
      // SessionEnded has already changed the state; anything else (offline, a slow API): keep what is shown.
    }
  })().finally(() => {
    refreshing = null
  })
  return refreshing
}

/**
 * Sends the browser to Keycloak to sign in. While one sign-in is under way, further calls (double clicks, a second
 * button) get the same promise and start nothing new. Failures come back as 'failed' - never an error's text.
 */
export function signIn(returnTo: string = ACCOUNT_PATH, options: SignInOptions = {}): Promise<SignInResult> {
  if (signingIn !== null) return signingIn
  const attempt = (async (): Promise<SignInResult> => {
    try {
      await startSignIn(returnTo, undefined, {
        reauthenticate: options.reauthenticate === true,
        ...(options.addPasskey === true ? { addPasskey: true } : {}), // step 3.7: Keycloak's own passkey ceremony
      })
      return 'left'
    } catch {
      return 'failed'
    }
  })()
  // Cleared in a promise reaction - always AFTER this assignment, however the attempt ends.
  signingIn = attempt.finally(() => {
    signingIn = null
    notify()
  })
  notify()
  return signingIn
}

/**
 * Signs out: this tab's session ends FIRST (state, tokens, timers), then the browser goes to Keycloak's logout page.
 * A renewal still in flight is waited for, so it cannot put tokens back before the logout address is built.
 */
export function signOut(): Promise<void> {
  if (signingOut !== null) return signingOut
  signingOut = (async () => {
    const inFlight = renewal
    await endSession(SIGNING_OUT)
    if (inFlight !== null) await inFlight.catch(() => undefined)
    try {
      await startSignOut()
    } catch {
      // Keycloak's logout page could not be opened (for example, offline). This tab is signed out regardless.
    } finally {
      signingOut = null
    }
    // Reached only if the browser did not leave (a Back from Keycloak, or the logout page could not be opened).
    if (state.status === 'signing_out') setState(SIGNED_OUT)
  })()
  return signingOut
}
