// The portal's OpenID Connect client (decision D5, docs/phase-3-design.md section 7): Authorization Code flow with
// PKCE S256 against Keycloak, using oidc-client-ts 3.5.0. Keycloak runs the passkey ceremony; the portal never sees
// a passkey, a challenge or a private key - it only starts the redirect and finishes the code exchange.
//
// Where things live:
// * TOKENS (access, refresh, ID): in memory only - the library's user store is an InMemoryWebStorage. Never
//   localStorage, sessionStorage, IndexedDB or cookies; nothing survives a page reload or a browser restart.
// * The REDIRECT TRANSACTION (the library's "state" record: state id, PKCE code_verifier, nonce, redirect_uri,
//   scope, and our own { returnTo, nonce }): sessionStorage, because the page unloads while Keycloak runs. It holds
//   no token. The library deletes it when the callback is processed - successfully or not, so it is single-use -
//   and cleanUpAbandonedSignIns() deletes sign-ins that were started and never finished.
//
// Library defaults that are overridden on purpose: stateStore (default localStorage), userStore (default
// sessionStorage) and automaticSilentRenew (default true; renewal is an explicit, on-demand step: renewSignIn() with
// the refresh token only). Hidden-iframe and pop-up sign-in are refused in code (the CSP's frame-src 'none' blocks
// iframes as well). The library's logging is switched off, and its error messages are never passed on (they can quote
// Keycloak's response).
//
// Sign-out (startSignOut) removes the tokens from memory FIRST, so the library has no ID token to put into the
// logout address (no id_token_hint): Keycloak then asks the person to confirm the logout.
import {
  ErrorResponse,
  InMemoryWebStorage,
  Log,
  UserManager,
  WebStorageStateStore,
  type INavigator,
  type User,
  type UserManagerSettings,
} from 'oidc-client-ts'
import { getConfig } from '../config.ts'
import type { PortalConfig } from '../portalConfig.ts'
import { isInternalPath } from '../router.ts'

/** Registered in Keycloak as the portal client's ONLY redirect URI (with the portal's origin in front). */
export const CALLBACK_PATH = '/auth/callback'

/** Design section 7. "organization" is an optional client scope in Keycloak, so the portal must request it. */
export const OIDC_SCOPE = 'openid profile email organization'

/** Where Keycloak sends the browser after logging out: registered as the portal client's post-logout redirect URI. */
export const SIGNED_OUT_PATH = '/'

/** Prefix of the library's keys in sessionStorage (the transaction) and in the in-memory user store. */
export const STORAGE_PREFIX = 'oidc.'

/** oidc-client-ts's error message for a callback address that carries no `state` at all. */
const LIBRARY_NO_STATE = 'No state in response'

/** A sign-in that was started but never came back is deleted after 15 minutes. */
export const ABANDONED_AFTER_SECONDS = 15 * 60

export type SignInErrorKind =
  | 'invalid_return_path' // the page to come back to is not a path on this site
  | 'keycloak_error' // Keycloak answered with an OAuth error (e.g. the person cancelled)
  | 'invalid_callback' // no matching transaction, replayed, wrong nonce, failed code exchange, malformed answer
  | 'no_answer' // the callback address carries no `state` at all: nothing of any sign-in to finish (K21)
  | 'not_allowed' // hidden-iframe or pop-up sign-in was requested: never allowed
  | 'renewal_failed' // no refresh token in memory, or Keycloak refused / did not answer the refresh

const MESSAGES: Record<SignInErrorKind, string> = {
  invalid_return_path: 'Sign-in refused: the page to return to is not part of this portal.',
  keycloak_error: 'Sign-in was not completed by the identity provider.',
  invalid_callback: 'Sign-in could not be completed.',
  no_answer: 'There is no sign-in to finish.',
  not_allowed: 'Sign-in in a hidden frame or pop-up is not allowed.',
  renewal_failed: 'The sign-in could not be renewed.',
}

/** Carries only a kind and a fixed message - never the library's error, Keycloak's text, a code or a token. */
export class SignInError extends Error {
  readonly kind: SignInErrorKind

  constructor(kind: SignInErrorKind) {
    super(MESSAGES[kind])
    this.name = 'SignInError'
    this.kind = kind
  }
}

/** What the portal stores with the redirect transaction (inside the library's state record, in sessionStorage). */
interface Transaction {
  /** Where to go after signing in: an internal path, checked when the sign-in starts and again when it ends. */
  returnTo: string
  /** The exact nonce sent to Keycloak for THIS transaction - for the ID-token check of a later step. */
  nonce: string
}

export interface CompletedSignIn {
  /** The signed-in user, with the tokens - in memory only. */
  user: User
  returnTo: string
  /** The nonce of the transaction that was just completed, read from the stored transaction, not from the URL. */
  transactionNonce: string
}

export function callbackUrl(origin: string): string {
  return new URL(CALLBACK_PATH, origin).href
}

export function signedOutUrl(origin: string): string {
  return new URL(SIGNED_OUT_PATH, origin).href
}

/** The library's settings. Pure, so the security-relevant choices can be tested one by one. */
export function oidcSettings(config: PortalConfig, origin: string): UserManagerSettings {
  return {
    authority: config.authority,
    client_id: config.oidcClientId,
    redirect_uri: callbackUrl(origin),
    post_logout_redirect_uri: signedOutUrl(origin),
    response_type: 'code',
    scope: OIDC_SCOPE,
    disablePKCE: false, // PKCE is required; the library always uses S256
    stateStore: new WebStorageStateStore({ prefix: STORAGE_PREFIX, store: window.sessionStorage }),
    userStore: new WebStorageStateStore({ prefix: STORAGE_PREFIX, store: new InMemoryWebStorage() }),
    automaticSilentRenew: false,
    monitorSession: false, // the session monitor is a hidden iframe
    loadUserInfo: false, // the portal asks the AccessHub API (/me), not Keycloak's userinfo endpoint
    staleStateAgeInSeconds: ABANDONED_AFTER_SECONDS,
  }
}

/** Stands in for the library's pop-up and hidden-iframe navigators: both are refused before anything is opened. */
const REFUSE: INavigator = {
  prepare: () => Promise.reject(new SignInError('not_allowed')),
  callback: () => Promise.reject(new SignInError('not_allowed')),
}

/**
 * A UserManager whose pop-up and hidden-iframe navigators refuse, with the library's logging off. Even if a
 * silent_redirect_uri or popup_redirect_uri were ever configured, no frame or window would be opened.
 */
export function buildUserManager(settings: UserManagerSettings, redirectNavigator?: INavigator): UserManager {
  Log.setLevel(Log.NONE)
  return new UserManager(settings, redirectNavigator, REFUSE, REFUSE)
}

/**
 * A UserManager with the portal's settings. `redirectNavigator` exists for tests only (the default performs the real
 * top-level redirect to Keycloak).
 */
export function createUserManager(config: PortalConfig, origin: string, redirectNavigator?: INavigator): UserManager {
  return buildUserManager(oidcSettings(config, origin), redirectNavigator)
}

let manager: UserManager | undefined

/** The portal's one UserManager, created on first use. */
export function userManager(): UserManager {
  manager ??= createUserManager(getConfig(), window.location.origin)
  return manager
}

function base64Url(bytes: Uint8Array): string {
  let binary = ''
  for (const byte of bytes) binary += String.fromCharCode(byte)
  return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '')
}

/** 32 random bytes from the browser's cryptographic generator (256 bits), URL-safe. */
function newNonce(): string {
  const bytes = new Uint8Array(32)
  crypto.getRandomValues(bytes)
  return base64Url(bytes)
}

function asTransaction(value: unknown): Transaction | null {
  if (typeof value !== 'object' || value === null) return null
  const { returnTo, nonce } = value as Record<string, unknown>
  if (typeof returnTo !== 'string' || !isInternalPath(returnTo)) return null
  if (typeof nonce !== 'string' || nonce.length < 43) return null
  return { returnTo, nonce }
}

export interface SignInOptions {
  /**
   * Ask Keycloak for a NEW passkey check even while its own session is still open (OIDC max_age=0). For the backend's
   * `sign_in_again` answer: the last real sign-in happened before the invitation was accepted.
   */
  reauthenticate?: boolean
  /**
   * Step 3.7: after signing in, Keycloak runs its OWN passkey registration ceremony (application-initiated action
   * `kc_action=webauthn-register-passwordless`; Keycloak demands a sign-in under 5 minutes old first, K7) and then
   * returns through the normal callback. The portal never sees any WebAuthn data.
   */
  addPasskey?: boolean
}

/** Keycloak's passkey registration action (the same one the set-up e-mail uses). */
export const ADD_PASSKEY_ACTION = 'webauthn-register-passwordless'

/**
 * Starts the Authorization Code + PKCE flow: the library creates the state and the PKCE code_verifier/challenge, the
 * portal adds a fresh nonce; the transaction goes to sessionStorage and the browser is sent to Keycloak. In a browser
 * the returned promise settles only if the page comes back from the back/forward cache (the person pressed Back).
 */
export async function startSignIn(
  returnTo: string,
  manager: UserManager = userManager(),
  options: SignInOptions = {},
): Promise<void> {
  if (!isInternalPath(returnTo)) throw new SignInError('invalid_return_path')
  const nonce = newNonce()
  const transaction: Transaction = { returnTo, nonce }
  await manager.signinRedirect({
    nonce,
    state: transaction,
    ...(options.reauthenticate === true ? { max_age: 0 } : {}),
    ...(options.addPasskey === true ? { extraQueryParams: { kc_action: ADD_PASSKEY_ACTION } } : {}),
  })
}

/**
 * Finishes the flow on the callback page. The library reads the callback address itself, looks up the transaction by
 * its state (unknown or already used: refused), removes it from sessionStorage, exchanges the code with the PKCE
 * code_verifier, and checks that the ID token's nonce is the transaction's nonce. The tokens stay in memory.
 */
export async function completeSignIn(manager: UserManager = userManager()): Promise<CompletedSignIn> {
  let user: User
  try {
    user = await manager.signinRedirectCallback()
  } catch (error) {
    // ErrorResponse = an OAuth error from Keycloak (in the callback address or from the token endpoint); anything
    // else (no matching transaction, replay, wrong nonce, malformed answer) is the portal refusing the callback.
    if (error instanceof ErrorResponse) throw new SignInError('keycloak_error')
    // Step 3.9 (K21): the library refuses an address without any `state` before it looks at anything else - e.g.
    // Keycloak's "Back to application" link after a passkey set-up. Refused all the same; only the message is calmer.
    // (oidc-client-ts's own wording, pinned by oidc.test.ts against the real library.)
    if (error instanceof Error && error.message === LIBRARY_NO_STATE) throw new SignInError('no_answer')
    throw new SignInError('invalid_callback')
  }
  const transaction = asTransaction(user.state)
  if (transaction === null) {
    await manager.removeUser()
    throw new SignInError('invalid_callback')
  }
  return { user, returnTo: transaction.returnTo, transactionNonce: transaction.nonce }
}

/** The signed-in user held in memory (tokens included), or null. */
export async function currentUser(manager: UserManager = userManager()): Promise<User | null> {
  return manager.getUser()
}

/**
 * Renews the tokens ON DEMAND with the refresh token (grant_type=refresh_token; Keycloak rotates the refresh token and
 * the new one replaces the old in memory). Never a hidden iframe: without a refresh token in memory this refuses
 * before any request, and the library's iframe path is refused by the REFUSE navigator anyway. The library also
 * refuses a new ID token whose sub, auth_time or azp differ from the original. Any failure: SignInError
 * ('renewal_failed') - the caller ends the session.
 */
export async function renewSignIn(manager: UserManager = userManager()): Promise<User> {
  const user = await manager.getUser()
  if (!user?.refresh_token) throw new SignInError('renewal_failed')
  let renewed: User | null
  try {
    renewed = await manager.signinSilent()
  } catch {
    throw new SignInError('renewal_failed')
  }
  if (renewed === null) throw new SignInError('renewal_failed')
  return renewed
}

/** Removes the user and its tokens from memory (OIDC transactions in sessionStorage are left alone). */
export async function forgetTokens(manager: UserManager = userManager()): Promise<void> {
  await manager.removeUser()
}

/**
 * Logs out at Keycloak (Option A). The tokens are removed from memory FIRST - together with this tab's OIDC
 * transactions - so the library has no ID token to send: the logout address carries only client_id and the
 * registered post_logout_redirect_uri, never a token and no id_token_hint. Without the hint Keycloak shows its own
 * "Do you want to log out?" page. Like startSignIn(), in a browser the promise settles only after a Back.
 */
export async function startSignOut(manager: UserManager = userManager()): Promise<void> {
  await discardSignIn(manager)
  await manager.signoutRedirect()
}

/** Deletes transactions of sign-ins that were started more than 15 minutes ago and never completed. */
export async function cleanUpAbandonedSignIns(manager: UserManager = userManager()): Promise<void> {
  await manager.clearStaleState()
}

/**
 * Throws a sign-in away completely (step 3: a failed callback or an ID token that did not verify): the user and its
 * tokens are removed from memory, and every OIDC transaction of this tab is deleted from sessionStorage (which is per
 * tab, so other tabs are not affected).
 */
export async function discardSignIn(manager: UserManager = userManager()): Promise<void> {
  await manager.removeUser()
  const transactions = manager.settings.stateStore
  for (const key of await transactions.getAllKeys()) await transactions.remove(key)
}
