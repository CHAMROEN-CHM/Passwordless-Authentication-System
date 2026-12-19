// Finishing a sign-in on /auth/callback (step 3.6.3.3).
//
// 1. Step 1's completeSignIn(): the library reads the callback address, finds the transaction by its state (unknown
//    or already used: refused), deletes it, exchanges the code with the PKCE code_verifier and checks the ID token's
//    nonce. Right after the library has read the address, the address is cleaned (code and state leave the address
//    bar and this history entry).
// 2. Step 2's verifySignIn() on EXACTLY that result: signature (RS256, Keycloak's key), issuer, audience, azp, typ,
//    times, and the nonce of the transaction (`transactionNonce` from the stored transaction - never the address).
// 3. Only a sign-in that passed BOTH is kept (its tokens stay in the library's in-memory store). Any failure discards
//    it - user and tokens removed from memory, this tab's OIDC transactions deleted - and leaves only a fixed failure
//    kind: no Keycloak text, no token, no claim.
//
// It runs at most once per page load, whatever React does (StrictMode runs effects twice).
import { isInternalPath } from '../router.ts'
import { IdTokenError, verifySignIn, type VerifiedIdToken } from './idToken.ts'
import { CALLBACK_PATH, SignInError, completeSignIn, discardSignIn } from './oidc.ts'

/** Where to go when the stored return path is unusable. */
export const DEFAULT_RETURN_PATH = '/'

export type CallbackFailure =
  | 'no_sign_in' // the address carries no `state` at all (K21: e.g. Keycloak's "Back to application" link)
  | 'not_completed' // Keycloak answered with an error: cancelled, or the code expired / was refused
  | 'invalid' // no matching transaction, replayed, unverifiable ID token, or anything unexpected
  | 'unavailable' // Keycloak's public keys could not be fetched

export type CallbackOutcome =
  | { ok: true; returnTo: string; identity: VerifiedIdToken }
  | { ok: false; failure: CallbackFailure }

/** An internal path to continue to - never another site, and never the callback itself. */
export function safeReturnPath(value: string): string {
  if (!isInternalPath(value)) return DEFAULT_RETURN_PATH
  const path = value.split(/[?#]/, 1)[0]
  return path === CALLBACK_PATH ? DEFAULT_RETURN_PATH : value
}

function failureOf(error: unknown): CallbackFailure {
  // K21 (measured, step 3.9): Keycloak's "Account updated" page, after a passkey set-up from the e-mailed link, links
  // "Back to application" to this page with nothing in the address. Not an attack and not a failed sign-in: the same
  // clean-up as every failure, with a calmer fixed message.
  if (error instanceof SignInError && error.kind === 'no_answer') return 'no_sign_in'
  if (error instanceof SignInError && error.kind === 'keycloak_error') return 'not_completed'
  if (error instanceof IdTokenError && error.kind === 'keys_unavailable') return 'unavailable'
  return 'invalid'
}

async function processCallback(): Promise<CallbackOutcome> {
  // The library reads the callback address synchronously, inside this call...
  const completing = completeSignIn()
  // ...so the code and state can leave the address bar at once (same path, no new history entry).
  window.history.replaceState(null, '', CALLBACK_PATH)
  try {
    const done = await completing
    const identity = await verifySignIn(done)
    return { ok: true, returnTo: safeReturnPath(done.returnTo), identity }
  } catch (error) {
    try {
      await discardSignIn()
    } catch {
      // Nothing more can be done here; the failure below is reported either way.
    }
    return { ok: false, failure: failureOf(error) }
  }
}

let processing: Promise<CallbackOutcome> | null = null

/** Processes the callback at most once per page load; every later call gets the same outcome. */
export function processCallbackOnce(): Promise<CallbackOutcome> {
  processing ??= processCallback()
  return processing
}
