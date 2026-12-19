// Step 3.7: the signed-in person's OWN passkeys (docs/phase-3-design.md section 8b).
//
// This module and src/auth/session.ts are the only places that hand an access token to an API call (a static rule
// enforces it); pages only get the results below - public metadata and a fixed "problem" name, never a token or a
// server message. Who the passkeys belong to is decided by the backend from the token alone: no id is ever sent for
// that. A credential id only names WHICH of your own passkeys to remove.
import { ApiError, type ApiErrorKind } from '../api/client.ts'
import { removeMyPasskey, syncMyPasskeys } from '../api/endpoints.ts'
import type { PasskeyOut } from '../api/types.ts'
import { SessionEnded, withAccessToken } from '../auth/session.ts'

export interface Passkey {
  id: string // Keycloak's public credential id (used only to remove it; never shown)
  label: string | null
  createdAt: string | null
}

export type PasskeyProblem =
  | 'step_up' // removing needs a sign-in under 5 minutes old (RFC 9470): sign in again, then retry
  | 'last_passkey' // the only passkey cannot be removed
  | 'not_found' // not (or no longer) one of your passkeys
  | 'unavailable' // temporary: try again
  | 'session_ended' // the session itself ended (the account page shows that)
  | 'failed' // anything unexpected

export type PasskeyOutcome<T> = { ok: true; value: T } | { ok: false; problem: PasskeyProblem }

const TEMPORARY: ReadonlySet<ApiErrorKind> = new Set(['network', 'timeout', 'unavailable', 'server_error', 'rate_limited'])

function problemOf(error: unknown): PasskeyProblem {
  if (error instanceof SessionEnded) return 'session_ended'
  if (!(error instanceof ApiError)) return 'failed'
  if (error.kind === 'step_up_required') return 'step_up'
  if (error.kind === 'conflict') return 'last_passkey'
  if (error.kind === 'not_found') return 'not_found'
  return TEMPORARY.has(error.kind) ? 'unavailable' : 'failed'
}

function toPasskey(passkey: PasskeyOut): Passkey {
  return { id: passkey.id, label: passkey.label, createdAt: passkey.created_at }
}

let loading: Promise<PasskeyOutcome<Passkey[]>> | null = null

/**
 * Your passkeys, through POST /me/passkeys/sync: the backend also records any passkey added on Keycloak's page since
 * the last visit (and e-mails you about it). One request at a time - React may ask twice (StrictMode).
 */
export function loadMyPasskeys(): Promise<PasskeyOutcome<Passkey[]>> {
  loading ??= (async (): Promise<PasskeyOutcome<Passkey[]>> => {
    try {
      const result = await withAccessToken((accessToken) => syncMyPasskeys(accessToken))
      return { ok: true, value: result.passkeys.map(toPasskey) }
    } catch (error) {
      return { ok: false, problem: problemOf(error) }
    }
  })().finally(() => {
    loading = null
  })
  return loading
}

/** Removes one of YOUR passkeys (the backend checks it is yours, that it is not your last one, and step-up). */
export async function removePasskey(id: string): Promise<PasskeyOutcome<null>> {
  try {
    await withAccessToken((accessToken) => removeMyPasskey(accessToken, id))
    return { ok: true, value: null }
  } catch (error) {
    return { ok: false, problem: problemOf(error) }
  }
}
