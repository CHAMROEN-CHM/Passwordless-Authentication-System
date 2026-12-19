// Phase 6: temporary roles with approval (basic PAM, ADR-0009) - the portal's API calls.
//
// Like src/account/passkeys.ts and src/admin/employees.ts, this module and src/auth/session.ts are the only places that
// hand an access token to an API call (a static rule enforces it). Pages get data and a fixed "problem" name - never a
// token or a server message.
//
// The portal DECIDES NOTHING here. Whether a temporary role counts, and for how long, is decided by the backend on
// every request with the PostgreSQL clock; who may approve, that nobody approves their own request, and the step-up
// for approving are all enforced by the backend (and the database). The times shown are only a display.
import { ApiError, type ApiErrorKind } from '../api/client.ts'
import {
  cancelMyPrivilegedAccessRequest,
  decidePrivilegedAccessRequest,
  getMe,
  listMyPrivilegedAccessRequests,
  listOpenPrivilegedAccessRequests,
  listPrivilegedActivity,
  requestPrivilegedAccess,
  type AccessDecision,
} from '../api/endpoints.ts'
import {
  ACCESS_CONFLICT_CODES,
  type AccessConflictCode,
  type AccessRequestCreate,
  type AccessRequestOut,
  type PrivilegedActivityOut,
} from '../api/types.ts'
import { SessionEnded, refreshAccount, withAccessToken } from '../auth/session.ts'

export type AccessProblem =
  | 'session_ended' // the session itself ended: sign in again
  | 'step_up' // approving needs a sign-in under 5 minutes old: confirm with your passkey, then approve again
  | 'forbidden' // 403: not allowed (also: deciding your own request) - the backend's answer is the same for every reason
  | 'not_found' // 404: unknown, or another company's request (the same answer, by design)
  | 'invalid' // 422: the form's values were refused
  | AccessConflictCode // 409 with one of the workflow's codes
  | 'conflict' // 409 without a known code
  | 'unavailable' // temporary: try again
  | 'failed' // anything unexpected

export type AccessOutcome<T> = { ok: true; value: T } | { ok: false; problem: AccessProblem }

/** Which privileged-access screens to show - from /me (the backend's own permission list). Display only. */
export interface AccessRights {
  /** Your own employee id: your own request is shown without decision buttons (the backend refuses it anyway). */
  selfId: string | null
  canRequest: boolean // privileged:request - every active employee
  canDecide: boolean // privileged:approve - company administrators (never through a temporary role)
  canReadActivity: boolean // audit:read_privileged - company administrators
}

const TEMPORARY: ReadonlySet<ApiErrorKind> = new Set(['network', 'timeout', 'unavailable', 'server_error', 'rate_limited'])

function problemOf(error: unknown): AccessProblem {
  if (error instanceof SessionEnded) return 'session_ended'
  if (!(error instanceof ApiError)) return 'failed'
  if (error.kind === 'step_up_required') return 'step_up'
  if (error.kind === 'unauthorized') return 'session_ended'
  if (error.kind === 'forbidden') return 'forbidden'
  if (error.kind === 'not_found') return 'not_found'
  if (error.kind === 'invalid_request') return 'invalid'
  if (error.kind === 'conflict') return ACCESS_CONFLICT_CODES.find((code) => code === error.code) ?? 'conflict'
  return TEMPORARY.has(error.kind) ? 'unavailable' : 'failed'
}

async function attempt<T>(call: (accessToken: string) => Promise<T>): Promise<AccessOutcome<T>> {
  try {
    return { ok: true, value: await withAccessToken(call) }
  } catch (error) {
    return { ok: false, problem: problemOf(error) }
  }
}

/** After anything that may change what the signed-in person may do: the navigation and the account page catch up. */
async function thenRefreshAccount<T>(outcome: AccessOutcome<T>): Promise<AccessOutcome<T>> {
  if (outcome.ok || outcome.problem !== 'session_ended') await refreshAccount()
  return outcome
}

export async function loadAccessRights(): Promise<AccessOutcome<AccessRights>> {
  const outcome = await attempt((token) => getMe(token))
  if (!outcome.ok) return outcome
  const me = outcome.value
  const has = (permission: string) => me.type === 'employee' && me.permissions.includes(permission)
  return {
    ok: true,
    value: {
      selfId: me.employee?.id ?? null,
      canRequest: has('privileged:request'),
      canDecide: has('privileged:approve'),
      canReadActivity: has('audit:read_privileged'),
    },
  }
}

// ------------------------------------------------------------------------------------------ your own requests

/** Ask for a temporary role for YOURSELF. The backend decides everything else (and refuses a covered role). */
export function askForAccess(input: AccessRequestCreate): Promise<AccessOutcome<AccessRequestOut>> {
  return attempt((token) => requestPrivilegedAccess(token, input))
}

let loadingMine: Promise<AccessOutcome<AccessRequestOut[]>> | null = null

/** Your own requests, newest first. One request at a time - React may ask twice (StrictMode). */
export function loadMyRequests(): Promise<AccessOutcome<AccessRequestOut[]>> {
  loadingMine ??= attempt((token) => listMyPrivilegedAccessRequests(token)).finally(() => {
    loadingMine = null
  })
  return loadingMine
}

/** Withdraw your pending request, or end your running temporary role now. */
export async function endMyRequest(requestId: string): Promise<AccessOutcome<AccessRequestOut>> {
  return thenRefreshAccount(await attempt((token) => cancelMyPrivilegedAccessRequest(token, requestId)))
}

/** Asks /me again (a temporary role was approved or ran out meanwhile). */
export function refreshMyAccess(): Promise<void> {
  return refreshAccount()
}

// --------------------------------------------------------------------------------- deciding (administrators)

export function loadOpenRequests(): Promise<AccessOutcome<AccessRequestOut[]>> {
  return attempt((token) => listOpenPrivilegedAccessRequests(token))
}

/** Approve (needs a fresh passkey sign-in), reject, or revoke a running temporary role. */
export function decide(requestId: string, decision: AccessDecision): Promise<AccessOutcome<AccessRequestOut>> {
  return attempt((token) => decidePrivilegedAccessRequest(token, requestId, decision))
}

/** E6: your company's privileged activity, newest first (read-only). */
export function loadActivity(): Promise<AccessOutcome<PrivilegedActivityOut[]>> {
  return attempt((token) => listPrivilegedActivity(token))
}
