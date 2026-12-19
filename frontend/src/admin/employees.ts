// Phase 5: the admin console's API calls (docs/phase-5-plan.md section 4.4).
//
// Like src/account/passkeys.ts, this module and src/auth/session.ts are the only places that hand an access token to an
// API call (a static rule enforces it). The page gets data and a fixed "problem" name - never a token or a server
// message. Hiding a button is NOT security: the backend checks every permission, every business rule and the tenant
// of every id. The permissions below only spare people buttons that would be refused anyway.
import { ApiError, type ApiErrorKind } from '../api/client.ts'
import {
  createEmployee,
  getEmployeeRoles,
  getMe,
  grantHrAccess,
  listEmployees,
  listInvitations,
  revokeHrAccess,
  revokeInvitation,
  sendInvitation,
} from '../api/endpoints.ts'
import {
  HR_APP_CONFLICT_CODES,
  HR_APP_ROLE,
  type EmployeeCreate,
  type EmployeeOut,
  type InvitationOut,
} from '../api/types.ts'
import { SessionEnded, withAccessToken, type Account } from '../auth/session.ts'

/** The admin console's address. */
export const ADMIN_PATH = '/admin'

/**
 * The roles that may open the console: each has employee:read (backend/app/authz/permissions.py). Used only to decide
 * whether the navigation shows the link - the console itself asks the backend (/me) what this person may do.
 * Phase 7: exactly the standing roles that hold a CONSOLE_PERMISSIONS entry (a backend unit test keeps them in step).
 */
export const CONSOLE_ROLES: readonly string[] = ['company_admin', 'hr_manager', 'it_admin']

/**
 * Phase 7 (Stage 7.6): the permissions that each unlock one of the console's own functions - `employee:read` the
 * employee list (and everything reached from it: details, invitations, HR access), `employee:create` the "Add an
 * employee" form. Any other permission alone opens nothing here (the console has no screen for it).
 */
export const CONSOLE_PERMISSIONS: readonly string[] = ['employee:read', 'employee:create']

export type AdminProblem =
  | 'session_ended' // the session itself ended: sign in again
  | 'forbidden' // 403: this role may not do it (the backend's answer is the same for every reason)
  | 'not_found' // 404: unknown, or another company's id (the same answer, by design)
  | 'conflict' // 409 without a code: the employee's current state does not allow it (the page knows which action)
  | 'hr_app_not_set_up' // 409: no HR application in this environment
  | 'hr_app_setup_unverified' // 409: the HR application's client could not be verified - nothing changed
  | 'invalid' // 422: the form's values were refused
  | 'unavailable' // temporary: try again
  | 'failed' // anything unexpected

export type AdminOutcome<T> = { ok: true; value: T } | { ok: false; problem: AdminProblem }

/** What the signed-in person may do here, from /me (the backend's own permission list). */
export interface ConsoleAccess {
  /** The caller's own employee id: nobody changes their own access (rule R1), so the page disables that. */
  selfId: string | null
  canRead: boolean // employee:read - the employee list and details
  canCreate: boolean // employee:create - the "Add an employee" form
  canInvite: boolean // employee:invite
  canReadRoles: boolean // role:read - see whether someone has HR access
  canAssignRoles: boolean // role:assign - company admins only (decision D2)
}

export interface EmployeeDetails {
  /** Newest first; null when the caller may not see invitations. */
  invitations: InvitationOut[] | null
  /** Whether the employee holds `hr_app_user`; null when the caller may not read roles. */
  hrAccess: boolean | null
}

const TEMPORARY: ReadonlySet<ApiErrorKind> = new Set(['network', 'timeout', 'unavailable', 'server_error', 'rate_limited'])

function problemOf(error: unknown): AdminProblem {
  if (error instanceof SessionEnded) return 'session_ended'
  if (!(error instanceof ApiError)) return 'failed'
  if (error.kind === 'unauthorized') return 'session_ended'
  if (error.kind === 'forbidden') return 'forbidden'
  if (error.kind === 'not_found') return 'not_found'
  if (error.kind === 'invalid_request') return 'invalid'
  if (error.kind === 'conflict') return HR_APP_CONFLICT_CODES.find((code) => code === error.code) ?? 'conflict'
  return TEMPORARY.has(error.kind) ? 'unavailable' : 'failed'
}

async function attempt<T>(call: (accessToken: string) => Promise<T>): Promise<AdminOutcome<T>> {
  try {
    return { ok: true, value: await withAccessToken(call) }
  } catch (error) {
    return { ok: false, problem: problemOf(error) }
  }
}

/** Which of the console's actions a permission list (from /me) allows. Display only: the backend decides. */
export function consoleRights(permissions: readonly string[]): Omit<ConsoleAccess, 'selfId'> {
  const has = (permission: string) => permissions.includes(permission)
  return {
    canRead: has('employee:read'),
    canCreate: has('employee:create'),
    canInvite: has('employee:invite'),
    canReadRoles: has('role:read'),
    canAssignRoles: has('role:assign'),
  }
}

/** Whether the console has anything to offer this permission list (the navigation link and the page agree). */
export function opensConsole(permissions: readonly string[]): boolean {
  return CONSOLE_PERMISSIONS.some((permission) => permissions.includes(permission))
}

/**
 * Whether the navigation shows the console link (a courtesy only: the backend decides every request). Standing roles:
 * the Phase 5 rule, unchanged. A running temporary grant - a whole role (Phase 6) or specific permissions (Phase 7) -
 * counts only by the permissions /me listed for it, and only if they unlock a console function: having a grant is not
 * enough by itself. When a grant ends, the session asks /me again and the grant (with the link) is gone.
 */
export function showsConsoleLink(account: Pick<Account, 'roles' | 'temporaryRoles'>): boolean {
  return (
    account.roles.some((role) => CONSOLE_ROLES.includes(role)) ||
    account.temporaryRoles.some((grant) => opensConsole(grant.permissions))
  )
}

/** GET /me: who is signed in and which of the console's actions the backend would allow. */
export async function loadAccess(): Promise<AdminOutcome<ConsoleAccess>> {
  const outcome = await attempt((token) => getMe(token))
  if (!outcome.ok) return outcome
  const me = outcome.value
  return {
    ok: true,
    value: { selfId: me.employee?.id ?? null, ...consoleRights(me.type === 'employee' ? me.permissions : []) },
  }
}

export function loadEmployees(): Promise<AdminOutcome<EmployeeOut[]>> {
  return attempt((token) => listEmployees(token))
}

export function addEmployee(input: EmployeeCreate): Promise<AdminOutcome<EmployeeOut>> {
  return attempt((token) => createEmployee(token, input))
}

/** The selected employee's invitations and HR access - only the parts this person may see. */
export async function loadDetails(employeeId: string, access: ConsoleAccess): Promise<AdminOutcome<EmployeeDetails>> {
  return attempt(async (token) => {
    const [invitations, roles] = await Promise.all([
      access.canInvite ? listInvitations(token, employeeId) : Promise.resolve(null),
      access.canReadRoles ? getEmployeeRoles(token, employeeId) : Promise.resolve(null),
    ])
    return { invitations, hrAccess: roles === null ? null : roles.roles.includes(HR_APP_ROLE) }
  })
}

export function invite(employeeId: string): Promise<AdminOutcome<InvitationOut>> {
  return attempt((token) => sendInvitation(token, employeeId))
}

export function cancelInvitation(employeeId: string, invitationId: string): Promise<AdminOutcome<InvitationOut>> {
  return attempt((token) => revokeInvitation(token, employeeId, invitationId))
}

/** Grant HR application access; the value says whether the backend now records it. */
export async function giveHrAccess(employeeId: string): Promise<AdminOutcome<boolean>> {
  const outcome = await attempt((token) => grantHrAccess(token, employeeId))
  return outcome.ok ? { ok: true, value: outcome.value.roles.includes(HR_APP_ROLE) } : outcome
}

/** Revoke it: the backend removes the Keycloak role AND ends every session of that person (decision D6). */
export async function removeHrAccess(employeeId: string): Promise<AdminOutcome<boolean>> {
  const outcome = await attempt((token) => revokeHrAccess(token, employeeId))
  return outcome.ok ? { ok: true, value: outcome.value.roles.includes(HR_APP_ROLE) } : outcome
}
