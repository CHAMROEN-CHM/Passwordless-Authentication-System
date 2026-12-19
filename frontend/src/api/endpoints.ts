// One typed function per backend endpoint the portal uses. Contracts verified against
// backend/app/api/v1/routes.py and schemas.py (see types.ts). Every response is checked at runtime and copied
// field by field, so an unexpected shape becomes ApiError('unexpected_response') instead of a wrong screen,
// and unknown fields are never passed on.
import { ApiError, apiRequest } from './client.ts'
import {
  HR_APP_ROLE,
  type AccessRequestCreate,
  type AccessRequestOut,
  type ActivationOut,
  type CompanyOut,
  type DepartmentOut,
  type ElevationOut,
  type EmployeeCreate,
  type EmployeeOut,
  type InvitationOut,
  type MeOut,
  type PasskeyOut,
  type PasskeySyncOut,
  type PrivilegedActivityOut,
  type RedeemOut,
  type RolesOut,
} from './types.ts'

type Json = Record<string, unknown>

function malformed(): never {
  throw new ApiError('unexpected_response', 200)
}

function object(value: unknown): Json {
  return typeof value === 'object' && value !== null && !Array.isArray(value) ? (value as Json) : malformed()
}

function text(value: unknown): string {
  return typeof value === 'string' ? value : malformed()
}

function textOrNull(value: unknown): string | null {
  return value === null ? null : text(value)
}

function textList(value: unknown): string[] {
  return Array.isArray(value) ? value.map(text) : malformed()
}

function employeeOut(value: unknown): EmployeeOut {
  const e = object(value)
  return {
    id: text(e.id),
    first_name: text(e.first_name),
    last_name: text(e.last_name),
    email: text(e.email),
    job_title: textOrNull(e.job_title),
    department_id: textOrNull(e.department_id),
    status: text(e.status),
    created_at: text(e.created_at),
    activated_at: textOrNull(e.activated_at),
    offboarded_at: textOrNull(e.offboarded_at),
  }
}

function companyOut(value: unknown): CompanyOut {
  const c = object(value)
  return { id: text(c.id), name: text(c.name), slug: text(c.slug), status: text(c.status) }
}

function wholeNumber(value: unknown): number {
  return typeof value === 'number' && Number.isInteger(value) ? value : malformed()
}

function textListOrNull(value: unknown): string[] | null {
  return value === null ? null : textList(value)
}

function elevationOut(value: unknown): ElevationOut {
  const e = object(value)
  return {
    access_request_id: text(e.access_request_id),
    role: textOrNull(e.role),
    // Phase 7. An answer from an older backend has no `permissions`: the portal then simply lists none.
    permissions: e.permissions === undefined ? [] : textList(e.permissions),
    expires_at: text(e.expires_at),
    seconds_left: wholeNumber(e.seconds_left),
  }
}

function meOut(value: unknown): MeOut {
  const me = object(value)
  const roles = textList(me.roles)
  const permissions = textList(me.permissions)
  // Phase 6. An answer from an older backend has no `elevations`: that simply means none.
  const elevations = me.elevations === undefined ? [] : Array.isArray(me.elevations) ? me.elevations.map(elevationOut) : malformed()
  if (me.type === 'employee') {
    return { type: 'employee', employee: employeeOut(me.employee), company: companyOut(me.company), roles, permissions, elevations }
  }
  if (me.type === 'platform_admin' && me.employee === null && me.company === null) {
    return { type: 'platform_admin', employee: null, company: null, roles, permissions, elevations: [] }
  }
  return malformed()
}

/** GET /api/v1/me - the caller's own identity, roles and permissions. 403 for invited/suspended/offboarded. */
export async function getMe(accessToken: string, signal?: AbortSignal): Promise<MeOut> {
  return meOut(await apiRequest({ method: 'GET', path: '/api/v1/me', accessToken, signal }))
}

/** GET /api/v1/departments - the caller's company's departments (to show a department's name). */
export async function listDepartments(accessToken: string, signal?: AbortSignal): Promise<DepartmentOut[]> {
  const body = await apiRequest({ method: 'GET', path: '/api/v1/departments', accessToken, signal })
  if (!Array.isArray(body)) return malformed()
  return body.map((item) => {
    const d = object(item)
    return { id: text(d.id), name: text(d.name) }
  })
}

/**
 * POST /api/v1/invitations/redeem - PUBLIC: never sends an access token. The body is exactly
 * {"token": "..."}; the invitation token travels only here, never in a URL.
 */
export async function redeemInvitation(invitationToken: string, signal?: AbortSignal): Promise<RedeemOut> {
  const body = object(
    await apiRequest({ method: 'POST', path: '/api/v1/invitations/redeem', json: { token: invitationToken }, signal }),
  )
  if (body.next_step === 'check_email' || body.next_step === 'sign_in') return { next_step: body.next_step }
  return malformed()
}

/**
 * POST /api/v1/activation - NO body: who is being activated comes only from the verified access token.
 * The backend alone decides eligibility (409 with a code, or 403).
 */
export async function activateAccount(accessToken: string, signal?: AbortSignal): Promise<ActivationOut> {
  const body = object(await apiRequest({ method: 'POST', path: '/api/v1/activation', accessToken, signal }))
  if (body.status === 'active') return { status: 'active' }
  return malformed()
}

// ------------------------------------------------------------------------------------------- passkeys (step 3.7)

/** Keycloak's credential ids are UUIDs: anything else is never put into a path. */
const CREDENTIAL_ID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/

function passkeyOut(value: unknown): PasskeyOut {
  const p = object(value)
  return { id: text(p.id), label: textOrNull(p.label), created_at: textOrNull(p.created_at) }
}

function passkeyList(value: unknown): PasskeyOut[] {
  return Array.isArray(value) ? value.map(passkeyOut) : malformed()
}

function count(value: unknown): number {
  return typeof value === 'number' && Number.isInteger(value) && value >= 0 ? value : malformed()
}

/** GET /api/v1/me/passkeys - the caller's OWN passkeys (public metadata). No id is sent: the token decides. */
export async function listMyPasskeys(accessToken: string, signal?: AbortSignal): Promise<PasskeyOut[]> {
  return passkeyList(await apiRequest({ method: 'GET', path: '/api/v1/me/passkeys', accessToken, signal }))
}

/** POST /api/v1/me/passkeys/sync - after adding a passkey on Keycloak's page; the backend notifies the owner. */
export async function syncMyPasskeys(accessToken: string, signal?: AbortSignal): Promise<PasskeySyncOut> {
  const body = object(await apiRequest({ method: 'POST', path: '/api/v1/me/passkeys/sync', accessToken, signal }))
  return { passkeys: passkeyList(body.passkeys), added: count(body.added), removed: count(body.removed) }
}

/**
 * DELETE /api/v1/me/passkeys/{id} - remove one of the caller's own passkeys. The backend may answer 401 with a step-up
 * challenge (ApiError 'step_up_required'), 404 (not yours / already gone) or 409 (your last passkey).
 */
export async function removeMyPasskey(accessToken: string, credentialId: string, signal?: AbortSignal): Promise<void> {
  const id = credentialId.toLowerCase()
  if (!CREDENTIAL_ID.test(id)) throw new Error('removeMyPasskey() only accepts a Keycloak credential id')
  await apiRequest({ method: 'DELETE', path: `/api/v1/me/passkeys/${id}`, accessToken, signal })
}

// ------------------------------------------------------------------------------- admin console (Phase 5)
// Employees, invitations and HR application access. The backend decides every permission; the portal only hides
// buttons the caller could not use. Ids are put into a path only after checking they are UUIDs.

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/

function pathId(id: string): string {
  const value = id.toLowerCase()
  if (!UUID.test(value)) throw new Error('only an AccessHub id (a UUID) may be put into an API path')
  return value
}

function invitationOut(value: unknown): InvitationOut {
  const i = object(value)
  return {
    id: text(i.id),
    employee_id: text(i.employee_id),
    purpose: text(i.purpose),
    status: text(i.status),
    sent_to_email: text(i.sent_to_email),
    created_at: text(i.created_at),
    expires_at: text(i.expires_at),
    redeemed_at: textOrNull(i.redeemed_at),
    completed_at: textOrNull(i.completed_at),
    closed_at: textOrNull(i.closed_at),
  }
}

function rolesOut(value: unknown, employeeId: string): RolesOut {
  const r = object(value)
  const answered = text(r.employee_id)
  if (answered.toLowerCase() !== employeeId) return malformed() // an answer about someone else: never shown
  return { employee_id: answered, roles: textList(r.roles) }
}

/** GET /api/v1/employees - every employee of the caller's company, full records (needs employee:read). */
export async function listEmployees(accessToken: string, signal?: AbortSignal): Promise<EmployeeOut[]> {
  const body = await apiRequest({ method: 'GET', path: '/api/v1/employees', accessToken, signal })
  return Array.isArray(body) ? body.map(employeeOut) : malformed()
}

/** POST /api/v1/employees - a new employee (status `invited`, a disabled identity, no roles). */
export async function createEmployee(accessToken: string, input: EmployeeCreate, signal?: AbortSignal): Promise<EmployeeOut> {
  const json: Record<string, unknown> = { email: input.email, first_name: input.first_name, last_name: input.last_name }
  if (input.job_title !== undefined && input.job_title !== '') json.job_title = input.job_title
  return employeeOut(await apiRequest({ method: 'POST', path: '/api/v1/employees', json, accessToken, signal }))
}

/** GET /api/v1/employees/{id}/invitations - newest first (needs employee:invite). */
export async function listInvitations(accessToken: string, employeeId: string, signal?: AbortSignal): Promise<InvitationOut[]> {
  const body = await apiRequest({ method: 'GET', path: `/api/v1/employees/${pathId(employeeId)}/invitations`, accessToken, signal })
  return Array.isArray(body) ? body.map(invitationOut) : malformed()
}

/** POST /api/v1/employees/{id}/invitations - NO body: the link always goes to the address on record (D12). */
export async function sendInvitation(accessToken: string, employeeId: string, signal?: AbortSignal): Promise<InvitationOut> {
  return invitationOut(await apiRequest({ method: 'POST', path: `/api/v1/employees/${pathId(employeeId)}/invitations`, accessToken, signal }))
}

/** DELETE /api/v1/employees/{id}/invitations/{invitationId} - its link stops working. Repeating it is harmless. */
export async function revokeInvitation(accessToken: string, employeeId: string, invitationId: string, signal?: AbortSignal): Promise<InvitationOut> {
  const path = `/api/v1/employees/${pathId(employeeId)}/invitations/${pathId(invitationId)}`
  return invitationOut(await apiRequest({ method: 'DELETE', path, accessToken, signal }))
}

/** GET /api/v1/employees/{id}/roles (needs role:read). */
export async function getEmployeeRoles(accessToken: string, employeeId: string, signal?: AbortSignal): Promise<RolesOut> {
  const id = pathId(employeeId)
  return rolesOut(await apiRequest({ method: 'GET', path: `/api/v1/employees/${id}/roles`, accessToken, signal }), id)
}

/**
 * PUT /api/v1/employees/{id}/roles/hr_app_user - give HR application access (company admins only; active employees
 * only). 409 codes: 'hr_app_not_set_up', 'hr_app_setup_unverified'; a 409 without a code: not an active employee.
 */
export async function grantHrAccess(accessToken: string, employeeId: string, signal?: AbortSignal): Promise<RolesOut> {
  const id = pathId(employeeId)
  return rolesOut(await apiRequest({ method: 'PUT', path: `/api/v1/employees/${id}/roles/${HR_APP_ROLE}`, accessToken, signal }), id)
}

/** DELETE /api/v1/employees/{id}/roles/hr_app_user - take HR access away; the backend also ends her sessions (D6). */
export async function revokeHrAccess(accessToken: string, employeeId: string, signal?: AbortSignal): Promise<RolesOut> {
  const id = pathId(employeeId)
  return rolesOut(await apiRequest({ method: 'DELETE', path: `/api/v1/employees/${id}/roles/${HR_APP_ROLE}`, accessToken, signal }), id)
}

// ------------------------------------------------------------------------- privileged access (Phase 6)
// Temporary roles with approval (ADR-0009). A request is always the caller's OWN: no employee id is ever sent. Deciding
// needs privileged:approve, and approving a fresh passkey sign-in (401 'step_up_required'); the backend checks all.

function wholeNumberOrNull(value: unknown): number | null {
  return value === null ? null : wholeNumber(value)
}

function accessRequestOut(value: unknown): AccessRequestOut {
  const r = object(value)
  return {
    id: text(r.id),
    employee_id: text(r.employee_id),
    requester_name: text(r.requester_name),
    requester_email: text(r.requester_email),
    role: textOrNull(r.role),
    // Phase 7. An answer from an older backend (role requests only) has neither field.
    permissions: r.permissions === undefined ? null : textListOrNull(r.permissions),
    granted_permissions: r.granted_permissions === undefined ? [] : textList(r.granted_permissions),
    duration_minutes: wholeNumber(r.duration_minutes),
    reason: text(r.reason),
    status: text(r.status),
    requested_at: text(r.requested_at),
    pending_until: text(r.pending_until),
    decided_by_name: textOrNull(r.decided_by_name),
    decided_at: textOrNull(r.decided_at),
    expires_at: textOrNull(r.expires_at),
    seconds_left: wholeNumberOrNull(r.seconds_left),
    closed_by_name: textOrNull(r.closed_by_name),
    closed_at: textOrNull(r.closed_at),
    close_reason: textOrNull(r.close_reason),
  }
}

function accessRequestList(value: unknown): AccessRequestOut[] {
  return Array.isArray(value) ? value.map(accessRequestOut) : malformed()
}

function activityOut(value: unknown): PrivilegedActivityOut {
  const a = object(value)
  if (typeof a.under_temporary_role !== 'boolean') return malformed()
  return {
    id: text(a.id),
    occurred_at: text(a.occurred_at),
    action: text(a.action),
    outcome: text(a.outcome),
    reason: textOrNull(a.reason),
    actor_type: text(a.actor_type),
    actor_id: textOrNull(a.actor_id),
    actor_name: textOrNull(a.actor_name),
    target_type: textOrNull(a.target_type),
    target_id: textOrNull(a.target_id),
    access_request_id: textOrNull(a.access_request_id),
    role: textOrNull(a.role),
    permission: a.permission === undefined ? null : textOrNull(a.permission), // Phase 7; absent from older backends
    under_temporary_role: a.under_temporary_role,
  }
}

/**
 * POST /api/v1/me/privileged-access-requests - ask for a temporary role, or specific permissions, for YOURSELF. Exactly
 * one of the two is sent, with the duration and the reason - nothing else.
 */
export async function requestPrivilegedAccess(accessToken: string, input: AccessRequestCreate, signal?: AbortSignal): Promise<AccessRequestOut> {
  const json =
    'permissions' in input
      ? { permissions: [...input.permissions], duration_minutes: input.duration_minutes, reason: input.reason }
      : { role: input.role, duration_minutes: input.duration_minutes, reason: input.reason }
  return accessRequestOut(await apiRequest({ method: 'POST', path: '/api/v1/me/privileged-access-requests', json, accessToken, signal }))
}

/** GET /api/v1/me/privileged-access-requests - your own requests, newest first. */
export async function listMyPrivilegedAccessRequests(accessToken: string, signal?: AbortSignal): Promise<AccessRequestOut[]> {
  return accessRequestList(await apiRequest({ method: 'GET', path: '/api/v1/me/privileged-access-requests', accessToken, signal }))
}

/** POST /api/v1/me/privileged-access-requests/{id}/cancel - withdraw your pending request, or end your temporary role now. */
export async function cancelMyPrivilegedAccessRequest(accessToken: string, requestId: string, signal?: AbortSignal): Promise<AccessRequestOut> {
  const path = `/api/v1/me/privileged-access-requests/${pathId(requestId)}/cancel`
  return accessRequestOut(await apiRequest({ method: 'POST', path, accessToken, signal }))
}

/** GET /api/v1/privileged-access-requests - your company's OPEN requests: pending, or running now (privileged:approve). */
export async function listOpenPrivilegedAccessRequests(accessToken: string, signal?: AbortSignal): Promise<AccessRequestOut[]> {
  return accessRequestList(await apiRequest({ method: 'GET', path: '/api/v1/privileged-access-requests', accessToken, signal }))
}

export type AccessDecision = 'approve' | 'reject' | 'revoke'
const DECISIONS: readonly AccessDecision[] = ['approve', 'reject', 'revoke']

/** POST /api/v1/privileged-access-requests/{id}/approve|reject|revoke. Approve may answer 401 'step_up_required'. */
export async function decidePrivilegedAccessRequest(
  accessToken: string,
  requestId: string,
  decision: AccessDecision,
  signal?: AbortSignal,
): Promise<AccessRequestOut> {
  if (!DECISIONS.includes(decision)) throw new Error('unknown decision')
  const path = `/api/v1/privileged-access-requests/${pathId(requestId)}/${decision}`
  return accessRequestOut(await apiRequest({ method: 'POST', path, accessToken, signal }))
}

/** GET /api/v1/audit-events/privileged - your company's privileged activity, newest first (audit:read_privileged). */
export async function listPrivilegedActivity(accessToken: string, signal?: AbortSignal): Promise<PrivilegedActivityOut[]> {
  const body = await apiRequest({ method: 'GET', path: '/api/v1/audit-events/privileged', accessToken, signal })
  return Array.isArray(body) ? body.map(activityOut) : malformed()
}
