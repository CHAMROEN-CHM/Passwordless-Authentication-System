// Response shapes of the AccessHub API, copied from backend/app/api/v1/schemas.py. Field names are the
// backend's exact snake_case names. UUIDs and timestamps arrive as JSON strings (timestamps are ISO 8601).

export type Uuid = string
export type IsoDateTime = string

/** schemas.CompanyOut */
export interface CompanyOut {
  id: Uuid
  name: string
  slug: string
  status: string
}

/** schemas.DepartmentOut */
export interface DepartmentOut {
  id: Uuid
  name: string
}

/** schemas.EmployeeOut (EmployeeDirectoryOut + status and dates) */
export interface EmployeeOut {
  id: Uuid
  first_name: string
  last_name: string
  email: string
  job_title: string | null
  department_id: Uuid | null
  status: string
  created_at: IsoDateTime
  activated_at: IsoDateTime | null
  offboarded_at: IsoDateTime | null
}

/**
 * schemas.ElevationOut - a temporary grant that counts right now: a whole role (Phase 6) or, with `role` null, specific
 * permissions (Phase 7, ADR-0017). `permissions` is exactly what it gives. `seconds_left` was measured by the DATABASE
 * clock when /me answered; the portal only displays it - the backend decides on every request whether it still counts.
 */
export interface ElevationOut {
  access_request_id: Uuid
  role: string | null
  permissions: string[]
  expires_at: IsoDateTime
  seconds_left: number
}

/** schemas.MeOut - GET /api/v1/me. A platform administrator has no employee and no company (both null). */
export interface MeOut {
  type: 'employee' | 'platform_admin'
  employee: EmployeeOut | null
  company: CompanyOut | null
  /** Standing roles. */
  roles: string[]
  /** Everything the caller may do now: standing roles AND running temporary roles. */
  permissions: string[]
  /** Temporary grants running now - roles or specific permissions (already included in `permissions`). */
  elevations: ElevationOut[]
}

/** schemas.RedeemOut - POST /api/v1/invitations/redeem */
export interface RedeemOut {
  next_step: 'check_email' | 'sign_in'
}

/** schemas.ActivationOut - POST /api/v1/activation */
export interface ActivationOut {
  status: 'active'
}

/** schemas.PasskeyOut - PUBLIC metadata of one of the caller's passkeys (never key material). */
export interface PasskeyOut {
  id: string
  label: string | null
  created_at: IsoDateTime | null
}

/** schemas.PasskeySyncOut - POST /api/v1/me/passkeys/sync */
export interface PasskeySyncOut {
  passkeys: PasskeyOut[]
  added: number
  removed: number
}

/** schemas.InvitationOut - safe metadata of an onboarding invitation (never the token, never its hash). */
export interface InvitationOut {
  id: Uuid
  employee_id: Uuid
  purpose: string
  /** pending | redeemed | completed | revoked | expired (the effective status). */
  status: string
  sent_to_email: string
  created_at: IsoDateTime
  expires_at: IsoDateTime
  redeemed_at: IsoDateTime | null
  completed_at: IsoDateTime | null
  closed_at: IsoDateTime | null
}

/** schemas.RolesOut - GET/PUT/DELETE /api/v1/employees/{id}/roles[/{role}] */
export interface RolesOut {
  employee_id: Uuid
  roles: string[]
}

/** schemas.EmployeeCreate - POST /api/v1/employees. The new employee starts as `invited`, with no access. */
export interface EmployeeCreate {
  email: string
  first_name: string
  last_name: string
  job_title?: string
}

/**
 * Phase 5 (decision D1): "may use the HR application". It gives no AccessHub permission; the backend mirrors it to
 * the Keycloak client role `hr-app:user`, which the HR application checks. Only company admins grant it (D2).
 */
export const HR_APP_ROLE = 'hr_app_user'

/** The `detail` codes of a 409 when HR access cannot be changed (backend/app/services/context.py). */
export const HR_APP_CONFLICT_CODES = ['hr_app_not_set_up', 'hr_app_setup_unverified'] as const
export type HrAppConflictCode = (typeof HR_APP_CONFLICT_CODES)[number]

/** The `detail` codes of a 409 from POST /api/v1/activation (backend/app/services/activation.py). */
export const ACTIVATION_REFUSAL_CODES = [
  'invitation_not_redeemed',
  'activation_window_expired',
  'sign_in_again',
  'passkey_missing',
  'account_needs_review',
] as const
export type ActivationRefusalCode = (typeof ACTIVATION_REFUSAL_CODES)[number]

// ------------------------------------------------------------------------------- privileged access (Phase 6)

/** Decision Q2: the ONLY roles that can be held temporarily - never company_admin. */
export const TEMPORARY_ROLES = ['hr_manager', 'it_admin'] as const
export type TemporaryRole = (typeof TEMPORARY_ROLES)[number]

/** Decision Q4: the only durations, in minutes. */
export const ACCESS_DURATIONS = [15, 30, 60, 120, 240] as const
export type AccessDuration = (typeof ACCESS_DURATIONS)[number]

/**
 * Phase 7 (ADR-0017 Decision B): the ONLY permissions a permission request may name - backend
 * app.authz.permissions.ELEVATABLE_PERMISSIONS and schemas.ElevatablePermission (backend/tests/unit/
 * test_fine_grained_api.py keeps these three lists in step). Never role:assign, privileged:approve,
 * audit:read_privileged, company:update or the baseline.
 */
export const ELEVATABLE_PERMISSIONS = [
  'credential:read',
  'credential:reset',
  'department:manage',
  'employee:create',
  'employee:invite',
  'employee:offboard',
  'employee:reactivate',
  'employee:read',
  'employee:suspend',
  'employee:update',
  'role:read',
] as const
export type ElevatablePermission = (typeof ELEVATABLE_PERMISSIONS)[number]

/**
 * Decision C: one request stays inside ONE family - the permissions of the temporary role of the same name. The
 * backend refuses HR-only and IT-only permissions mixed (422); the portal only offers one family at a time.
 */
export const PERMISSION_FAMILIES: Readonly<Record<TemporaryRole, readonly ElevatablePermission[]>> = {
  hr_manager: [
    'employee:read',
    'employee:create',
    'employee:update',
    'employee:suspend',
    'employee:reactivate',
    'employee:offboard',
    'employee:invite',
    'department:manage',
    'role:read',
  ],
  it_admin: ['employee:read', 'employee:suspend', 'credential:read', 'credential:reset', 'role:read'],
}

/**
 * Decision D: what a permission needs so that it is never a hidden read - the backend ADDS these itself and stores the
 * final list; the portal only shows them in advance. credential:reset deliberately has none (least privilege).
 */
export const COMPANION_PERMISSIONS: Readonly<Partial<Record<ElevatablePermission, readonly ElevatablePermission[]>>> = {
  'employee:update': ['employee:read'],
  'employee:suspend': ['employee:read'],
  'employee:reactivate': ['employee:read'],
  'employee:offboard': ['employee:read'],
  'employee:invite': ['employee:read'],
}

/**
 * schemas.AccessRequestCreate - POST /api/v1/me/privileged-access-requests (always for yourself): EITHER a whole role
 * OR specific permissions, never both.
 */
export type AccessRequestCreate =
  | {
      role: TemporaryRole
      duration_minutes: AccessDuration
      /** 10 to 500 characters, one line. */
      reason: string
    }
  | {
      /** What the person chose; the backend adds the companions and stores the final list. */
      permissions: ElevatablePermission[]
      duration_minutes: AccessDuration
      reason: string
    }

/**
 * schemas.AccessRequestOut. `status` is the EFFECTIVE status by the database clock: pending, approved (running),
 * rejected, cancelled, revoked or expired. A role request has `role`; a permission request has `permissions` - the
 * STORED final list (with `role` null). `granted_permissions` is exactly what it gives once approved: the portal shows
 * it and never works it out itself.
 */
export interface AccessRequestOut {
  id: Uuid
  employee_id: Uuid
  requester_name: string
  requester_email: string
  role: string | null
  permissions: string[] | null
  granted_permissions: string[]
  duration_minutes: number
  reason: string
  status: string
  requested_at: IsoDateTime
  pending_until: IsoDateTime
  decided_by_name: string | null
  decided_at: IsoDateTime | null
  expires_at: IsoDateTime | null
  seconds_left: number | null
  closed_by_name: string | null
  closed_at: IsoDateTime | null
  close_reason: string | null
}

/** schemas.PrivilegedActivityOut - GET /api/v1/audit-events/privileged (E6, read-only). */
export interface PrivilegedActivityOut {
  id: Uuid
  occurred_at: IsoDateTime
  action: string
  outcome: string
  reason: string | null
  actor_type: string
  actor_id: Uuid | null
  actor_name: string | null
  target_type: string | null
  target_id: Uuid | null
  access_request_id: Uuid | null
  role: string | null
  /** Phase 7: the exact permission a grant gave for this action (null for lifecycle and older events). */
  permission: string | null
  under_temporary_role: boolean
}

/** The `detail` codes of a 409 from the privileged-access endpoints (backend/app/services/privileged_access.py). */
export const ACCESS_CONFLICT_CODES = [
  'access_already_covered',
  'access_request_open',
  'access_request_expired',
  'access_request_not_pending',
  'access_not_running',
  'requester_not_active',
  'company_not_active',
  'access_decision_refused',
] as const
export type AccessConflictCode = (typeof ACCESS_CONFLICT_CODES)[number]
