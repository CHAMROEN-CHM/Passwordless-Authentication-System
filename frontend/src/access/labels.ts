// Phase 6: fixed portal texts for temporary access (no token here - pages may import this freely).
import type { AccessConflictCode } from '../api/types.ts'
import type { AccessProblem } from './privileged.ts'

const ROLE_LABELS: Readonly<Record<string, string>> = {
  hr_manager: 'HR manager',
  it_admin: 'IT administrator',
  company_admin: 'Company administrator',
}

export function roleLabel(role: string): string {
  return Object.hasOwn(ROLE_LABELS, role) ? ROLE_LABELS[role] : 'Unknown role'
}

/** "an HR manager", "an IT administrator" (both read with a vowel sound), "a company administrator". */
export function aRole(role: string): string {
  const label = roleLabel(role)
  return role === 'hr_manager' || role === 'it_admin' ? `an ${label}` : `a ${label.toLowerCase()}`
}

/** Phase 7: plain labels for the permissions a request may name. An unknown name is shown raw - never hidden. */
const PERMISSION_LABELS: Readonly<Record<string, string>> = {
  'employee:read': 'View full employee records',
  'employee:create': 'Add employees',
  'employee:update': 'Edit employee details',
  'employee:suspend': 'Suspend employees',
  'employee:reactivate': 'Reactivate employees',
  'employee:offboard': 'Offboard employees',
  'employee:invite': 'Send onboarding invitations',
  'department:manage': 'Manage departments',
  'role:read': "View employees' roles",
  'credential:read': "View employees' passkeys",
  'credential:reset': "Reset employees' passkeys",
}

export function permissionLabel(name: string): string {
  return Object.hasOwn(PERMISSION_LABELS, name) ? PERMISSION_LABELS[name] : name
}

/** The two families, as the picker names them. */
export const FAMILY_LABELS: Readonly<Record<string, string>> = {
  hr_manager: 'HR permissions',
  it_admin: 'IT permissions',
}

/** A temporary grant (or request) in a few words: "HR manager", or "3 specific permissions". */
export function grantLabel(grant: { role: string | null; permissions: readonly string[] | null }): string {
  if (grant.role !== null) return roleLabel(grant.role)
  const count = grant.permissions?.length ?? 0
  return count === 1 ? '1 specific permission' : `${count} specific permissions`
}

export function durationLabel(minutes: number): string {
  if (minutes < 60) return `${minutes} minutes`
  const hours = minutes / 60
  return hours === 1 ? '1 hour' : `${hours} hours`
}

/** The effective request statuses (backend/app/services/privileged_access.py). */
const STATUS_LABELS: Readonly<Record<string, { label: string; className: string }>> = {
  pending: { label: 'Waiting for approval', className: 'bg-amber-50 text-amber-800 ring-amber-600/20' },
  approved: { label: 'Running', className: 'bg-emerald-50 text-emerald-800 ring-emerald-600/20' },
  rejected: { label: 'Rejected', className: 'bg-red-50 text-red-800 ring-red-600/20' },
  cancelled: { label: 'Withdrawn', className: 'bg-slate-100 text-slate-700 ring-slate-500/20' },
  revoked: { label: 'Ended early', className: 'bg-slate-100 text-slate-700 ring-slate-500/20' },
  expired: { label: 'Expired', className: 'bg-slate-100 text-slate-700 ring-slate-500/20' },
}

export function statusLabel(status: string): { label: string; className: string } {
  return Object.hasOwn(STATUS_LABELS, status) ? STATUS_LABELS[status] : { label: 'Unknown', className: 'bg-slate-100 text-slate-700 ring-slate-500/20' }
}

const CLOSE_REASONS: Readonly<Record<string, string>> = {
  requester: 'by the requester',
  administrator: 'by an administrator',
  employee_suspended: 'because the account was suspended',
  employee_offboarded: 'because the employee was offboarded',
  passkeys_reset: "because the employee's passkeys were reset",
  company_suspended: 'because the company was suspended',
}

export function closeReasonLabel(reason: string | null): string | null {
  return reason !== null && Object.hasOwn(CLOSE_REASONS, reason) ? CLOSE_REASONS[reason] : null
}

/**
 * The audit actions of the workflow itself, and the reads that only a temporary role allowed (the backend records
 * those only then). Any other action done WITH a role (see `under_temporary_role`) is shown by its audit name.
 */
const ACTION_LABELS: Readonly<Record<string, string>> = {
  'privileged_access.requested': 'Asked for a temporary role',
  'privileged_access.approved': 'Approved a temporary role',
  'privileged_access.rejected': 'Rejected a request',
  'privileged_access.cancelled': 'Request withdrawn',
  'privileged_access.revoked': 'Temporary role ended early',
  'privileged_access.expired': 'Temporary role or request expired',
  'employee.listed': 'Viewed the full employee list',
  'employee.viewed': "Viewed an employee's full record",
  'role.listed': "Viewed an employee's roles",
  'invitation.listed': "Viewed an employee's invitations",
  'credential.listed': "Viewed an employee's passkeys",
}

export function actionLabel(action: string): string {
  return Object.hasOwn(ACTION_LABELS, action) ? ACTION_LABELS[action] : action
}

/** A short, stable reference for a request, so an action in the activity list can be matched to the request. */
export function requestRef(id: string): string {
  return id.slice(0, 8).toUpperCase()
}

export function formatDateTime(iso: string | null): string | null {
  if (iso === null) return null
  const date = new Date(iso)
  if (Number.isNaN(date.getTime())) return null
  return new Intl.DateTimeFormat(undefined, { dateStyle: 'medium', timeStyle: 'short' }).format(date)
}

/** "about 25 minutes left" - from the DATABASE's seconds, never from comparing clocks. */
export function timeLeftLabel(seconds: number): string {
  if (seconds <= 60) return 'less than a minute left'
  const minutes = Math.ceil(seconds / 60)
  if (minutes < 120) return `about ${minutes} minutes left`
  return `about ${Math.round(minutes / 60)} hours left`
}

export interface Notice {
  tone: 'success' | 'info' | 'warning' | 'error'
  title: string
  text: string
}

/** Fixed texts for the workflow's 409 codes (the backend's answer only chooses which one). */
export const CONFLICT_NOTICES: Readonly<Record<AccessConflictCode | 'conflict', Notice>> = {
  access_already_covered: {
    tone: 'info',
    title: 'You already have this access',
    text: 'Your current roles already allow everything this temporary role would add. Nothing was changed.',
  },
  access_request_open: {
    tone: 'warning',
    title: 'There is already an open request',
    text: 'Only one request can be open at a time. Withdraw it, or wait until it is decided or ends.',
  },
  access_request_expired: {
    tone: 'info',
    title: 'This request has expired',
    text: 'It was not decided within 24 hours, or its time is over. The list has been reloaded.',
  },
  access_request_not_pending: {
    tone: 'info',
    title: 'This request was already decided',
    text: 'Someone else decided it, or it was withdrawn. The list has been reloaded.',
  },
  access_not_running: {
    tone: 'info',
    title: 'This temporary role is no longer running',
    text: 'It has already ended. The list has been reloaded.',
  },
  requester_not_active: {
    tone: 'warning',
    title: 'The employee is not active',
    text: 'Only active employees can get a temporary role. Nothing was changed.',
  },
  company_not_active: {
    tone: 'warning',
    title: 'Your company is not active',
    text: 'Temporary roles cannot be requested or approved while the company is suspended.',
  },
  access_decision_refused: {
    tone: 'error',
    title: 'This decision was refused',
    text: 'The request changed meanwhile, or you may not decide it. Nothing was changed.',
  },
  conflict: {
    tone: 'warning',
    title: 'This request changed meanwhile',
    text: 'The list has been reloaded; please try again.',
  },
}

const PROBLEMS: Readonly<Record<Exclude<AccessProblem, AccessConflictCode | 'conflict' | 'session_ended'>, Notice>> = {
  step_up: {
    tone: 'warning',
    title: "Please confirm it's you",
    text: 'For your security, approving a temporary role needs a sign-in from the last 5 minutes. Confirm with your passkey, then approve it again.',
  },
  forbidden: {
    tone: 'error',
    title: "You can't do this",
    text: 'Your role does not allow this action, and nobody can decide their own request. Nothing was changed.',
  },
  not_found: { tone: 'warning', title: 'This request was not found', text: 'It is not (or no longer) one you can see. The list has been reloaded.' },
  invalid: {
    tone: 'warning',
    title: 'Please check the details',
    text: 'Choose a role - or permissions from one group only - and a duration, and give a reason of 10 to 500 characters on one line.',
  },
  unavailable: { tone: 'warning', title: "AccessHub can't be reached right now", text: 'Please wait a moment, then try again.' },
  failed: { tone: 'error', title: 'Something went wrong', text: 'Please try again. If this keeps happening, contact your IT team.' },
}

/** The fixed text for a problem; null for an ended session (the page itself shows that). */
export function problemNotice(problem: AccessProblem): Notice | null {
  if (problem === 'session_ended') return null
  if (Object.hasOwn(CONFLICT_NOTICES, problem)) return CONFLICT_NOTICES[problem as AccessConflictCode | 'conflict']
  return PROBLEMS[problem as Exclude<AccessProblem, AccessConflictCode | 'conflict' | 'session_ended'>]
}
