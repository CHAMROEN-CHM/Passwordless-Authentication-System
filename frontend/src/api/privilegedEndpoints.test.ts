// Phase 6: the privileged-access endpoint functions (src/api/endpoints.ts, "privileged access" section). fetch() is
// faked, so the exact method, path, headers and body are checked, and every answer shape is validated. Token values are
// fake.
import { afterEach, beforeEach, describe, expect, it, vi, type Mock } from 'vitest'
import { ApiError } from './client.ts'
import {
  cancelMyPrivilegedAccessRequest,
  decidePrivilegedAccessRequest,
  listMyPrivilegedAccessRequests,
  listOpenPrivilegedAccessRequests,
  listPrivilegedActivity,
  requestPrivilegedAccess,
  type AccessDecision,
} from './endpoints.ts'

const TOKEN = `fake-access-token-${'0'.repeat(16)}`
const API = 'http://localhost:8010'
const REQUEST_ID = '0f0e0d0c-0b0a-4908-8706-050403020100'
const BOB_ID = '6f1c2b0e-3a51-4c8e-9a43-1d7f0b9e2c11'

const PENDING = {
  id: REQUEST_ID,
  employee_id: BOB_ID,
  requester_name: 'Bob Example',
  requester_email: 'bob@example.test',
  role: 'hr_manager',
  permissions: null, // Phase 7: a role request has no stored list ...
  granted_permissions: ['department:manage', 'employee:create', 'employee:invite', 'employee:offboard', 'employee:reactivate', 'employee:read', 'employee:suspend', 'employee:update', 'role:read'], // ... but always says what it gives
  duration_minutes: 30,
  reason: 'Payroll correction INC-42',
  status: 'pending',
  requested_at: '2026-12-07T10:00:00Z',
  pending_until: '2026-12-08T10:00:00Z',
  decided_by_name: null,
  decided_at: null,
  expires_at: null,
  seconds_left: null,
  closed_by_name: null,
  closed_at: null,
  close_reason: null,
}
const RUNNING = {
  ...PENDING,
  status: 'approved',
  decided_by_name: 'Dana Admin',
  decided_at: '2026-12-07T10:05:00Z',
  expires_at: '2026-12-07T10:35:00Z',
  seconds_left: 1799,
}
const EVENT = {
  id: '9e8d7c6b-5a49-4382-a716-151413121110',
  occurred_at: '2026-12-07T10:06:00Z',
  action: 'employee.created',
  outcome: 'success',
  reason: null,
  actor_type: 'employee',
  actor_id: BOB_ID,
  actor_name: 'Bob Example',
  target_type: 'employee',
  target_id: '0b6d5f7e-21f4-4d36-8a0e-1f2c3d4e5f60',
  access_request_id: REQUEST_ID,
  role: 'hr_manager',
  permission: 'employee:create', // Phase 7: the exact permission the grant gave
  under_temporary_role: true,
}

let fetchMock: Mock<(input: URL, init: RequestInit) => Promise<Response>>

function respond(status: number, body: unknown) {
  fetchMock.mockResolvedValue(new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json' } }))
}

function sent() {
  const [url, init] = fetchMock.mock.calls.at(-1)!
  return { url: url.href, method: init.method, body: init.body, headers: init.headers as Headers }
}

async function failure(promise: Promise<unknown>): Promise<ApiError> {
  try {
    await promise
  } catch (error) {
    if (error instanceof ApiError) return error
    throw error
  }
  throw new Error('expected the call to fail')
}

beforeEach(() => {
  fetchMock = vi.fn()
  vi.stubGlobal('fetch', fetchMock)
})

afterEach(() => {
  vi.unstubAllGlobals()
})

describe('your own requests', () => {
  it('asks for a role: POST with ONLY role, duration and reason - never an employee id', async () => {
    respond(201, PENDING)
    const input = { role: 'hr_manager', duration_minutes: 30, reason: 'Payroll correction INC-42', employee_id: BOB_ID } as never
    await expect(requestPrivilegedAccess(TOKEN, input)).resolves.toEqual(PENDING)
    expect(sent()).toMatchObject({ url: `${API}/api/v1/me/privileged-access-requests`, method: 'POST' })
    expect(JSON.parse(String(sent().body))).toEqual({ role: 'hr_manager', duration_minutes: 30, reason: 'Payroll correction INC-42' })
    expect(sent().headers.get('Authorization')).toBe(`Bearer ${TOKEN}`)
  })

  it('lists them (GET, no body) and drops fields the portal does not know', async () => {
    respond(200, [{ ...RUNNING, extra: 'x' }, PENDING])
    await expect(listMyPrivilegedAccessRequests(TOKEN)).resolves.toEqual([RUNNING, PENDING])
    expect(sent()).toMatchObject({ url: `${API}/api/v1/me/privileged-access-requests`, method: 'GET', body: undefined })
  })

  it('withdraws or ends one: POST .../{id}/cancel with no body', async () => {
    respond(200, { ...PENDING, status: 'cancelled', closed_at: '2026-12-07T10:01:00Z', closed_by_name: 'Bob Example', close_reason: 'requester' })
    const answer = await cancelMyPrivilegedAccessRequest(TOKEN, REQUEST_ID)
    expect(answer.status).toBe('cancelled')
    expect(sent()).toMatchObject({ url: `${API}/api/v1/me/privileged-access-requests/${REQUEST_ID}/cancel`, method: 'POST', body: undefined })
  })

  it('refuses an id that is not a UUID before sending anything', async () => {
    await expect(cancelMyPrivilegedAccessRequest(TOKEN, '../../admin')).rejects.toThrow()
    expect(fetchMock).not.toHaveBeenCalled()
  })
})

describe('deciding', () => {
  it('lists the open requests (the default: pending and running)', async () => {
    respond(200, [PENDING, RUNNING])
    await expect(listOpenPrivilegedAccessRequests(TOKEN)).resolves.toEqual([PENDING, RUNNING])
    expect(sent()).toMatchObject({ url: `${API}/api/v1/privileged-access-requests`, method: 'GET' })
  })

  it.each(['approve', 'reject', 'revoke'] as const)('%s: POST .../{id}/%s with no body', async (decision) => {
    respond(200, RUNNING)
    await decidePrivilegedAccessRequest(TOKEN, REQUEST_ID, decision)
    expect(sent()).toMatchObject({ url: `${API}/api/v1/privileged-access-requests/${REQUEST_ID}/${decision}`, method: 'POST', body: undefined })
  })

  it('never sends an unknown decision', async () => {
    await expect(decidePrivilegedAccessRequest(TOKEN, REQUEST_ID, 'delete' as AccessDecision)).rejects.toThrow()
    expect(fetchMock).not.toHaveBeenCalled()
  })

  it('passes a step-up challenge on as step_up_required', async () => {
    fetchMock.mockResolvedValue(
      new Response(JSON.stringify({ detail: 'x' }), {
        status: 401,
        headers: {
          'Content-Type': 'application/json',
          'WWW-Authenticate': 'Bearer error="insufficient_user_authentication", error_description="A recent sign-in is required", max_age="300"',
        },
      }),
    )
    expect((await failure(decidePrivilegedAccessRequest(TOKEN, REQUEST_ID, 'approve'))).kind).toBe('step_up_required')
  })

  it('keeps the 409 code (it chooses a fixed message)', async () => {
    respond(409, { detail: 'access_request_not_pending' })
    const error = await failure(decidePrivilegedAccessRequest(TOKEN, REQUEST_ID, 'reject'))
    expect([error.kind, error.code]).toEqual(['conflict', 'access_request_not_pending'])
  })
})

describe('privileged activity (E6)', () => {
  it('lists it (GET) with the request each action is attributed to', async () => {
    respond(200, [EVENT, { ...EVENT, access_request_id: null, role: null, under_temporary_role: false }])
    const events = await listPrivilegedActivity(TOKEN)
    expect(events[0]).toEqual(EVENT)
    expect(events[1].under_temporary_role).toBe(false)
    expect(sent()).toMatchObject({ url: `${API}/api/v1/audit-events/privileged`, method: 'GET' })
  })
})

describe('answers the portal does not understand', () => {
  it.each([
    ['a request list that is not a list', () => listMyPrivilegedAccessRequests(TOKEN), { ...PENDING }],
    ['a duration that is not a whole number', () => listOpenPrivilegedAccessRequests(TOKEN), [{ ...PENDING, duration_minutes: '30' }]],
    ['seconds left that are not a whole number', () => listOpenPrivilegedAccessRequests(TOKEN), [{ ...RUNNING, seconds_left: 1.5 }]],
    ['a missing requester name', () => listOpenPrivilegedAccessRequests(TOKEN), [{ ...PENDING, requester_name: undefined }]],
    ['an activity flag that is not a boolean', () => listPrivilegedActivity(TOKEN), [{ ...EVENT, under_temporary_role: 'yes' }]],
    ['an activity list that is not a list', () => listPrivilegedActivity(TOKEN), { items: [] }],
  ])('rejects %s', async (_label, call, body) => {
    respond(200, body)
    expect((await failure(call())).kind).toBe('unexpected_response')
  })
})

describe('Phase 7: specific permissions', () => {
  const ALICE_FINAL = ['employee:create', 'employee:invite', 'employee:read']
  const PERMISSION_REQUEST = { ...PENDING, role: null, permissions: ALICE_FINAL, granted_permissions: ALICE_FINAL }

  it('asks for permissions: POST with ONLY the permissions, duration and reason - never a role or an employee id too', async () => {
    respond(201, PERMISSION_REQUEST)
    const input = {
      permissions: ['employee:create', 'employee:invite'],
      role: 'hr_manager',
      duration_minutes: 60,
      reason: 'Onboarding two new hires, ticket HR-118',
      employee_id: BOB_ID,
    } as never
    await expect(requestPrivilegedAccess(TOKEN, input)).resolves.toEqual(PERMISSION_REQUEST)
    expect(JSON.parse(String(sent().body))).toEqual({
      permissions: ['employee:create', 'employee:invite'],
      duration_minutes: 60,
      reason: 'Onboarding two new hires, ticket HR-118',
    })
  })

  it('keeps the stored list exactly as the backend sent it (never recomputed)', async () => {
    respond(200, [PERMISSION_REQUEST])
    const [request] = await listOpenPrivilegedAccessRequests(TOKEN)
    expect([request.role, request.permissions, request.granted_permissions]).toEqual([null, ALICE_FINAL, ALICE_FINAL])
  })

  it('an answer from an older backend (role requests only) has no list: none is shown', async () => {
    const { permissions: _p, granted_permissions: _g, ...older } = PENDING
    respond(200, [older])
    const [request] = await listMyPrivilegedAccessRequests(TOKEN)
    expect([request.permissions, request.granted_permissions]).toEqual([null, []])
  })

  it('an action under a permission grant keeps its exact permission', async () => {
    respond(200, [{ ...EVENT, role: null, permission: 'employee:invite' }])
    const [event] = await listPrivilegedActivity(TOKEN)
    expect([event.role, event.permission]).toEqual([null, 'employee:invite'])
  })

  it.each([
    ['a permission list that is not a list', () => listMyPrivilegedAccessRequests(TOKEN), [{ ...PERMISSION_REQUEST, permissions: 'employee:read' }]],
    ['a granted list with a non-text item', () => listOpenPrivilegedAccessRequests(TOKEN), [{ ...PERMISSION_REQUEST, granted_permissions: [1] }]],
    ['a granted list that is null', () => listOpenPrivilegedAccessRequests(TOKEN), [{ ...PERMISSION_REQUEST, granted_permissions: null }]],
    ['a role that is not text', () => listOpenPrivilegedAccessRequests(TOKEN), [{ ...PERMISSION_REQUEST, role: 7 }]],
    ['an activity permission that is not text', () => listPrivilegedActivity(TOKEN), [{ ...EVENT, permission: ['employee:read'] }]],
  ])('rejects %s', async (_label, call, body) => {
    respond(200, body)
    expect((await failure(call())).kind).toBe('unexpected_response')
  })
})
