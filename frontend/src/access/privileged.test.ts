// Phase 6: the privileged-access data module on its own. The session and the endpoints are fakes, so every answer can
// be driven exactly. The token value is fake.
import { beforeEach, describe, expect, it, vi } from 'vitest'
import { ApiError, type ApiErrorKind } from '../api/client.ts'
import { SessionEnded } from '../auth/session.ts'

const TOKEN = `fake-access-token-${'0'.repeat(16)}`
const SELF_ID = '00000000-0000-4000-8000-0000000000a1'
const REQUEST_ID = '00000000-0000-4000-8000-0000000000f1'
const EMPLOYEE = {
  id: SELF_ID,
  first_name: 'Dana',
  last_name: 'Admin',
  email: 'dana@example.test',
  job_title: null,
  department_id: null,
  status: 'active',
  created_at: '2026-12-01T10:00:00Z',
  activated_at: '2026-12-01T10:10:00Z',
  offboarded_at: null,
}
const COMPANY = { id: '00000000-0000-4000-8000-0000000000c1', name: 'Example', slug: 'example', status: 'active' }

const mocks = vi.hoisted(() => ({
  withAccessToken: vi.fn(),
  refreshAccount: vi.fn(),
  getMe: vi.fn(),
  requestPrivilegedAccess: vi.fn(),
  listMyPrivilegedAccessRequests: vi.fn(),
  cancelMyPrivilegedAccessRequest: vi.fn(),
  listOpenPrivilegedAccessRequests: vi.fn(),
  decidePrivilegedAccessRequest: vi.fn(),
  listPrivilegedActivity: vi.fn(),
}))

vi.mock('../auth/session.ts', async (original) => ({
  ...(await original<typeof import('../auth/session.ts')>()),
  withAccessToken: mocks.withAccessToken,
  refreshAccount: mocks.refreshAccount,
}))
vi.mock('../api/endpoints.ts', () => ({
  getMe: mocks.getMe,
  requestPrivilegedAccess: mocks.requestPrivilegedAccess,
  listMyPrivilegedAccessRequests: mocks.listMyPrivilegedAccessRequests,
  cancelMyPrivilegedAccessRequest: mocks.cancelMyPrivilegedAccessRequest,
  listOpenPrivilegedAccessRequests: mocks.listOpenPrivilegedAccessRequests,
  decidePrivilegedAccessRequest: mocks.decidePrivilegedAccessRequest,
  listPrivilegedActivity: mocks.listPrivilegedActivity,
}))

const access = await import('./privileged.ts')

function me(permissions: string[]) {
  return { type: 'employee', employee: EMPLOYEE, company: COMPANY, roles: [], permissions, elevations: [] }
}

beforeEach(() => {
  vi.resetAllMocks()
  mocks.withAccessToken.mockImplementation((call: (token: string) => Promise<unknown>) => call(TOKEN))
  mocks.refreshAccount.mockResolvedValue(undefined)
})

describe('loadAccessRights', () => {
  it('a company administrator may decide and read the activity; everyone may ask', async () => {
    mocks.getMe.mockResolvedValue(me(['self:read', 'privileged:request', 'privileged:approve', 'audit:read_privileged']))
    await expect(access.loadAccessRights()).resolves.toEqual({
      ok: true,
      value: { selfId: SELF_ID, canRequest: true, canDecide: true, canReadActivity: true },
    })
  })

  it('an employee (even one with a temporary role) may only ask', async () => {
    mocks.getMe.mockResolvedValue(me(['self:read', 'privileged:request', 'employee:create']))
    await expect(access.loadAccessRights()).resolves.toEqual({
      ok: true,
      value: { selfId: SELF_ID, canRequest: true, canDecide: false, canReadActivity: false },
    })
  })

  it('a platform administrator gets no rights here', async () => {
    mocks.getMe.mockResolvedValue({ type: 'platform_admin', employee: null, company: null, roles: [], permissions: ['privileged:approve'], elevations: [] })
    await expect(access.loadAccessRights()).resolves.toEqual({
      ok: true,
      value: { selfId: null, canRequest: false, canDecide: false, canReadActivity: false },
    })
  })
})

describe('problems: a fixed name, never a server text', () => {
  it.each([
    [new ApiError('step_up_required', 401), 'step_up'],
    [new ApiError('unauthorized', 401), 'session_ended'],
    [new SessionEnded(), 'session_ended'],
    [new ApiError('forbidden', 403), 'forbidden'],
    [new ApiError('not_found', 404), 'not_found'],
    [new ApiError('invalid_request', 422), 'invalid'],
    [new ApiError('conflict', 409, 'access_request_open'), 'access_request_open'],
    [new ApiError('conflict', 409, 'access_already_covered'), 'access_already_covered'],
    [new ApiError('conflict', 409, 'access_decision_refused'), 'access_decision_refused'],
    [new ApiError('conflict', 409, 'SERVER-TEXT'), 'conflict'],
    [new ApiError('conflict', 409), 'conflict'],
    [new ApiError('unavailable' as ApiErrorKind, 503), 'unavailable'],
    [new ApiError('network' as ApiErrorKind), 'unavailable'],
    [new Error('anything else'), 'failed'],
  ])('%o -> %s', async (error, problem) => {
    mocks.decidePrivilegedAccessRequest.mockRejectedValue(error)
    await expect(access.decide(REQUEST_ID, 'approve')).resolves.toEqual({ ok: false, problem })
  })
})

describe('the calls', () => {
  it('asks for access with exactly the form values', async () => {
    const input = { role: 'it_admin', duration_minutes: 60, reason: 'Laptop rebuild INC-7' } as const
    mocks.requestPrivilegedAccess.mockResolvedValue({ id: REQUEST_ID })
    await expect(access.askForAccess(input)).resolves.toEqual({ ok: true, value: { id: REQUEST_ID } })
    expect(mocks.requestPrivilegedAccess).toHaveBeenCalledWith(TOKEN, input)
  })

  it('React asking twice for your requests sends ONE request', async () => {
    mocks.listMyPrivilegedAccessRequests.mockResolvedValue([])
    const [a, b] = await Promise.all([access.loadMyRequests(), access.loadMyRequests()])
    expect(a).toEqual({ ok: true, value: [] })
    expect(b).toBe(a)
    expect(mocks.listMyPrivilegedAccessRequests).toHaveBeenCalledTimes(1)
  })

  it('ending your own request asks /me again afterwards (the navigation catches up)', async () => {
    mocks.cancelMyPrivilegedAccessRequest.mockResolvedValue({ id: REQUEST_ID, status: 'revoked' })
    await access.endMyRequest(REQUEST_ID)
    expect(mocks.cancelMyPrivilegedAccessRequest).toHaveBeenCalledWith(TOKEN, REQUEST_ID)
    expect(mocks.refreshAccount).toHaveBeenCalledTimes(1)
  })

  it('...but not when the session has ended', async () => {
    mocks.withAccessToken.mockRejectedValue(new SessionEnded())
    await expect(access.endMyRequest(REQUEST_ID)).resolves.toEqual({ ok: false, problem: 'session_ended' })
    expect(mocks.refreshAccount).not.toHaveBeenCalled()
  })

  it.each(['approve', 'reject', 'revoke'] as const)('%s goes to the backend with only the request id', async (decision) => {
    mocks.decidePrivilegedAccessRequest.mockResolvedValue({ id: REQUEST_ID })
    await access.decide(REQUEST_ID, decision)
    expect(mocks.decidePrivilegedAccessRequest).toHaveBeenCalledWith(TOKEN, REQUEST_ID, decision)
  })
})
