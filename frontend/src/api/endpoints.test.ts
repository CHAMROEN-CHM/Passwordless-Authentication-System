import { afterEach, beforeEach, describe, expect, it, vi, type Mock } from 'vitest'
import { ApiError } from './client.ts'
import { activateAccount, getMe, listDepartments, listMyPasskeys, redeemInvitation, removeMyPasskey, syncMyPasskeys } from './endpoints.ts'

const ACCESS_TOKEN = 'access-token-value'
let fetchMock: Mock<(input: URL, init: RequestInit) => Promise<Response>>

function respond(status: number, body: unknown) {
  fetchMock.mockResolvedValue(new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json' } }))
}

function sent() {
  const [url, init] = fetchMock.mock.calls.at(-1)!
  return { url: url.href, method: init.method, body: init.body, headers: init.headers as Headers }
}

const EMPLOYEE = {
  id: '6f1c2b0e-3a51-4c8e-9a43-1d7f0b9e2c11',
  first_name: 'Ada',
  last_name: 'Lovelace',
  email: 'ada@example.com',
  job_title: null,
  department_id: '0b6d5f7e-21f4-4d36-8a0e-1f2c3d4e5f60',
  status: 'active',
  created_at: '2026-11-24T10:00:00Z',
  activated_at: '2026-11-24T10:20:00Z',
  offboarded_at: null,
}
const COMPANY = { id: '9e8d7c6b-5a49-4382-a716-151413121110', name: 'Acme', slug: 'acme', status: 'active' }
const ME = { type: 'employee', employee: EMPLOYEE, company: COMPANY, roles: ['hr_manager'], permissions: ['self:read'], elevations: [] }
const ELEVATION = {
  access_request_id: '0f0e0d0c-0b0a-4908-8706-050403020100',
  role: 'it_admin',
  permissions: ['credential:read', 'credential:reset', 'employee:read', 'employee:suspend', 'role:read'], // Phase 7: what the grant gives
  expires_at: '2026-12-07T10:30:00Z',
  seconds_left: 1799,
}

beforeEach(() => {
  fetchMock = vi.fn()
  vi.stubGlobal('fetch', fetchMock)
})

afterEach(() => {
  vi.unstubAllGlobals()
})

describe('getMe', () => {
  it('calls GET /api/v1/me with the access token and returns the employee view', async () => {
    respond(200, ME)
    await expect(getMe(ACCESS_TOKEN)).resolves.toEqual(ME)
    expect(sent()).toMatchObject({ url: 'http://localhost:8010/api/v1/me', method: 'GET', body: undefined })
    expect(sent().headers.get('Authorization')).toBe(`Bearer ${ACCESS_TOKEN}`)
  })

  it('accepts the platform administrator view (no employee, no company)', async () => {
    const admin = { type: 'platform_admin', employee: null, company: null, roles: [], permissions: ['platform:manage'], elevations: [] }
    respond(200, admin)
    await expect(getMe(ACCESS_TOKEN)).resolves.toEqual(admin)
  })

  it('Phase 6: returns the running temporary roles', async () => {
    respond(200, { ...ME, permissions: ['self:read', 'employee:suspend'], elevations: [{ ...ELEVATION, extra: 'x' }] })
    const me = await getMe(ACCESS_TOKEN)
    expect(me.elevations).toEqual([ELEVATION])
  })

  it('Phase 7: a permission grant has no role and lists exactly what it gives', async () => {
    const grant = { ...ELEVATION, role: null, permissions: ['employee:create', 'employee:invite', 'employee:read'] }
    respond(200, { ...ME, elevations: [grant] })
    const me = await getMe(ACCESS_TOKEN)
    expect(me.elevations).toEqual([grant])
  })

  it('Phase 7: an elevation without `permissions` (an older backend) lists none', async () => {
    const { permissions: _ignored, ...older } = ELEVATION
    respond(200, { ...ME, elevations: [older] })
    const me = await getMe(ACCESS_TOKEN)
    expect(me.elevations).toEqual([{ ...ELEVATION, permissions: [] }])
  })

  it.each([
    ['a permission list that is not a list', { permissions: 'employee:read' }],
    ['a permission that is not text', { permissions: [1] }],
    ['a role that is not text', { role: 5 }],
  ])('Phase 7: rejects an elevation with %s', async (_label, change) => {
    respond(200, { ...ME, elevations: [{ ...ELEVATION, ...change }] })
    await expect(getMe(ACCESS_TOKEN)).rejects.toMatchObject({ kind: 'unexpected_response' })
  })

  it('Phase 6: an answer without `elevations` (an older backend) means none', async () => {
    const { elevations: _ignored, ...older } = ME
    respond(200, older)
    await expect(getMe(ACCESS_TOKEN)).resolves.toEqual(ME)
  })

  it('drops fields the portal does not know', async () => {
    respond(200, { ...ME, extra: 'x', employee: { ...EMPLOYEE, keycloak_user_id: 'x' } })
    const me = await getMe(ACCESS_TOKEN)
    expect(me).toEqual(ME)
    expect(Object.keys(me.employee!)).not.toContain('keycloak_user_id')
  })

  it.each([
    ['an unknown type', { ...ME, type: 'robot' }],
    ['an employee view without an employee', { ...ME, employee: null }],
    ['an admin view with an employee', { ...ME, type: 'platform_admin' }],
    ['roles that are not strings', { ...ME, roles: [1] }],
    ['elevations that are not a list', { ...ME, elevations: 'it_admin' }],
    ['an elevation without its request id', { ...ME, elevations: [{ ...ELEVATION, access_request_id: undefined }] }],
    ['an elevation whose seconds are not a whole number', { ...ME, elevations: [{ ...ELEVATION, seconds_left: 1.5 }] }],
    ['a missing email', { ...ME, employee: { ...EMPLOYEE, email: undefined } }],
    ['not an object', ['x']],
  ])('rejects %s', async (_label, body) => {
    respond(200, body)
    await expect(getMe(ACCESS_TOKEN)).rejects.toMatchObject({ kind: 'unexpected_response' })
  })

  it('passes the 403 an invited, suspended or offboarded employee gets', async () => {
    respond(403, { detail: 'Access denied' })
    await expect(getMe(ACCESS_TOKEN)).rejects.toMatchObject({ kind: 'forbidden', status: 403 })
  })
})

describe('listDepartments', () => {
  it('calls GET /api/v1/departments and returns id + name only', async () => {
    respond(200, [{ id: 'd1', name: 'Finance', company_id: 'c' }])
    await expect(listDepartments(ACCESS_TOKEN)).resolves.toEqual([{ id: 'd1', name: 'Finance' }])
    expect(sent()).toMatchObject({ url: 'http://localhost:8010/api/v1/departments', method: 'GET' })
  })

  it('rejects a body that is not a list', async () => {
    respond(200, { id: 'd1', name: 'Finance' })
    await expect(listDepartments(ACCESS_TOKEN)).rejects.toBeInstanceOf(ApiError)
  })
})

describe('redeemInvitation', () => {
  it('POSTs exactly {"token": ...} to the public endpoint, with no Authorization header', async () => {
    respond(200, { next_step: 'check_email' })
    await expect(redeemInvitation('invitation-token-value')).resolves.toEqual({ next_step: 'check_email' })
    const request = sent()
    expect(request).toMatchObject({ url: 'http://localhost:8010/api/v1/invitations/redeem', method: 'POST' })
    expect(request.body).toBe('{"token":"invitation-token-value"}')
    expect(request.headers.has('Authorization')).toBe(false)
    expect(request.url).not.toContain('invitation-token-value')
  })

  it('accepts "sign_in"', async () => {
    respond(200, { next_step: 'sign_in' })
    await expect(redeemInvitation('t')).resolves.toEqual({ next_step: 'sign_in' })
  })

  it('rejects an unknown next step', async () => {
    respond(200, { next_step: 'go_anywhere' })
    await expect(redeemInvitation('t')).rejects.toMatchObject({ kind: 'unexpected_response' })
  })

  it.each([
    [410, 'gone'],
    [429, 'rate_limited'],
    [503, 'unavailable'],
    [413, 'payload_too_large'],
    [422, 'invalid_request'],
  ])('maps HTTP %i to %j', async (status, kind) => {
    respond(status, { detail: 'x' })
    await expect(redeemInvitation('t')).rejects.toMatchObject({ kind, status })
  })
})

describe('activateAccount', () => {
  it('POSTs /api/v1/activation with NO body and the access token', async () => {
    respond(200, { status: 'active' })
    await expect(activateAccount(ACCESS_TOKEN)).resolves.toEqual({ status: 'active' })
    const request = sent()
    expect(request).toMatchObject({ url: 'http://localhost:8010/api/v1/activation', method: 'POST', body: undefined })
    expect(request.headers.get('Authorization')).toBe(`Bearer ${ACCESS_TOKEN}`)
    expect(request.headers.has('Content-Type')).toBe(false)
  })

  it('never reports success for anything but {"status": "active"}', async () => {
    respond(200, { status: 'pending' })
    await expect(activateAccount(ACCESS_TOKEN)).rejects.toMatchObject({ kind: 'unexpected_response' })
  })

  it.each(['invitation_not_redeemed', 'activation_window_expired', 'sign_in_again', 'passkey_missing', 'account_needs_review'])(
    'passes the 409 code %j',
    async (code) => {
      respond(409, { detail: code })
      await expect(activateAccount(ACCESS_TOKEN)).rejects.toMatchObject({ kind: 'conflict', status: 409, code })
    },
  )

  it.each([
    [403, 'forbidden'],
    [401, 'unauthorized'],
    [503, 'unavailable'],
  ])('maps HTTP %i to %j', async (status, kind) => {
    respond(status, { detail: 'x' })
    await expect(activateAccount(ACCESS_TOKEN)).rejects.toMatchObject({ kind, status })
  })
})

// Step 3.7. Whose passkeys these are is decided by the backend from the token: no person id is ever sent.
const PASSKEY = { id: '0f1e2d3c-4b5a-4968-8776-655443322110', label: 'Work laptop', created_at: '2026-11-02T09:00:00Z' }

describe('listMyPasskeys', () => {
  it('GETs /api/v1/me/passkeys with the token only and keeps id, label and date', async () => {
    respond(200, [{ ...PASSKEY, credential_data: 'x', public_key: 'y' }])
    await expect(listMyPasskeys(ACCESS_TOKEN)).resolves.toEqual([PASSKEY])
    expect(sent()).toMatchObject({ url: 'http://localhost:8010/api/v1/me/passkeys', method: 'GET', body: undefined })
    expect(sent().headers.get('Authorization')).toBe(`Bearer ${ACCESS_TOKEN}`)
  })

  it.each([
    ['not a list', { passkeys: [] }],
    ['an entry without an id', [{ label: 'x', created_at: null }]],
    ['a label that is not text', [{ ...PASSKEY, label: 5 }]],
  ])('rejects a body that is %s', async (_label, body) => {
    respond(200, body)
    await expect(listMyPasskeys(ACCESS_TOKEN)).rejects.toMatchObject({ kind: 'unexpected_response' })
  })
})

describe('syncMyPasskeys', () => {
  it('POSTs /api/v1/me/passkeys/sync with NO body and returns the list and the counts', async () => {
    respond(200, { passkeys: [PASSKEY, { ...PASSKEY, id: '1a2b3c4d-5e6f-4071-8293-a4b5c6d7e8f9', label: null, created_at: null }], added: 1, removed: 0 })
    const result = await syncMyPasskeys(ACCESS_TOKEN)
    expect(result.passkeys).toHaveLength(2)
    expect(result.passkeys[1]).toEqual({ id: '1a2b3c4d-5e6f-4071-8293-a4b5c6d7e8f9', label: null, created_at: null })
    expect(result).toMatchObject({ added: 1, removed: 0 })
    const request = sent()
    expect(request).toMatchObject({ url: 'http://localhost:8010/api/v1/me/passkeys/sync', method: 'POST', body: undefined })
    expect(request.headers.get('Authorization')).toBe(`Bearer ${ACCESS_TOKEN}`)
    expect(request.headers.has('Content-Type')).toBe(false)
  })

  it.each([
    ['a negative count', { passkeys: [], added: -1, removed: 0 }],
    ['a count that is not a whole number', { passkeys: [], added: 0.5, removed: 0 }],
    ['a missing count', { passkeys: [], added: 0 }],
    ['passkeys that are not a list', { passkeys: {}, added: 0, removed: 0 }],
  ])('rejects %s', async (_label, body) => {
    respond(200, body)
    await expect(syncMyPasskeys(ACCESS_TOKEN)).rejects.toMatchObject({ kind: 'unexpected_response' })
  })
})

describe('removeMyPasskey', () => {
  it('DELETEs /api/v1/me/passkeys/{id} (lower-cased) with no body', async () => {
    fetchMock.mockResolvedValue(new Response(null, { status: 204 }))
    await expect(removeMyPasskey(ACCESS_TOKEN, PASSKEY.id.toUpperCase())).resolves.toBeUndefined()
    expect(sent()).toMatchObject({ url: `http://localhost:8010/api/v1/me/passkeys/${PASSKEY.id}`, method: 'DELETE', body: undefined })
    expect(sent().headers.get('Authorization')).toBe(`Bearer ${ACCESS_TOKEN}`)
  })

  it.each([
    '',
    '../employees',
    `${PASSKEY.id}/x`,
    `${PASSKEY.id}?x=1`,
    `${PASSKEY.id}#x`,
    'not-a-uuid',
    `${PASSKEY.id}0`,
    ' 0f1e2d3c-4b5a-4968-8776-655443322110',
  ])('sends nothing for the id %j', async (id) => {
    await expect(removeMyPasskey(ACCESS_TOKEN, id)).rejects.toThrow(/credential id/)
    expect(fetchMock).not.toHaveBeenCalled()
  })

  it.each([
    [404, 'not_found'],
    [409, 'conflict'],
    [401, 'unauthorized'],
    [503, 'unavailable'],
  ])('passes HTTP %i on as %j', async (status, kind) => {
    respond(status, { detail: 'x' })
    await expect(removeMyPasskey(ACCESS_TOKEN, PASSKEY.id)).rejects.toMatchObject({ kind, status })
  })
})
