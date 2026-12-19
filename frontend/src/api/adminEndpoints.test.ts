// Phase 5: the admin console's endpoint functions (src/api/endpoints.ts, "admin console" section). fetch() is faked,
// so the exact method, path, headers and body are checked, and every answer shape is validated. Token values are fake.
import { afterEach, beforeEach, describe, expect, it, vi, type Mock } from 'vitest'
import { ApiError } from './client.ts'
import {
  createEmployee,
  getEmployeeRoles,
  grantHrAccess,
  listEmployees,
  listInvitations,
  revokeHrAccess,
  revokeInvitation,
  sendInvitation,
} from './endpoints.ts'

const TOKEN = `fake-access-token-${'0'.repeat(16)}`
const API = 'http://localhost:8010'
const ALICE_ID = '6f1c2b0e-3a51-4c8e-9a43-1d7f0b9e2c11'
const OTHER_ID = '0b6d5f7e-21f4-4d36-8a0e-1f2c3d4e5f60'
const INVITATION_ID = '9e8d7c6b-5a49-4382-a716-151413121110'

const ALICE = {
  id: ALICE_ID,
  first_name: 'Alice',
  last_name: 'Example',
  email: 'alice@example.test',
  job_title: 'Analyst',
  department_id: null,
  status: 'invited',
  created_at: '2026-12-01T10:00:00Z',
  activated_at: null,
  offboarded_at: null,
}
const INVITATION = {
  id: INVITATION_ID,
  employee_id: ALICE_ID,
  purpose: 'onboarding',
  status: 'pending',
  sent_to_email: 'alice@example.test',
  created_at: '2026-12-01T10:05:00Z',
  expires_at: '2026-12-04T10:05:00Z',
  redeemed_at: null,
  completed_at: null,
  closed_at: null,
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

describe('listEmployees', () => {
  it('GETs /api/v1/employees with the token and copies the known fields only', async () => {
    respond(200, [{ ...ALICE, keycloak_user_id: 'never-passed-on' }])
    const employees = await listEmployees(TOKEN)
    expect(employees).toEqual([ALICE])
    expect(Object.keys(employees[0]!)).not.toContain('keycloak_user_id')
    expect(sent()).toMatchObject({ url: `${API}/api/v1/employees`, method: 'GET', body: undefined })
    expect(sent().headers.get('Authorization')).toBe(`Bearer ${TOKEN}`)
  })

  it('rejects a body that is not a list of employees', async () => {
    respond(200, { employees: [] })
    expect((await failure(listEmployees(TOKEN))).kind).toBe('unexpected_response')
    respond(200, [{ ...ALICE, status: 7 }])
    expect((await failure(listEmployees(TOKEN))).kind).toBe('unexpected_response')
  })

  it('passes a 403 on as forbidden', async () => {
    respond(403, { detail: 'Access denied' })
    expect((await failure(listEmployees(TOKEN))).kind).toBe('forbidden')
  })
})

describe('createEmployee', () => {
  it('POSTs exactly the given fields; an empty job title is not sent', async () => {
    respond(201, ALICE)
    await expect(
      createEmployee(TOKEN, { email: 'alice@example.test', first_name: 'Alice', last_name: 'Example', job_title: '' }),
    ).resolves.toEqual(ALICE)
    expect(sent()).toMatchObject({ url: `${API}/api/v1/employees`, method: 'POST' })
    expect(JSON.parse(sent().body as string)).toEqual({ email: 'alice@example.test', first_name: 'Alice', last_name: 'Example' })
    expect(sent().headers.get('Content-Type')).toBe('application/json')
  })

  it('sends a job title when there is one', async () => {
    respond(201, ALICE)
    await createEmployee(TOKEN, { email: 'alice@example.test', first_name: 'Alice', last_name: 'Example', job_title: 'Analyst' })
    expect(JSON.parse(sent().body as string)).toMatchObject({ job_title: 'Analyst' })
  })

  it('passes a 409 (e-mail in use) on without the server text', async () => {
    respond(409, { detail: 'Email already in use' })
    const error = await failure(createEmployee(TOKEN, { email: 'a@example.test', first_name: 'A', last_name: 'B' }))
    expect(error.kind).toBe('conflict')
    expect(error.code).toBeNull() // free text is never kept
  })
})

describe('invitations', () => {
  it('lists an employee\'s invitations (GET, the id in the path)', async () => {
    respond(200, [INVITATION])
    await expect(listInvitations(TOKEN, ALICE_ID)).resolves.toEqual([INVITATION])
    expect(sent()).toMatchObject({ url: `${API}/api/v1/employees/${ALICE_ID}/invitations`, method: 'GET' })
  })

  it('sends an invitation with NO body (the address on record is used)', async () => {
    respond(201, INVITATION)
    await expect(sendInvitation(TOKEN, ALICE_ID)).resolves.toEqual(INVITATION)
    expect(sent()).toMatchObject({ url: `${API}/api/v1/employees/${ALICE_ID}/invitations`, method: 'POST', body: undefined })
  })

  it('revokes one invitation with DELETE', async () => {
    respond(200, { ...INVITATION, status: 'revoked' })
    await expect(revokeInvitation(TOKEN, ALICE_ID, INVITATION_ID)).resolves.toMatchObject({ status: 'revoked' })
    expect(sent()).toMatchObject({ url: `${API}/api/v1/employees/${ALICE_ID}/invitations/${INVITATION_ID}`, method: 'DELETE' })
  })

  it('never copies the token or its hash, even if a server sent them', async () => {
    respond(200, [{ ...INVITATION, token: 'never', token_hash: 'never' }])
    const [invitation] = await listInvitations(TOKEN, ALICE_ID)
    expect(Object.keys(invitation!)).not.toContain('token')
    expect(Object.keys(invitation!)).not.toContain('token_hash')
  })
})

describe('HR application access', () => {
  it('reads the roles of an employee', async () => {
    respond(200, { employee_id: ALICE_ID, roles: ['hr_app_user'] })
    await expect(getEmployeeRoles(TOKEN, ALICE_ID)).resolves.toEqual({ employee_id: ALICE_ID, roles: ['hr_app_user'] })
    expect(sent()).toMatchObject({ url: `${API}/api/v1/employees/${ALICE_ID}/roles`, method: 'GET' })
  })

  it('grants with PUT /roles/hr_app_user and no body', async () => {
    respond(200, { employee_id: ALICE_ID, roles: ['hr_app_user'] })
    await expect(grantHrAccess(TOKEN, ALICE_ID)).resolves.toEqual({ employee_id: ALICE_ID, roles: ['hr_app_user'] })
    expect(sent()).toMatchObject({ url: `${API}/api/v1/employees/${ALICE_ID}/roles/hr_app_user`, method: 'PUT', body: undefined })
    expect(sent().headers.get('Authorization')).toBe(`Bearer ${TOKEN}`)
  })

  it('revokes with DELETE /roles/hr_app_user', async () => {
    respond(200, { employee_id: ALICE_ID, roles: [] })
    await expect(revokeHrAccess(TOKEN, ALICE_ID)).resolves.toEqual({ employee_id: ALICE_ID, roles: [] })
    expect(sent()).toMatchObject({ url: `${API}/api/v1/employees/${ALICE_ID}/roles/hr_app_user`, method: 'DELETE' })
  })

  it.each(['hr_app_not_set_up', 'hr_app_setup_unverified'])('keeps the 409 code %s', async (code) => {
    respond(409, { detail: code })
    const error = await failure(grantHrAccess(TOKEN, ALICE_ID))
    expect(error).toMatchObject({ kind: 'conflict', code })
  })

  it('refuses an answer about a different employee', async () => {
    respond(200, { employee_id: OTHER_ID, roles: ['hr_app_user'] })
    expect((await failure(grantHrAccess(TOKEN, ALICE_ID))).kind).toBe('unexpected_response')
    respond(200, { employee_id: OTHER_ID, roles: [] })
    expect((await failure(getEmployeeRoles(TOKEN, ALICE_ID))).kind).toBe('unexpected_response')
  })

  it('accepts an upper-case id but always sends it lower-cased', async () => {
    respond(200, { employee_id: ALICE_ID, roles: [] })
    await revokeHrAccess(TOKEN, ALICE_ID.toUpperCase())
    expect(sent().url).toBe(`${API}/api/v1/employees/${ALICE_ID}/roles/hr_app_user`)
  })
})

describe('ids in paths', () => {
  it.each(['../me', `${ALICE_ID}/roles`, 'alice', '', `${ALICE_ID}?x=1`, `${ALICE_ID}#x`])(
    'refuses %j and sends nothing',
    async (id) => {
      await expect(grantHrAccess(TOKEN, id)).rejects.toThrow(/UUID/)
      await expect(revokeHrAccess(TOKEN, id)).rejects.toThrow(/UUID/)
      await expect(listInvitations(TOKEN, id)).rejects.toThrow(/UUID/)
      await expect(sendInvitation(TOKEN, id)).rejects.toThrow(/UUID/)
      await expect(revokeInvitation(TOKEN, ALICE_ID, id)).rejects.toThrow(/UUID/)
      expect(fetchMock).not.toHaveBeenCalled()
    },
  )
})
