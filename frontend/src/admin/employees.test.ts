// Phase 5: the admin console's data module on its own. The session and the endpoints are fakes, so every answer can be
// driven exactly. The page with this module is tested in src/pages/AdminPage.test.tsx. The token value is fake.
import { beforeEach, describe, expect, it, vi } from 'vitest'
import { ApiError, type ApiErrorKind } from '../api/client.ts'
import { SessionEnded } from '../auth/session.ts'

const TOKEN = `fake-access-token-${'0'.repeat(16)}`
const ADMIN_ID = '00000000-0000-4000-8000-0000000000a1'
const ALICE_ID = '00000000-0000-4000-8000-0000000000b1'
const EMPLOYEE = {
  id: ADMIN_ID,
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
const ADMIN_PERMISSIONS = ['self:read', 'employee:read', 'employee:create', 'employee:invite', 'role:read', 'role:assign']

const mocks = vi.hoisted(() => ({
  withAccessToken: vi.fn(),
  getMe: vi.fn(),
  listEmployees: vi.fn(),
  createEmployee: vi.fn(),
  listInvitations: vi.fn(),
  sendInvitation: vi.fn(),
  revokeInvitation: vi.fn(),
  getEmployeeRoles: vi.fn(),
  grantHrAccess: vi.fn(),
  revokeHrAccess: vi.fn(),
}))

vi.mock('../auth/session.ts', async (original) => ({
  ...(await original<typeof import('../auth/session.ts')>()),
  withAccessToken: mocks.withAccessToken,
}))
vi.mock('../api/endpoints.ts', () => ({
  getMe: mocks.getMe,
  listEmployees: mocks.listEmployees,
  createEmployee: mocks.createEmployee,
  listInvitations: mocks.listInvitations,
  sendInvitation: mocks.sendInvitation,
  revokeInvitation: mocks.revokeInvitation,
  getEmployeeRoles: mocks.getEmployeeRoles,
  grantHrAccess: mocks.grantHrAccess,
  revokeHrAccess: mocks.revokeHrAccess,
}))

const admin = await import('./employees.ts')

function me(roles: string[], permissions: string[]) {
  return { type: 'employee', employee: EMPLOYEE, company: COMPANY, roles, permissions }
}

const ACCESS = {
  selfId: ADMIN_ID,
  canRead: true,
  canCreate: true,
  canInvite: true,
  canReadRoles: true,
  canAssignRoles: true,
}

beforeEach(() => {
  vi.resetAllMocks()
  mocks.withAccessToken.mockImplementation((call: (token: string) => Promise<unknown>) => call(TOKEN))
})

describe('loadAccess', () => {
  it('turns the backend permissions of a company admin into every console right, and remembers who they are', async () => {
    mocks.getMe.mockResolvedValue(me(['employee', 'company_admin'], ADMIN_PERMISSIONS))
    await expect(admin.loadAccess()).resolves.toEqual({ ok: true, value: ACCESS })
    expect(mocks.getMe).toHaveBeenCalledWith(TOKEN)
  })

  it('an HR manager may add and invite but not assign HR access', async () => {
    mocks.getMe.mockResolvedValue(me(['employee', 'hr_manager'], ADMIN_PERMISSIONS.filter((p) => p !== 'role:assign')))
    await expect(admin.loadAccess()).resolves.toEqual({ ok: true, value: { ...ACCESS, canAssignRoles: false } })
  })

  it('an IT admin may only read', async () => {
    mocks.getMe.mockResolvedValue(me(['employee', 'it_admin'], ['self:read', 'employee:read', 'role:read', 'credential:reset']))
    await expect(admin.loadAccess()).resolves.toEqual({
      ok: true,
      value: { ...ACCESS, canCreate: false, canInvite: false, canAssignRoles: false },
    })
  })

  it('decides from the permissions only - a role name alone gives nothing', async () => {
    mocks.getMe.mockResolvedValue(me(['employee', 'company_admin'], ['self:read']))
    const outcome = await admin.loadAccess()
    expect(outcome).toEqual({
      ok: true,
      value: { selfId: ADMIN_ID, canRead: false, canCreate: false, canInvite: false, canReadRoles: false, canAssignRoles: false },
    })
  })

  it('a platform administrator gets no console rights', async () => {
    mocks.getMe.mockResolvedValue({ type: 'platform_admin', employee: null, company: null, roles: [], permissions: ['employee:read'] })
    await expect(admin.loadAccess()).resolves.toMatchObject({ ok: true, value: { selfId: null, canRead: false } })
  })
})

// ---------------------------------------------------------------- Phase 7 (Stage 7.6): a permission-aware console

/** A running temporary grant as the session holds it (from /me): a whole role, or (role null) specific permissions. */
function grant(permissions: string[], role: string | null = null) {
  return { role, permissions, expiresAt: '2026-12-08T12:00:00Z', secondsLeft: 1500 }
}

const HR_ROLE_PERMISSIONS = ['department:manage', 'employee:create', 'employee:invite', 'employee:offboard', 'employee:reactivate', 'employee:read', 'employee:suspend', 'employee:update', 'role:read']
const IT_ROLE_PERMISSIONS = ['credential:read', 'credential:reset', 'employee:read', 'employee:suspend', 'role:read']
/** Every permission a temporary grant can hold that opens NOTHING in the console on its own. */
const NO_CONSOLE_FUNCTION = ['employee:update', 'employee:suspend', 'employee:reactivate', 'employee:offboard', 'employee:invite', 'role:read', 'department:manage', 'credential:read', 'credential:reset']

describe('Stage 7.6: which console rights a permission list gives', () => {
  it('each console right comes from exactly its own permission', () => {
    expect(admin.consoleRights(['employee:read'])).toEqual({ canRead: true, canCreate: false, canInvite: false, canReadRoles: false, canAssignRoles: false })
    expect(admin.consoleRights(['employee:create'])).toEqual({ canRead: false, canCreate: true, canInvite: false, canReadRoles: false, canAssignRoles: false })
    expect(admin.consoleRights(['employee:invite'])).toEqual({ canRead: false, canCreate: false, canInvite: true, canReadRoles: false, canAssignRoles: false })
    expect(admin.consoleRights(['role:read'])).toEqual({ canRead: false, canCreate: false, canInvite: false, canReadRoles: true, canAssignRoles: false })
    expect(admin.consoleRights(['role:assign'])).toEqual({ canRead: false, canCreate: false, canInvite: false, canReadRoles: false, canAssignRoles: true })
  })

  it.each(['employee:update', 'employee:suspend', 'employee:reactivate', 'employee:offboard', 'department:manage', 'credential:read', 'credential:reset', 'employee:read_directory'])(
    '%s gives no console right at all (the console has no screen for it)',
    (permission) => {
      expect(Object.values(admin.consoleRights([permission]))).not.toContain(true)
    },
  )

  it('the console opens with employee:read or employee:create - and with nothing else on its own', () => {
    expect(admin.CONSOLE_PERMISSIONS).toEqual(['employee:read', 'employee:create'])
    expect(admin.opensConsole(['employee:read'])).toBe(true)
    expect(admin.opensConsole(['employee:create'])).toBe(true)
    for (const permission of [...NO_CONSOLE_FUNCTION, 'role:assign', 'employee:read_directory', 'self:read', 'privileged:request']) {
      expect(admin.opensConsole([permission])).toBe(false)
    }
    expect(admin.opensConsole([])).toBe(false)
    expect(admin.opensConsole(['not:a-permission'])).toBe(false)
  })

  it('the link rule and the page rule agree for every single permission and for the real grants', () => {
    const lists = [[], ...[...NO_CONSOLE_FUNCTION, 'employee:read', 'employee:create', 'role:assign'].map((p) => [p]), HR_ROLE_PERMISSIONS, IT_ROLE_PERMISSIONS, ['employee:create', 'employee:invite', 'employee:read']]
    for (const permissions of lists) {
      const rights = admin.consoleRights(permissions)
      expect(admin.opensConsole(permissions)).toBe(rights.canRead || rights.canCreate)
    }
  })

  it('loadAccess counts a running permission grant exactly as /me lists it: create only gives the add form only', async () => {
    mocks.getMe.mockResolvedValue(me(['employee'], ['self:read', 'employee:read_directory', 'employee:create']))
    await expect(admin.loadAccess()).resolves.toEqual({
      ok: true,
      value: { selfId: ADMIN_ID, canRead: false, canCreate: true, canInvite: false, canReadRoles: false, canAssignRoles: false },
    })
  })

  it("loadAccess with Alice's grant (create + invite + the companion read): list, add and invite - no HR access", async () => {
    mocks.getMe.mockResolvedValue(me(['employee'], ['self:read', 'employee:create', 'employee:invite', 'employee:read']))
    await expect(admin.loadAccess()).resolves.toEqual({
      ok: true,
      value: { selfId: ADMIN_ID, canRead: true, canCreate: true, canInvite: true, canReadRoles: false, canAssignRoles: false },
    })
  })
})

describe('Stage 7.6: when the navigation shows the console link', () => {
  it.each([['company_admin'], ['hr_manager'], ['it_admin']])('a standing %s: yes (Phase 5, unchanged)', (role) => {
    expect(admin.showsConsoleLink({ roles: ['employee', role], temporaryRoles: [] })).toBe(true)
  })

  it.each([[['employee']], [['employee', 'hr_app_user']], [[]]])('standing roles %j and no grant: no', (roles) => {
    expect(admin.showsConsoleLink({ roles, temporaryRoles: [] })).toBe(false)
  })

  it('a temporary HR manager or IT admin role (Phase 6): yes, through the permissions /me lists for it', () => {
    expect(admin.showsConsoleLink({ roles: ['employee'], temporaryRoles: [grant(HR_ROLE_PERMISSIONS, 'hr_manager')] })).toBe(true)
    expect(admin.showsConsoleLink({ roles: ['employee'], temporaryRoles: [grant(IT_ROLE_PERMISSIONS, 'it_admin')] })).toBe(true)
  })

  it.each([
    [['employee:read']],
    [['employee:create']],
    [['employee:create', 'employee:invite', 'employee:read']],
    [['employee:read', 'employee:update']],
    [['employee:offboard', 'employee:read']],
    [['credential:read', 'employee:read']],
  ])('a permission grant of %j: yes', (permissions) => {
    expect(admin.showsConsoleLink({ roles: ['employee'], temporaryRoles: [grant(permissions)] })).toBe(true)
  })

  it.each([[['role:read']], [['credential:reset']], [['credential:read']], [['department:manage']], [['credential:read', 'credential:reset', 'role:read']]])(
    'a permission grant of %j: no - the console has no function for it',
    (permissions) => {
      expect(admin.showsConsoleLink({ roles: ['employee'], temporaryRoles: [grant(permissions)] })).toBe(false)
    },
  )

  it('having a grant is not enough: an empty or unknown permission list gives no link, whatever role name it carries', () => {
    expect(admin.showsConsoleLink({ roles: ['employee'], temporaryRoles: [grant([])] })).toBe(false)
    expect(admin.showsConsoleLink({ roles: ['employee'], temporaryRoles: [grant([], 'hr_manager')] })).toBe(false)
    expect(admin.showsConsoleLink({ roles: ['employee'], temporaryRoles: [grant(['employee:everything'])] })).toBe(false)
  })

  it('once /me no longer lists the grant (it ran out or was revoked), the link goes', () => {
    const before = { roles: ['employee'], temporaryRoles: [grant(['employee:create'])] }
    const after = { roles: ['employee'], temporaryRoles: [] }
    expect(admin.showsConsoleLink(before)).toBe(true)
    expect(admin.showsConsoleLink(after)).toBe(false)
  })
})

describe('loadDetails', () => {
  it('loads invitations and roles, and reports HR access', async () => {
    mocks.listInvitations.mockResolvedValue([])
    mocks.getEmployeeRoles.mockResolvedValue({ employee_id: ALICE_ID, roles: ['hr_app_user'] })
    await expect(admin.loadDetails(ALICE_ID, ACCESS)).resolves.toEqual({ ok: true, value: { invitations: [], hrAccess: true } })
    expect(mocks.listInvitations).toHaveBeenCalledWith(TOKEN, ALICE_ID)
    expect(mocks.getEmployeeRoles).toHaveBeenCalledWith(TOKEN, ALICE_ID)
  })

  it('asks only for what the person may see', async () => {
    mocks.getEmployeeRoles.mockResolvedValue({ employee_id: ALICE_ID, roles: ['hr_manager'] })
    const outcome = await admin.loadDetails(ALICE_ID, { ...ACCESS, canInvite: false })
    expect(outcome).toEqual({ ok: true, value: { invitations: null, hrAccess: false } })
    expect(mocks.listInvitations).not.toHaveBeenCalled()

    vi.clearAllMocks()
    mocks.listInvitations.mockResolvedValue([])
    await expect(admin.loadDetails(ALICE_ID, { ...ACCESS, canReadRoles: false })).resolves.toEqual({
      ok: true,
      value: { invitations: [], hrAccess: null },
    })
    expect(mocks.getEmployeeRoles).not.toHaveBeenCalled()
  })
})

describe('HR access', () => {
  it('grant and revoke report whether the backend now records the role', async () => {
    mocks.grantHrAccess.mockResolvedValue({ employee_id: ALICE_ID, roles: ['hr_app_user'] })
    await expect(admin.giveHrAccess(ALICE_ID)).resolves.toEqual({ ok: true, value: true })
    expect(mocks.grantHrAccess).toHaveBeenCalledWith(TOKEN, ALICE_ID)

    mocks.revokeHrAccess.mockResolvedValue({ employee_id: ALICE_ID, roles: [] })
    await expect(admin.removeHrAccess(ALICE_ID)).resolves.toEqual({ ok: true, value: false })
    expect(mocks.revokeHrAccess).toHaveBeenCalledWith(TOKEN, ALICE_ID)
  })

  it.each([
    ['hr_app_not_set_up', 'hr_app_not_set_up'],
    ['hr_app_setup_unverified', 'hr_app_setup_unverified'],
    [null, 'conflict'],
    ['some_other_code', 'conflict'],
  ])('a 409 with code %s becomes %s', async (code, problem) => {
    mocks.grantHrAccess.mockRejectedValue(new ApiError('conflict', 409, code))
    await expect(admin.giveHrAccess(ALICE_ID)).resolves.toEqual({ ok: false, problem })
  })
})

describe('problems', () => {
  it.each<[ApiErrorKind, string]>([
    ['forbidden', 'forbidden'],
    ['not_found', 'not_found'],
    ['invalid_request', 'invalid'],
    ['unauthorized', 'session_ended'],
    ['network', 'unavailable'],
    ['timeout', 'unavailable'],
    ['unavailable', 'unavailable'],
    ['server_error', 'unavailable'],
    ['rate_limited', 'unavailable'],
    ['unexpected_response', 'failed'],
    ['gone', 'failed'],
  ])('an API error %s becomes %s', async (kind, problem) => {
    mocks.revokeHrAccess.mockRejectedValue(new ApiError(kind, 500))
    await expect(admin.removeHrAccess(ALICE_ID)).resolves.toEqual({ ok: false, problem })
  })

  it('an ended session and anything unexpected have their own problems', async () => {
    mocks.withAccessToken.mockRejectedValue(new SessionEnded())
    await expect(admin.loadEmployees()).resolves.toEqual({ ok: false, problem: 'session_ended' })
    mocks.withAccessToken.mockRejectedValue(new Error('only an AccessHub id (a UUID) may be put into an API path'))
    await expect(admin.invite('not-a-uuid')).resolves.toEqual({ ok: false, problem: 'failed' })
  })

  it('never passes the server\'s words on: only a fixed problem name', async () => {
    mocks.createEmployee.mockRejectedValue(new ApiError('conflict', 409, null))
    const outcome = await admin.addEmployee({ email: 'a@example.test', first_name: 'A', last_name: 'B' })
    expect(outcome).toEqual({ ok: false, problem: 'conflict' })
  })
})

describe('invitations and employees', () => {
  it('pass the ids and input straight to the endpoints through the session', async () => {
    mocks.listEmployees.mockResolvedValue([EMPLOYEE])
    await expect(admin.loadEmployees()).resolves.toEqual({ ok: true, value: [EMPLOYEE] })

    const input = { email: 'alice@example.test', first_name: 'Alice', last_name: 'Example' }
    mocks.createEmployee.mockResolvedValue({ ...EMPLOYEE, id: ALICE_ID })
    await admin.addEmployee(input)
    expect(mocks.createEmployee).toHaveBeenCalledWith(TOKEN, input)

    mocks.sendInvitation.mockResolvedValue({})
    await admin.invite(ALICE_ID)
    expect(mocks.sendInvitation).toHaveBeenCalledWith(TOKEN, ALICE_ID)

    mocks.revokeInvitation.mockResolvedValue({})
    await admin.cancelInvitation(ALICE_ID, ADMIN_ID)
    expect(mocks.revokeInvitation).toHaveBeenCalledWith(TOKEN, ALICE_ID, ADMIN_ID)
    expect(mocks.withAccessToken).toHaveBeenCalledTimes(4)
  })
})
