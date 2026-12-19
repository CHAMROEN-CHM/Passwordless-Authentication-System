// Phase 5: the admin console page (/admin) and its navigation link. The session state and the data module
// (src/admin/employees.ts) are fakes, so every screen can be driven exactly; the data module itself is tested in
// src/admin/employees.test.ts and the endpoints in src/api/adminEndpoints.test.ts. No real token or person is used.
import { act, cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/react'
import { beforeEach, describe, expect, it, vi } from 'vitest'
import type { AdminOutcome, ConsoleAccess, EmployeeDetails } from '../admin/employees.ts'
import type { EmployeeOut, InvitationOut } from '../api/types.ts'
import type { SessionState } from '../auth/session.ts'

const ADMIN_ID = '00000000-0000-4000-8000-0000000000a1'
const ALICE_ID = '00000000-0000-4000-8000-0000000000b1'
const BOB_ID = '00000000-0000-4000-8000-0000000000b2'

const ADMIN: EmployeeOut = {
  id: ADMIN_ID,
  first_name: 'Dana',
  last_name: 'Admin',
  email: 'dana@example.test',
  job_title: 'Company administrator',
  department_id: null,
  status: 'active',
  created_at: '2026-12-01T09:00:00Z',
  activated_at: '2026-12-01T09:30:00Z',
  offboarded_at: null,
}
const ALICE: EmployeeOut = { ...ADMIN, id: ALICE_ID, first_name: 'Alice', last_name: 'Example', email: 'alice@example.test', job_title: null }
const BOB: EmployeeOut = { ...ADMIN, id: BOB_ID, first_name: 'Bob', last_name: 'Invited', email: 'bob@example.test', status: 'invited', activated_at: null }
const PENDING: InvitationOut = {
  id: '00000000-0000-4000-8000-0000000000d1',
  employee_id: BOB_ID,
  purpose: 'onboarding',
  status: 'pending',
  sent_to_email: 'bob@example.test',
  created_at: '2026-12-06T10:00:00Z',
  expires_at: '2026-12-09T10:00:00Z',
  redeemed_at: null,
  completed_at: null,
  closed_at: null,
}

const COMPANY_ADMIN: ConsoleAccess = {
  selfId: ADMIN_ID,
  canRead: true,
  canCreate: true,
  canInvite: true,
  canReadRoles: true,
  canAssignRoles: true,
}
const HR_MANAGER: ConsoleAccess = { ...COMPANY_ADMIN, canAssignRoles: false }

const ok = <T,>(value: T): AdminOutcome<T> => ({ ok: true, value })

const session = vi.hoisted(() => {
  const listeners = new Set<() => void>()
  return {
    state: { status: 'signed_out' } as SessionState,
    listeners,
    set(next: SessionState) {
      this.state = next
      for (const listener of [...listeners]) listener()
    },
  }
})

const data = vi.hoisted(() => ({
  loadAccess: vi.fn(),
  loadEmployees: vi.fn(),
  addEmployee: vi.fn(),
  loadDetails: vi.fn(),
  invite: vi.fn(),
  cancelInvitation: vi.fn(),
  giveHrAccess: vi.fn(),
  removeHrAccess: vi.fn(),
}))

vi.mock('../auth/session.ts', async (original) => ({
  ...(await original<typeof import('../auth/session.ts')>()),
  sessionState: () => session.state,
  subscribeToSession: (listener: () => void) => {
    session.listeners.add(listener)
    return () => session.listeners.delete(listener)
  },
}))
vi.mock('../admin/employees.ts', async (original) => ({
  ...(await original<typeof import('../admin/employees.ts')>()),
  ...data,
}))

const { AdminPage } = await import('./AdminPage.tsx')
const { Layout } = await import('../components/Layout.tsx')

function signedIn(roles: string[] = ['employee', 'company_admin']): SessionState {
  return {
    status: 'signed_in',
    account: {
      firstName: 'Dana',
      lastName: 'Admin',
      email: 'dana@example.test',
      jobTitle: null,
      status: 'active',
      activatedAt: null,
      companyName: 'Example',
      roles,
      temporaryRoles: [],
    },
  }
}

/** Stage 7.6: an ordinary employee with running temporary grants, as the session holds them (from /me). */
function withGrants(permissionLists: string[][], roles: string[] = ['employee']): SessionState {
  const state = signedIn(roles)
  if (state.status !== 'signed_in') return state
  const temporaryRoles = permissionLists.map((permissions) => ({ role: null, permissions, expiresAt: '2026-12-08T12:00:00Z', secondsLeft: 1500 }))
  return { status: 'signed_in', account: { ...state.account, temporaryRoles } }
}

function details(value: Partial<EmployeeDetails> = {}): AdminOutcome<EmployeeDetails> {
  return ok({ invitations: [], hrAccess: false, ...value })
}

async function openConsole(access: ConsoleAccess = COMPANY_ADMIN, employees: EmployeeOut[] = [ADMIN, ALICE, BOB]) {
  data.loadAccess.mockResolvedValue(ok(access))
  data.loadEmployees.mockResolvedValue(ok(employees))
  session.state = signedIn()
  render(<AdminPage />)
  return screen.findByRole('list', { name: 'Employees' })
}

async function select(name: RegExp) {
  const list = await screen.findByRole('list', { name: 'Employees' })
  fireEvent.click(within(list).getByRole('button', { name }))
  await waitFor(() => expect(screen.queryByText('Loading details…')).not.toBeInTheDocument())
}

function hrSection() {
  return screen.getByRole('region', { name: 'HR application access' })
}

beforeEach(() => {
  vi.resetAllMocks()
  session.state = { status: 'signed_out' }
  session.listeners.clear()
  data.loadDetails.mockResolvedValue(details())
})

describe('who sees the console', () => {
  it('without a session: only a sign-in prompt, and nothing is asked of the API', () => {
    render(<AdminPage />)
    expect(screen.getByRole('heading', { name: 'Sign in to the admin console' })).toBeInTheDocument()
    expect(screen.getByRole('button', { name: /sign in/i })).toBeInTheDocument()
    expect(data.loadAccess).not.toHaveBeenCalled()
    expect(data.loadEmployees).not.toHaveBeenCalled()
  })

  it('an employee without employee:read is told access is denied, and no employee list is requested', async () => {
    data.loadAccess.mockResolvedValue(
      ok({ selfId: ALICE_ID, canRead: false, canCreate: false, canInvite: false, canReadRoles: false, canAssignRoles: false }),
    )
    session.state = signedIn(['employee'])
    render(<AdminPage />)
    expect(await screen.findByText('Access denied')).toBeInTheDocument()
    expect(data.loadEmployees).not.toHaveBeenCalled()
  })

  it('when the session ends, the console is replaced by a sign-in prompt', async () => {
    await openConsole()
    act(() => session.set({ status: 'expired' }))
    expect(screen.getByRole('heading', { name: 'Your session has ended' })).toBeInTheDocument()
    expect(screen.queryByRole('list', { name: 'Employees' })).not.toBeInTheDocument()
  })

  it('other account states point to the account page', () => {
    session.state = { status: 'access_denied' }
    render(<AdminPage />)
    expect(screen.getByRole('link', { name: 'Go to your account' })).toHaveAttribute('href', '/account')
  })

  it('a failed /me shows a fixed message', async () => {
    data.loadAccess.mockResolvedValue({ ok: false, problem: 'unavailable' })
    session.state = signedIn()
    render(<AdminPage />)
    expect(await screen.findByText("AccessHub can't be reached right now")).toBeInTheDocument()
  })
})

describe('the employee list', () => {
  it('shows every employee with their status', async () => {
    const list = await openConsole()
    expect(within(list).getAllByRole('button')).toHaveLength(3)
    expect(within(list).getByRole('button', { name: /Alice Example/ })).toHaveTextContent('Active')
    expect(within(list).getByRole('button', { name: /Bob Invited/ })).toHaveTextContent('Invited')
  })

  it('offers "Try again" when the list cannot be loaded', async () => {
    data.loadAccess.mockResolvedValue(ok(COMPANY_ADMIN))
    data.loadEmployees.mockResolvedValueOnce({ ok: false, problem: 'unavailable' }).mockResolvedValueOnce(ok([ALICE]))
    session.state = signedIn()
    render(<AdminPage />)
    fireEvent.click(await screen.findByRole('button', { name: 'Try again' }))
    expect(await screen.findByRole('list', { name: 'Employees' })).toBeInTheDocument()
  })

  it('adds an employee with trimmed values and selects them', async () => {
    const carol: EmployeeOut = { ...BOB, id: '00000000-0000-4000-8000-0000000000b3', first_name: 'Carol', last_name: 'New', email: 'carol@example.test' }
    data.addEmployee.mockResolvedValue(ok(carol))
    await openConsole()
    fireEvent.click(screen.getByRole('button', { name: 'Add an employee' }))
    const form = screen.getByRole('form', { name: 'Add an employee' })
    fireEvent.change(within(form).getByLabelText('First name'), { target: { value: ' Carol ' } })
    fireEvent.change(within(form).getByLabelText('Last name'), { target: { value: 'New' } })
    fireEvent.change(within(form).getByLabelText('Work e-mail address'), { target: { value: 'carol@example.test' } })
    fireEvent.click(within(form).getByRole('button', { name: 'Add employee' }))

    expect(await screen.findByText('Carol New was added')).toBeInTheDocument()
    expect(data.addEmployee).toHaveBeenCalledWith({ first_name: 'Carol', last_name: 'New', email: 'carol@example.test' })
    expect(within(screen.getByRole('list', { name: 'Employees' })).getByRole('button', { name: /Carol New/ })).toHaveAttribute('aria-current', 'true')
  })

  it('a duplicate e-mail gets a fixed message', async () => {
    data.addEmployee.mockResolvedValue({ ok: false, problem: 'conflict' })
    await openConsole()
    fireEvent.click(screen.getByRole('button', { name: 'Add an employee' }))
    const form = screen.getByRole('form', { name: 'Add an employee' })
    fireEvent.change(within(form).getByLabelText('First name'), { target: { value: 'Alice' } })
    fireEvent.change(within(form).getByLabelText('Last name'), { target: { value: 'Again' } })
    fireEvent.change(within(form).getByLabelText('Work e-mail address'), { target: { value: 'alice@example.test' } })
    fireEvent.click(within(form).getByRole('button', { name: 'Add employee' }))
    expect(await screen.findByText('This e-mail address is already in use')).toBeInTheDocument()
  })

  it('an IT admin (no employee:create) gets no "Add an employee" button', async () => {
    await openConsole({ ...COMPANY_ADMIN, canCreate: false, canInvite: false, canAssignRoles: false })
    expect(screen.queryByRole('button', { name: 'Add an employee' })).not.toBeInTheDocument()
  })
})

describe('invitations', () => {
  it('an invited employee without an invitation can be sent one', async () => {
    data.invite.mockResolvedValue(ok(PENDING))
    await openConsole()
    await select(/Bob Invited/)
    expect(screen.getByText('No invitation has been sent yet.')).toBeInTheDocument()

    data.loadDetails.mockResolvedValue(details({ invitations: [PENDING] }))
    fireEvent.click(screen.getByRole('button', { name: 'Send invitation' }))
    expect(await screen.findByText('Invitation sent')).toBeInTheDocument()
    expect(data.invite).toHaveBeenCalledWith(BOB_ID)
    expect(await screen.findByRole('button', { name: 'Revoke invitation' })).toBeInTheDocument()
    expect(screen.getByRole('button', { name: 'Send a new invitation' })).toBeInTheDocument()
  })

  it('an open invitation can be revoked', async () => {
    data.loadDetails.mockResolvedValue(details({ invitations: [PENDING] }))
    data.cancelInvitation.mockResolvedValue(ok({ ...PENDING, status: 'revoked' }))
    await openConsole()
    await select(/Bob Invited/)
    fireEvent.click(screen.getByRole('button', { name: 'Revoke invitation' }))
    expect(await screen.findByText('Invitation revoked')).toBeInTheDocument()
    expect(data.cancelInvitation).toHaveBeenCalledWith(BOB_ID, PENDING.id)
  })

  it('an active employee cannot be sent an invitation', async () => {
    data.loadDetails.mockResolvedValue(details({ invitations: [{ ...PENDING, employee_id: ALICE_ID, status: 'completed' }] }))
    await openConsole()
    await select(/Alice Example/)
    expect(screen.getByText('Completed - the account is set up')).toBeInTheDocument()
    expect(screen.queryByRole('button', { name: /invitation/i })).not.toBeInTheDocument()
  })
})

describe('HR application access', () => {
  it('a company admin gives an active employee HR access', async () => {
    data.giveHrAccess.mockResolvedValue(ok(true))
    await openConsole()
    await select(/Alice Example/)
    expect(within(hrSection()).getByText('No access')).toBeInTheDocument()

    fireEvent.click(within(hrSection()).getByRole('button', { name: 'Give HR access' }))
    expect(await screen.findByText('HR access given')).toBeInTheDocument()
    expect(data.giveHrAccess).toHaveBeenCalledWith(ALICE_ID)
    expect(within(hrSection()).getByText('Access on')).toBeInTheDocument()
  })

  it('removing it needs a confirmation that explains every session ends', async () => {
    data.loadDetails.mockResolvedValue(details({ hrAccess: true }))
    data.removeHrAccess.mockResolvedValue(ok(false))
    await openConsole()
    await select(/Alice Example/)

    fireEvent.click(within(hrSection()).getByRole('button', { name: 'Remove HR access…' }))
    const confirm = screen.getByRole('group', { name: 'Remove HR access?' })
    expect(confirm).toHaveTextContent(/ends all of their sign-in sessions/)
    expect(data.removeHrAccess).not.toHaveBeenCalled()

    fireEvent.click(within(confirm).getByRole('button', { name: 'Remove HR access' }))
    expect(await screen.findByText('HR access removed')).toBeInTheDocument()
    expect(data.removeHrAccess).toHaveBeenCalledWith(ALICE_ID)
    expect(within(hrSection()).getByText('No access')).toBeInTheDocument()
    expect(screen.queryByRole('group', { name: 'Remove HR access?' })).not.toBeInTheDocument()
  })

  it('while a change runs, choosing another employee or refreshing does nothing: the answer lands on the right person', async () => {
    // Independent review (2026-12-07): the answer to Alice's grant must never patch Bob's details.
    let answer: (outcome: AdminOutcome<boolean>) => void = () => {}
    data.giveHrAccess.mockReturnValue(new Promise((resolve) => (answer = resolve)))
    const list = await openConsole()
    await select(/Alice Example/)
    expect(data.loadDetails).toHaveBeenCalledTimes(1)
    const listCalls = data.loadEmployees.mock.calls.length

    fireEvent.click(within(hrSection()).getByRole('button', { name: 'Give HR access' }))
    const bob = within(list).getByRole('button', { name: /Bob Invited/ })
    expect(bob).toHaveAttribute('aria-disabled', 'true')
    fireEvent.click(bob)
    fireEvent.click(screen.getByRole('button', { name: 'Refresh' }))
    expect(within(list).getByRole('button', { name: /Alice Example/ })).toHaveAttribute('aria-current', 'true')
    expect(bob).not.toHaveAttribute('aria-current')
    expect(data.loadDetails).toHaveBeenCalledTimes(1) // Bob's details were never asked for
    expect(data.loadEmployees).toHaveBeenCalledTimes(listCalls)

    await act(async () => answer(ok(true)))
    expect(await screen.findByText('HR access given')).toBeInTheDocument()
    expect(screen.getByText('Alice Example can now sign in to the HR application.')).toBeInTheDocument()
    expect(within(hrSection()).getByText('Access on')).toBeInTheDocument()
    expect(bob).not.toHaveAttribute('aria-disabled')

    await select(/Bob Invited/) // once the change is done, choosing works again
    expect(bob).toHaveAttribute('aria-current', 'true')
    expect(data.loadDetails).toHaveBeenLastCalledWith(BOB_ID, COMPANY_ADMIN)
  })

  it('cancelling the confirmation changes nothing', async () => {
    data.loadDetails.mockResolvedValue(details({ hrAccess: true }))
    await openConsole()
    await select(/Alice Example/)
    fireEvent.click(within(hrSection()).getByRole('button', { name: 'Remove HR access…' }))
    fireEvent.click(within(screen.getByRole('group', { name: 'Remove HR access?' })).getByRole('button', { name: 'Cancel' }))
    expect(data.removeHrAccess).not.toHaveBeenCalled()
    expect(within(hrSection()).getByText('Access on')).toBeInTheDocument()
  })

  it('an employee who is not active cannot be given access (rule R5), and the page says why', async () => {
    await openConsole()
    await select(/Bob Invited/)
    expect(within(hrSection()).getByRole('button', { name: 'Give HR access' })).toBeDisabled()
    expect(hrSection()).toHaveTextContent('Only active employees can get HR access.')
  })

  it('nobody changes their own access (rule R1)', async () => {
    await openConsole()
    await select(/Dana Admin/)
    expect(within(hrSection()).queryByRole('button')).not.toBeInTheDocument()
    expect(hrSection()).toHaveTextContent("You can't change your own access.")
  })

  it('an HR manager sees HR access but cannot change it (decision D2)', async () => {
    data.loadDetails.mockResolvedValue(details({ hrAccess: true }))
    await openConsole(HR_MANAGER)
    await select(/Alice Example/)
    expect(within(hrSection()).getByText('Access on')).toBeInTheDocument()
    expect(within(hrSection()).queryByRole('button')).not.toBeInTheDocument()
    expect(hrSection()).toHaveTextContent('Only a company administrator can change HR access.')
  })

  it('without role:read the HR section is not shown at all', async () => {
    data.loadDetails.mockResolvedValue(details({ hrAccess: null }))
    await openConsole({ ...HR_MANAGER, canReadRoles: false })
    await select(/Alice Example/)
    expect(screen.queryByRole('region', { name: 'HR application access' })).not.toBeInTheDocument()
  })

  it.each([
    ['hr_app_not_set_up', 'The HR application is not set up here'],
    ['hr_app_setup_unverified', 'HR access was not changed'],
    ['conflict', 'Only active employees can get HR access'],
    ['forbidden', "You can't do this"],
    ['unavailable', "AccessHub can't be reached right now"],
  ] as const)('a refused grant (%s) shows a fixed message and the backend\'s state', async (problem, title) => {
    data.giveHrAccess.mockResolvedValue({ ok: false, problem })
    await openConsole()
    await select(/Alice Example/)
    fireEvent.click(within(hrSection()).getByRole('button', { name: 'Give HR access' }))
    expect(await screen.findByText(title)).toBeInTheDocument()
    await waitFor(() => expect(screen.queryByText('Loading details…')).not.toBeInTheDocument())
    expect(within(hrSection()).getByText('No access')).toBeInTheDocument()
    // Reloaded from the backend after a refusal it explained; a temporary failure keeps the screen as it was.
    expect(data.loadDetails).toHaveBeenCalledTimes(problem === 'unavailable' ? 1 : 2)
  })

  it('an unknown employee (another company, or removed) reloads the list', async () => {
    data.giveHrAccess.mockResolvedValue({ ok: false, problem: 'not_found' })
    await openConsole()
    await select(/Alice Example/)
    data.loadEmployees.mockResolvedValue(ok([ADMIN, BOB]))
    fireEvent.click(within(hrSection()).getByRole('button', { name: 'Give HR access' }))
    expect(await screen.findByText('This employee was not found')).toBeInTheDocument()
    await waitFor(() => expect(screen.queryByRole('button', { name: /Alice Example/ })).not.toBeInTheDocument())
    expect(screen.getByText('Select an employee to see their details.')).toBeInTheDocument()
  })

  it('never renders an internal id', async () => {
    data.loadDetails.mockResolvedValue(details({ hrAccess: true, invitations: [PENDING] }))
    await openConsole()
    await select(/Bob Invited/)
    for (const id of [ADMIN_ID, ALICE_ID, BOB_ID, PENDING.id]) expect(document.body.innerHTML).not.toContain(id)
  })
})

// ------------------------------------------------------------------- Phase 7 (Stage 7.6): a permission-aware console

const NOTHING: ConsoleAccess = { selfId: ALICE_ID, canRead: false, canCreate: false, canInvite: false, canReadRoles: false, canAssignRoles: false }
/** A temporary grant of employee:create alone (no companion: creating needs no read). */
const CREATE_ONLY: ConsoleAccess = { ...NOTHING, canCreate: true }
/** employee:read alone, or with any of update / suspend / reactivate / offboard (their companion is employee:read). */
const READ_ONLY: ConsoleAccess = { ...NOTHING, canRead: true }
/** Alice's grant: employee:create + employee:invite + the companion employee:read. */
const ALICE_GRANT: ConsoleAccess = { ...NOTHING, canRead: true, canCreate: true, canInvite: true }
/** The console never offers these, for anyone: the API checks each of their permissions on its own. */
const LIFECYCLE = /edit|update|change details|suspend|reactivate|offboard/i

function cleanupScreen(): void {
  cleanup()
  session.listeners.clear()
}

function buttonNames(): string[] {
  return screen.queryAllByRole('button').map((button) => button.textContent ?? '')
}

async function openAs(access: ConsoleAccess, state: SessionState, employees: EmployeeOut[] = [ADMIN, ALICE, BOB]) {
  data.loadAccess.mockResolvedValue(ok(access))
  data.loadEmployees.mockResolvedValue(ok(employees))
  session.state = state
  render(<AdminPage />)
  expect(screen.getByText('Loading the admin console…')).toBeInTheDocument()
  await waitFor(() => expect(screen.queryByText('Loading the admin console…')).not.toBeInTheDocument())
  if (access.canRead) await screen.findByRole('list', { name: 'Employees' })
}

async function addCarol() {
  fireEvent.click(screen.getByRole('button', { name: 'Add an employee' }))
  const form = screen.getByRole('form', { name: 'Add an employee' })
  fireEvent.change(within(form).getByLabelText('First name'), { target: { value: 'Carol' } })
  fireEvent.change(within(form).getByLabelText('Last name'), { target: { value: 'New' } })
  fireEvent.change(within(form).getByLabelText('Work e-mail address'), { target: { value: 'carol@example.test' } })
  fireEvent.click(within(form).getByRole('button', { name: 'Add employee' }))
}

describe('Stage 7.6: employee:create alone', () => {
  it('opens the console with only the "Add an employee" form - no list, no details, nothing else', async () => {
    await openAs(CREATE_ONLY, withGrants([['employee:create']]))
    expect(screen.queryByText('Access denied')).not.toBeInTheDocument()
    expect(screen.getByRole('button', { name: 'Add an employee' })).toBeInTheDocument()
    expect(screen.getByText('Add new employees. Your access does not include the employee list.')).toBeInTheDocument()

    expect(screen.queryByRole('list', { name: 'Employees' })).not.toBeInTheDocument()
    expect(screen.queryByText('Select an employee to see their details.')).not.toBeInTheDocument()
    expect(data.loadEmployees).not.toHaveBeenCalled() // the list needs employee:read: it is not even asked for
    expect(data.loadDetails).not.toHaveBeenCalled()
    expect(buttonNames()).toEqual(['Refresh', 'Add an employee'])
  })

  it('adding works, and the answer neither selects anyone nor suggests sending an invitation', async () => {
    const carol: EmployeeOut = { ...BOB, id: '00000000-0000-4000-8000-0000000000b3', first_name: 'Carol', last_name: 'New', email: 'carol@example.test' }
    data.addEmployee.mockResolvedValue(ok(carol))
    await openAs(CREATE_ONLY, withGrants([['employee:create']]))
    await addCarol()

    expect(await screen.findByText('Carol New was added')).toBeInTheDocument()
    expect(screen.getByText('Their account is not active yet. They need an onboarding invitation from someone who may send one.')).toBeInTheDocument()
    expect(data.addEmployee).toHaveBeenCalledWith({ first_name: 'Carol', last_name: 'New', email: 'carol@example.test' })
    expect(screen.queryByRole('list', { name: 'Employees' })).not.toBeInTheDocument()
    expect(data.loadDetails).not.toHaveBeenCalled()
    expect(data.invite).not.toHaveBeenCalled()
    expect(buttonNames()).toEqual(['Refresh', 'Add an employee'])
  })

  it('a refusal from the backend is shown as one - the page never assumes the action worked', async () => {
    data.addEmployee.mockResolvedValue({ ok: false, problem: 'forbidden' })
    await openAs(CREATE_ONLY, withGrants([['employee:create']]))
    await addCarol()
    expect(await screen.findByText("You can't do this")).toBeInTheDocument()
    expect(screen.queryByText(/was added/)).not.toBeInTheDocument()
  })
})

describe('Stage 7.6: each part of the console needs its own permission', () => {
  it('employee:read controls listing and viewing: the list and the details, but no add form, invitations or HR access', async () => {
    data.loadDetails.mockResolvedValue(details({ invitations: null, hrAccess: null }))
    await openAs(READ_ONLY, withGrants([['employee:read', 'employee:suspend']]))
    const list = await screen.findByRole('list', { name: 'Employees' })
    expect(within(list).getAllByRole('button')).toHaveLength(3)
    expect(screen.queryByRole('button', { name: 'Add an employee' })).not.toBeInTheDocument()

    await select(/Bob Invited/)
    expect(data.loadDetails).toHaveBeenCalledWith(BOB_ID, READ_ONLY)
    expect(screen.getByRole('heading', { name: 'Bob Invited' })).toBeInTheDocument()
    expect(screen.queryByRole('region', { name: 'Onboarding invitation' })).not.toBeInTheDocument()
    expect(screen.queryByRole('region', { name: 'HR application access' })).not.toBeInTheDocument()
    expect(buttonNames().filter((name) => LIFECYCLE.test(name))).toEqual([])
  })

  it('employee:invite controls invitations: with it Bob can be invited, without it the section is never shown', async () => {
    data.loadDetails.mockResolvedValue(details({ invitations: [], hrAccess: null }))
    await openAs(ALICE_GRANT, withGrants([['employee:create', 'employee:invite', 'employee:read']]))
    await select(/Bob Invited/)
    expect(screen.getByRole('button', { name: 'Send invitation' })).toBeInTheDocument()
    expect(screen.queryByRole('region', { name: 'HR application access' })).not.toBeInTheDocument() // no role:read
    cleanupScreen()

    // Even details that DO contain invitations (an earlier answer) are not shown without employee:invite now.
    data.loadDetails.mockResolvedValue(details({ invitations: [PENDING], hrAccess: null }))
    await openAs({ ...ALICE_GRANT, canInvite: false }, withGrants([['employee:create', 'employee:read']]))
    await select(/Bob Invited/)
    expect(screen.queryByRole('region', { name: 'Onboarding invitation' })).not.toBeInTheDocument()
    expect(screen.queryByRole('button', { name: /invitation/i })).not.toBeInTheDocument()
  })

  it('employee:create controls creation: with employee:read alone there is no add form', async () => {
    await openAs(READ_ONLY, withGrants([['employee:read']]))
    expect(screen.queryByRole('button', { name: 'Add an employee' })).not.toBeInTheDocument()
    expect(screen.queryByRole('form', { name: 'Add an employee' })).not.toBeInTheDocument()
  })

  it.each([
    ['employee:update', ['employee:read', 'employee:update']],
    ['employee:suspend', ['employee:read', 'employee:suspend']],
    ['employee:reactivate', ['employee:reactivate', 'employee:read']],
    ['employee:offboard', ['employee:offboard', 'employee:read']],
  ])('a grant of %s offers no change/suspend/reactivate/offboard button - the console has none for anyone', async (_name, permissions) => {
    data.loadDetails.mockResolvedValue(details({ invitations: null, hrAccess: null }))
    await openAs(READ_ONLY, withGrants([permissions]))
    for (const person of [/Alice Example/, /Bob Invited/, /Dana Admin/]) {
      await select(person)
      expect(buttonNames().filter((name) => LIFECYCLE.test(name))).toEqual([])
    }
  })

  it('a company administrator still sees none of them either (Phase 5 unchanged)', async () => {
    await openConsole()
    await select(/Alice Example/)
    expect(buttonNames().filter((name) => LIFECYCLE.test(name))).toEqual([])
  })

  it('no permission that opens the console: access denied, and nothing is asked for', async () => {
    await openAs(NOTHING, withGrants([['role:read']]))
    expect(screen.getByText('Access denied')).toBeInTheDocument()
    expect(data.loadEmployees).not.toHaveBeenCalled()
    expect(screen.queryByRole('button', { name: 'Add an employee' })).not.toBeInTheDocument()
  })
})

describe('Stage 7.6: expiry and revocation reach a console that is already open', () => {
  it('a grant that ran out: when the session asks /me again, the console asks too and drops every action', async () => {
    data.loadDetails.mockResolvedValue(details({ invitations: [], hrAccess: null }))
    await openAs(ALICE_GRANT, withGrants([['employee:create', 'employee:invite', 'employee:read']]))
    await select(/Bob Invited/)
    expect(screen.getByRole('button', { name: 'Send invitation' })).toBeInTheDocument()
    expect(data.loadAccess).toHaveBeenCalledTimes(1)

    // The Layout's timer (or anything else) refreshed the account: /me no longer lists the grant.
    data.loadAccess.mockResolvedValue(ok(NOTHING))
    act(() => session.set(withGrants([])))

    expect(await screen.findByText('Access denied')).toBeInTheDocument()
    expect(data.loadAccess).toHaveBeenCalledTimes(2)
    expect(screen.queryByRole('button', { name: 'Send invitation' })).not.toBeInTheDocument()
    expect(screen.queryByRole('button', { name: 'Add an employee' })).not.toBeInTheDocument()
    expect(screen.queryByRole('list', { name: 'Employees' })).not.toBeInTheDocument()
    expect(data.invite).not.toHaveBeenCalled()
  })

  it('a grant that was revoked: the refusal makes the page ask /me again and hide what is gone', async () => {
    data.loadDetails.mockResolvedValue(details({ invitations: [], hrAccess: null }))
    data.invite.mockResolvedValue({ ok: false, problem: 'forbidden' })
    await openAs(ALICE_GRANT, withGrants([['employee:create', 'employee:invite', 'employee:read']]))
    await select(/Bob Invited/)

    data.loadAccess.mockResolvedValue(ok(NOTHING)) // the grant was revoked meanwhile (by the database's record)
    fireEvent.click(screen.getByRole('button', { name: 'Send invitation' }))

    expect(await screen.findByText('Access denied')).toBeInTheDocument()
    expect(data.invite).toHaveBeenCalledTimes(1) // the backend refused it; the page did not pretend otherwise
    expect(data.loadAccess).toHaveBeenCalledTimes(2)
    expect(screen.queryByRole('button', { name: 'Send invitation' })).not.toBeInTheDocument()
  })

  it('a narrower grant keeps exactly what is still allowed: losing employee:invite hides the invitation section at once', async () => {
    data.loadDetails.mockResolvedValue(details({ invitations: [], hrAccess: null }))
    await openAs(ALICE_GRANT, withGrants([['employee:create', 'employee:invite', 'employee:read']]))
    await select(/Bob Invited/)
    expect(screen.getByRole('region', { name: 'Onboarding invitation' })).toBeInTheDocument()

    data.loadAccess.mockResolvedValue(ok(READ_ONLY))
    data.loadDetails.mockClear()
    act(() => session.set(withGrants([['employee:read']])))

    await waitFor(() => expect(screen.queryByRole('region', { name: 'Onboarding invitation' })).not.toBeInTheDocument())
    expect(screen.queryByRole('button', { name: 'Add an employee' })).not.toBeInTheDocument()
    expect(screen.getByRole('list', { name: 'Employees' })).toBeInTheDocument() // still allowed: still shown
    await waitFor(() => expect(data.loadDetails).toHaveBeenCalledWith(BOB_ID, READ_ONLY)) // asked again, as allowed now
  })

  it('Refresh asks /me again too', async () => {
    await openConsole()
    expect(screen.getByRole('button', { name: 'Add an employee' })).toBeInTheDocument()
    data.loadAccess.mockResolvedValue(ok({ ...COMPANY_ADMIN, canCreate: false }))
    fireEvent.click(screen.getByRole('button', { name: 'Refresh' }))
    await waitFor(() => expect(screen.queryByRole('button', { name: 'Add an employee' })).not.toBeInTheDocument())
    expect(data.loadAccess).toHaveBeenCalledTimes(2)
  })

  it('a grant approved while the console is open: the next /me brings the list (what may be read is shown)', async () => {
    await openAs(CREATE_ONLY, withGrants([['employee:create']]))
    expect(data.loadEmployees).not.toHaveBeenCalled()
    data.loadAccess.mockResolvedValue(ok(ALICE_GRANT))
    act(() => session.set(withGrants([['employee:create'], ['employee:invite', 'employee:read']])))
    expect(await screen.findByRole('list', { name: 'Employees' })).toBeInTheDocument()
    expect(data.loadEmployees).toHaveBeenCalledTimes(1)
  })

  it('while re-checking, a temporary failure keeps the last answer; any other failure replaces the console', async () => {
    await openConsole()
    data.loadAccess.mockResolvedValue({ ok: false, problem: 'unavailable' })
    fireEvent.click(screen.getByRole('button', { name: 'Refresh' }))
    await waitFor(() => expect(data.loadAccess).toHaveBeenCalledTimes(2))
    await waitFor(() => expect(screen.getByRole('button', { name: 'Refresh' })).not.toHaveAttribute('aria-busy', 'true'))
    expect(screen.getByRole('list', { name: 'Employees' })).toBeInTheDocument()

    data.loadAccess.mockResolvedValue({ ok: false, problem: 'failed' })
    fireEvent.click(screen.getByRole('button', { name: 'Refresh' }))
    expect(await screen.findByText('Something went wrong')).toBeInTheDocument()
    expect(screen.queryByRole('list', { name: 'Employees' })).not.toBeInTheDocument()
  })

  it('the old answer to a slow re-check never replaces a newer one', async () => {
    await openAs(ALICE_GRANT, withGrants([['employee:create', 'employee:invite', 'employee:read']]))
    let slow: (outcome: AdminOutcome<ConsoleAccess>) => void = () => {}
    data.loadAccess.mockReturnValueOnce(new Promise((resolve) => (slow = resolve))).mockResolvedValueOnce(ok(NOTHING))
    act(() => session.set(withGrants([['employee:create', 'employee:invite', 'employee:read']])))
    act(() => session.set(withGrants([])))
    expect(await screen.findByText('Access denied')).toBeInTheDocument()
    await act(async () => slow(ok(ALICE_GRANT))) // the first, older question answers last: ignored
    expect(screen.getByText('Access denied')).toBeInTheDocument()
  })
})

describe('Stage 7.6: the navigation link follows the permissions of running grants', () => {
  it.each([
    [['employee:create']],
    [['employee:read']],
    [['employee:create', 'employee:invite', 'employee:read']],
    [['employee:offboard', 'employee:read']],
  ])('an ordinary employee with a grant of %j sees it', (permissions) => {
    session.state = withGrants([permissions])
    render(<Layout title="Test">content</Layout>)
    expect(screen.getByRole('link', { name: 'Admin console' })).toHaveAttribute('href', '/admin')
  })

  it.each([[['role:read']], [['credential:reset']], [['department:manage']], [[]]])(
    'a grant of %j opens no console function: no link (having a grant is not enough)',
    (permissions) => {
      session.state = withGrants([permissions])
      render(<Layout title="Test">content</Layout>)
      expect(screen.queryByRole('link', { name: 'Admin console' })).not.toBeInTheDocument()
      expect(screen.getByRole('link', { name: /Temporary/ })).toBeInTheDocument() // the grant itself is still shown
    },
  )

  it('when /me no longer lists the grant (it ran out or was revoked), the link goes at once', () => {
    session.state = withGrants([['employee:create']])
    render(<Layout title="Test">content</Layout>)
    expect(screen.getByRole('link', { name: 'Admin console' })).toBeInTheDocument()
    act(() => session.set(withGrants([])))
    expect(screen.queryByRole('link', { name: 'Admin console' })).not.toBeInTheDocument()
  })
})

describe('the navigation link', () => {
  it.each([['company_admin'], ['hr_manager'], ['it_admin']])('is shown to a signed-in %s', (role) => {
    session.state = signedIn(['employee', role])
    render(<Layout title="Test">content</Layout>)
    expect(screen.getByRole('link', { name: 'Admin console' })).toHaveAttribute('href', '/admin')
  })

  it.each([[['employee']], [['employee', 'hr_app_user']]])('is not shown for roles %j', (roles) => {
    session.state = signedIn(roles)
    render(<Layout title="Test">content</Layout>)
    expect(screen.queryByRole('link', { name: 'Admin console' })).not.toBeInTheDocument()
    expect(screen.getByRole('link', { name: 'Your account' })).toBeInTheDocument()
  })

  it('is not shown without a session', () => {
    render(<Layout title="Test">content</Layout>)
    expect(screen.queryByRole('link', { name: 'Admin console' })).not.toBeInTheDocument()
  })
})
