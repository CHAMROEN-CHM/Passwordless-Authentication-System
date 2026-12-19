// Phase 6: the portal's temporary-access screens - the account page card, the admin console panel and the header
// badge. The session state and the data module (src/access/privileged.ts) are fakes, so every screen can be driven
// exactly; the module is tested in src/access/privileged.test.ts and the endpoints in src/api/privilegedEndpoints.test.ts.
// The backend decides everything; these tests check that the portal shows its answers and sends only what it should.
import { act, fireEvent, render, screen, waitFor, within } from '@testing-library/react'
import { beforeEach, describe, expect, it, vi } from 'vitest'
import type { AccessOutcome, AccessRights } from '../access/privileged.ts'
import type { AccessRequestOut, PrivilegedActivityOut } from '../api/types.ts'
import type { Account, SessionState } from '../auth/session.ts'

const SELF_ID = '00000000-0000-4000-8000-0000000000a1'
const BOB_ID = '00000000-0000-4000-8000-0000000000b1'
const CAROL_ID = '00000000-0000-4000-8000-0000000000b2'
const PENDING_ID = 'abcdef01-0000-4000-8000-0000000000f1'
const RUNNING_ID = '12345678-0000-4000-8000-0000000000f2'

const PENDING: AccessRequestOut = {
  id: PENDING_ID,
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
const RUNNING: AccessRequestOut = {
  ...PENDING,
  id: RUNNING_ID,
  employee_id: CAROL_ID,
  requester_name: 'Carol Example',
  requester_email: 'carol@example.test',
  role: 'it_admin',
  granted_permissions: ['credential:read', 'credential:reset', 'employee:read', 'employee:suspend', 'role:read'],
  status: 'approved',
  decided_by_name: 'Dana Admin',
  decided_at: '2026-12-07T10:05:00Z',
  expires_at: '2026-12-07T10:35:00Z',
  seconds_left: 1500,
}
const ACTIVITY: PrivilegedActivityOut[] = [
  {
    id: '00000000-0000-4000-8000-0000000000e1',
    occurred_at: '2026-12-07T10:10:00Z',
    action: 'employee.suspended',
    outcome: 'success',
    reason: null,
    actor_type: 'employee',
    actor_id: CAROL_ID,
    actor_name: 'Carol Example',
    target_type: 'employee',
    target_id: BOB_ID,
    access_request_id: RUNNING_ID,
    role: 'it_admin',
    permission: 'employee:suspend', // Phase 7: the exact permission the grant gave
    under_temporary_role: true,
  },
  {
    id: '00000000-0000-4000-8000-0000000000e2',
    occurred_at: '2026-12-07T10:00:00Z',
    action: 'privileged_access.requested',
    outcome: 'success',
    reason: null,
    actor_type: 'employee',
    actor_id: BOB_ID,
    actor_name: 'Bob Example',
    target_type: 'privileged_access_request',
    target_id: PENDING_ID,
    access_request_id: PENDING_ID,
    role: 'hr_manager',
    permission: null,
    under_temporary_role: false,
  },
]

const ADMIN_RIGHTS: AccessRights = { selfId: SELF_ID, canRequest: true, canDecide: true, canReadActivity: true }
const ok = <T,>(value: T): AccessOutcome<T> => ({ ok: true, value })
const problem = <T,>(name: string): AccessOutcome<T> => ({ ok: false, problem: name }) as AccessOutcome<T>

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
  loadAccessRights: vi.fn(),
  askForAccess: vi.fn(),
  loadMyRequests: vi.fn(),
  endMyRequest: vi.fn(),
  refreshMyAccess: vi.fn(),
  loadOpenRequests: vi.fn(),
  decide: vi.fn(),
  loadActivity: vi.fn(),
}))
const signIn = vi.hoisted(() => vi.fn())
const refreshAccount = vi.hoisted(() => vi.fn())

vi.mock('../auth/session.ts', async (original) => ({
  ...(await original<typeof import('../auth/session.ts')>()),
  sessionState: () => session.state,
  subscribeToSession: (listener: () => void) => {
    session.listeners.add(listener)
    return () => session.listeners.delete(listener)
  },
  signIn,
  refreshAccount,
}))
vi.mock('../access/privileged.ts', () => data)

const { TemporaryAccessCard } = await import('./TemporaryAccessCard.tsx')
const { PrivilegedAccessPanel } = await import('./PrivilegedAccessPanel.tsx')
const { Layout } = await import('../components/Layout.tsx')

function account(roles: string[] = [], temporaryRoles: Account['temporaryRoles'] = []): Account {
  return {
    firstName: 'Bob',
    lastName: 'Example',
    email: 'bob@example.test',
    jobTitle: null,
    status: 'active',
    activatedAt: null,
    companyName: 'Example',
    roles,
    temporaryRoles,
  }
}

beforeEach(() => {
  vi.resetAllMocks()
  session.state = { status: 'signed_out' }
  session.listeners.clear()
  data.refreshMyAccess.mockResolvedValue(undefined)
})

async function click(name: string | RegExp) {
  await act(async () => {
    fireEvent.click(screen.getByRole('button', { name }))
  })
}

/** The account page's card asks nothing until it is opened. */
async function openCard(person: Account = account()) {
  render(<TemporaryAccessCard account={person} />)
  await click('Manage temporary access')
}

// ------------------------------------------------------------------------------------------ the account page

describe('the account page: asking for a temporary role', () => {
  it('asks the API nothing until the person opens it', async () => {
    data.loadMyRequests.mockResolvedValue(ok([]))
    render(<TemporaryAccessCard account={account()} />)
    expect(screen.getByRole('button', { name: 'Manage temporary access' })).toBeInTheDocument()
    expect(data.loadMyRequests).not.toHaveBeenCalled()

    await click('Manage temporary access')

    expect(await screen.findByRole('form', { name: 'Ask for temporary access' })).toBeInTheDocument()
    expect(data.loadMyRequests).toHaveBeenCalledTimes(1)
  })

  it('a running role (from /me) shows without asking the API anything', () => {
    render(<TemporaryAccessCard account={account([], [{ role: 'hr_manager', permissions: ['department:manage', 'employee:create', 'employee:invite', 'employee:offboard', 'employee:reactivate', 'employee:read', 'employee:suspend', 'employee:update', 'role:read'], expiresAt: '2026-12-07T10:35:00Z', secondsLeft: 5 }])} />)
    expect(screen.getByRole('list', { name: 'Running now' })).toHaveTextContent('You are an HR manager until')
    expect(screen.getByRole('list', { name: 'Running now' })).toHaveTextContent('less than a minute left')
    expect(data.loadMyRequests).not.toHaveBeenCalled()
    expect(data.refreshMyAccess).not.toHaveBeenCalled()
  })

  it('opening it also asks /me again (an approval may have happened meanwhile)', async () => {
    data.loadMyRequests.mockResolvedValue(ok([]))
    await openCard()
    expect(data.refreshMyAccess).toHaveBeenCalledTimes(1)
  })

  it('offers only HR manager and IT administrator, only the five durations, and needs a reason', async () => {
    data.loadMyRequests.mockResolvedValue(ok([]))
    await openCard()
    const form = await screen.findByRole('form', { name: 'Ask for temporary access' })

    const roles = within(form).getByLabelText('Role')
    expect(within(roles).getAllByRole('option').map((o) => o.getAttribute('value'))).toEqual(['hr_manager', 'it_admin'])
    expect(within(roles).queryByRole('option', { name: /company administrator/i })).toBeNull() // decision Q2: never temporary
    const durations = within(form).getByLabelText('For how long')
    expect(within(durations).getAllByRole('option').map((o) => o.textContent)).toEqual([
      '15 minutes',
      '30 minutes',
      '1 hour',
      '2 hours',
      '4 hours',
    ])
    const reason = within(form).getByLabelText('Reason')
    expect(reason).toBeRequired()
    expect(reason).toHaveAttribute('minLength', '10')
    expect(reason).toHaveAttribute('maxLength', '500')
  })

  it('a role you already hold permanently cannot be chosen (the backend refuses it too)', async () => {
    data.loadMyRequests.mockResolvedValue(ok([]))
    await openCard(account(['hr_manager']))
    await screen.findByRole('form', { name: 'Ask for temporary access' })
    expect(screen.getByRole('option', { name: /HR manager/ })).toBeDisabled()
    expect(screen.getByRole('option', { name: 'IT administrator' })).toBeEnabled()
  })

  it('sends exactly the chosen role, duration and trimmed reason - nothing else', async () => {
    data.loadMyRequests.mockResolvedValueOnce(ok([])).mockResolvedValueOnce(ok([PENDING]))
    data.askForAccess.mockResolvedValue(ok(PENDING))
    await openCard()
    await screen.findByRole('form', { name: 'Ask for temporary access' })

    fireEvent.change(screen.getByLabelText('Role'), { target: { value: 'it_admin' } })
    fireEvent.change(screen.getByLabelText('For how long'), { target: { value: '120' } })
    fireEvent.change(screen.getByLabelText('Reason'), { target: { value: '  Laptop rebuild INC-7  ' } })
    await click('Ask for access')

    expect(data.askForAccess).toHaveBeenCalledWith({ role: 'it_admin', duration_minutes: 120, reason: 'Laptop rebuild INC-7' })
    expect(await screen.findByRole('status')).toHaveTextContent('Request sent')
    // Now open: no second form, the request is shown waiting for approval with a way to withdraw it.
    const open = await screen.findByRole('region', { name: 'Your open request' })
    expect(open).toHaveTextContent('Waiting for approval')
    expect(screen.queryByRole('form', { name: 'Ask for temporary access' })).toBeNull()
  })

  it.each([
    ['access_already_covered', 'You already have this access'],
    ['access_request_open', 'There is already an open request'],
    ['invalid', 'Please check the details'],
    ['unavailable', "AccessHub can't be reached right now"],
  ])('a refusal (%s) shows a fixed message', async (name, title) => {
    data.loadMyRequests.mockResolvedValue(ok([]))
    data.askForAccess.mockResolvedValue(problem(name))
    await openCard()
    await screen.findByRole('form', { name: 'Ask for temporary access' })
    fireEvent.change(screen.getByLabelText('Reason'), { target: { value: 'Payroll correction INC-42' } })
    await click('Ask for access')
    expect(await screen.findByText(title)).toBeInTheDocument()
  })

  it('withdrawing a pending request', async () => {
    data.loadMyRequests.mockResolvedValueOnce(ok([PENDING])).mockResolvedValueOnce(ok([{ ...PENDING, status: 'cancelled', close_reason: 'requester' }]))
    data.endMyRequest.mockResolvedValue(ok({ ...PENDING, status: 'cancelled' }))
    await openCard()
    await screen.findByRole('region', { name: 'Your open request' })

    await click('Withdraw request')

    expect(data.endMyRequest).toHaveBeenCalledWith(PENDING_ID)
    expect(await screen.findByText('Request withdrawn')).toBeInTheDocument()
    const earlier = await screen.findByRole('list', { name: 'Earlier requests' })
    expect(earlier).toHaveTextContent('Withdrawn')
    expect(earlier).toHaveTextContent('by the requester')
  })

  it("a running role shows the database's time left and can be ended now", async () => {
    const mine = { ...RUNNING, employee_id: SELF_ID }
    data.loadMyRequests.mockResolvedValueOnce(ok([mine])).mockResolvedValueOnce(ok([{ ...mine, status: 'revoked', close_reason: 'requester' }]))
    data.endMyRequest.mockResolvedValue(ok({ ...mine, status: 'revoked' }))
    await openCard(account([], [{ role: 'it_admin', permissions: ['credential:read', 'credential:reset', 'employee:read', 'employee:suspend', 'role:read'], expiresAt: mine.expires_at!, secondsLeft: 1500 }]))

    const running = await screen.findByRole('region', { name: 'Your temporary role' })
    expect(running).toHaveTextContent('Running')
    expect(running).toHaveTextContent('about 25 minutes left')
    expect(running).toHaveTextContent('Approved by Dana Admin')
    await click('End it now')

    expect(data.endMyRequest).toHaveBeenCalledWith(RUNNING_ID)
    expect(await screen.findByText('Temporary role ended')).toBeInTheDocument()
  })

  it('when the time is up, it asks the backend again (the backend - not this timer - ends the role)', async () => {
    vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout'] })
    try {
      const mine = { ...RUNNING, seconds_left: 5 }
      data.loadMyRequests.mockResolvedValueOnce(ok([mine])).mockResolvedValue(ok([{ ...mine, status: 'expired' }]))
      await openCard()
      await act(async () => {
        await vi.advanceTimersByTimeAsync(0)
      })
      expect(screen.getByRole('region', { name: 'Your temporary role' })).toBeInTheDocument()
      expect(data.refreshMyAccess).toHaveBeenCalledTimes(1) // when it was opened

      await act(async () => {
        await vi.advanceTimersByTimeAsync(6_000)
      })

      expect(data.loadMyRequests).toHaveBeenCalledTimes(2)
      expect(data.refreshMyAccess).toHaveBeenCalledTimes(2) // once when opened, once when the time was up
      expect(screen.queryByRole('region', { name: 'Your temporary role' })).toBeNull()
    } finally {
      vi.useRealTimers()
    }
  })

  it('shows nothing when the backend says this person may not ask', async () => {
    data.loadMyRequests.mockResolvedValue(problem('forbidden'))
    const { container } = render(<TemporaryAccessCard account={account()} />)
    await click('Manage temporary access')
    await waitFor(() => expect(data.loadMyRequests).toHaveBeenCalled())
    await waitFor(() => expect(container).toBeEmptyDOMElement())
  })
})

// ------------------------------------------------------------------------------------------- the admin panel

async function openPanel(rights: AccessRights = ADMIN_RIGHTS, open: AccessRequestOut[] = [PENDING, RUNNING]) {
  data.loadAccessRights.mockResolvedValue(ok(rights))
  data.loadOpenRequests.mockResolvedValue(ok(open))
  data.loadActivity.mockResolvedValue(ok(ACTIVITY))
  render(<PrivilegedAccessPanel />)
  await screen.findByRole('heading', { name: 'Temporary access' })
}

describe('the admin console: deciding', () => {
  it('lists pending requests and running roles with their reason', async () => {
    await openPanel()
    const waiting = await screen.findByRole('region', { name: 'Waiting for a decision' })
    expect(waiting).toHaveTextContent('Bob Example')
    expect(waiting).toHaveTextContent('HR manager for 30 minutes')
    expect(waiting).toHaveTextContent('Payroll correction INC-42')
    expect(within(waiting).getByRole('button', { name: "Approve Bob Example's request" })).toBeInTheDocument()
    const running = screen.getByRole('region', { name: 'Running now' })
    expect(running).toHaveTextContent('Carol Example')
    expect(running).toHaveTextContent('about 25 minutes left')
    expect(within(running).getByRole('button', { name: "End Carol Example's temporary role now" })).toBeInTheDocument()
  })

  it('approving: only the request id goes to the backend; the lists are reloaded', async () => {
    await openPanel()
    data.decide.mockResolvedValue(ok({ ...PENDING, status: 'approved', expires_at: '2026-12-07T11:00:00Z', seconds_left: 1800 }))
    await screen.findByRole('region', { name: 'Waiting for a decision' })

    await click("Approve Bob Example's request")

    expect(data.decide).toHaveBeenCalledWith(PENDING_ID, 'approve')
    expect(await screen.findByText('Temporary role approved')).toBeInTheDocument()
    expect(data.loadOpenRequests).toHaveBeenCalledTimes(2)
  })

  it('approving with a sign-in older than 5 minutes: asks for a fresh passkey check (step-up), back to the console', async () => {
    await openPanel()
    data.decide.mockResolvedValue(problem('step_up'))
    signIn.mockResolvedValue('left')
    await screen.findByRole('region', { name: 'Waiting for a decision' })

    await click("Approve Bob Example's request")

    expect(await screen.findByText("Please confirm it's you")).toBeInTheDocument()
    await click('Confirm with your passkey')
    expect(signIn).toHaveBeenCalledWith('/admin', { reauthenticate: true })
  })

  it('your OWN request has no decision buttons (the backend and the database refuse it anyway)', async () => {
    await openPanel(ADMIN_RIGHTS, [{ ...PENDING, employee_id: SELF_ID, requester_name: 'Dana Admin' }])
    const waiting = await screen.findByRole('region', { name: 'Waiting for a decision' })
    expect(waiting).toHaveTextContent('another company administrator must decide it')
    expect(within(waiting).queryByRole('button')).toBeNull()
  })

  it.each([
    ['reject', "Reject Bob Example's request", PENDING_ID, 'Request rejected'],
    ['revoke', "End Carol Example's temporary role now", RUNNING_ID, 'Temporary role ended'],
  ])('%s', async (decision, button, id, title) => {
    await openPanel()
    data.decide.mockResolvedValue(ok(decision === 'reject' ? PENDING : RUNNING))
    await screen.findByRole('region', { name: 'Waiting for a decision' })
    await click(button)
    expect(data.decide).toHaveBeenCalledWith(id, decision)
    expect(await screen.findByText(title)).toBeInTheDocument()
  })

  it('a request decided meanwhile: a fixed message and the lists are reloaded', async () => {
    await openPanel()
    data.decide.mockResolvedValue(problem('access_request_not_pending'))
    await screen.findByRole('region', { name: 'Waiting for a decision' })
    await click("Reject Bob Example's request")
    expect(await screen.findByText('This request was already decided')).toBeInTheDocument()
    expect(data.loadOpenRequests).toHaveBeenCalledTimes(2)
  })

  it('nothing at all for someone who may neither decide nor read the activity (a temporary HR manager, too)', async () => {
    data.loadAccessRights.mockResolvedValue(ok({ selfId: BOB_ID, canRequest: true, canDecide: false, canReadActivity: false }))
    const { container } = render(<PrivilegedAccessPanel />)
    await waitFor(() => expect(data.loadAccessRights).toHaveBeenCalled())
    await waitFor(() => expect(container).toBeEmptyDOMElement())
    expect(data.loadOpenRequests).not.toHaveBeenCalled()
    expect(data.loadActivity).not.toHaveBeenCalled()
  })
})

describe('the admin console: privileged activity (E6, read-only)', () => {
  it('shows which request and temporary role every action was done with, and can show one request only', async () => {
    await openPanel()
    const list = await screen.findByRole('list', { name: 'Privileged activity' })
    const items = within(list).getAllByRole('listitem')
    expect(items[0]).toHaveTextContent('employee.suspended')
    expect(items[0]).toHaveTextContent('By Carol Example')
    expect(items[0]).toHaveTextContent('With a temporary role: IT administrator')
    expect(items[0]).toHaveTextContent('Request 12345678')
    expect(items[1]).toHaveTextContent('Asked for a temporary role')
    expect(items[1]).not.toHaveTextContent('With a temporary role')

    await act(async () => {
      fireEvent.click(within(items[0]).getByRole('button', { name: 'Show only this request' }))
    })

    expect(within(screen.getByRole('list', { name: 'Privileged activity' })).getAllByRole('listitem')).toHaveLength(1)
    await click('Show everything')
    expect(within(screen.getByRole('list', { name: 'Privileged activity' })).getAllByRole('listitem')).toHaveLength(2)
    // Read-only: nothing in the activity list changes anything.
    expect(within(screen.getByRole('list', { name: 'Privileged activity' })).queryByRole('button', { name: /approve|reject|end|delete/i })).toBeNull()
  })

  it('an event done under one temporary role ABOUT another request names both, and belongs to both', async () => {
    // Carol, a temporary IT administrator (RUNNING_ID), suspended Bob - which ended Bob's own request (PENDING_ID).
    const endedUnderAnother: PrivilegedActivityOut = {
      ...ACTIVITY[1],
      id: '00000000-0000-4000-8000-0000000000e3',
      occurred_at: '2026-12-07T10:20:00Z',
      action: 'privileged_access.revoked',
      actor_id: CAROL_ID,
      actor_name: 'Carol Example',
      access_request_id: RUNNING_ID,
      role: 'it_admin',
      under_temporary_role: true,
    }
    const viewed: PrivilegedActivityOut = {
      ...ACTIVITY[0],
      id: '00000000-0000-4000-8000-0000000000e4',
      action: 'credential.listed',
    }
    data.loadAccessRights.mockResolvedValue(ok(ADMIN_RIGHTS))
    data.loadOpenRequests.mockResolvedValue(ok([PENDING, RUNNING]))
    data.loadActivity.mockResolvedValue(ok([endedUnderAnother, viewed, ...ACTIVITY]))
    render(<PrivilegedAccessPanel />)

    const list = await screen.findByRole('list', { name: 'Privileged activity' })
    const [ended, read] = within(list).getAllByRole('listitem')
    expect(ended).toHaveTextContent('Temporary role ended early')
    expect(ended).toHaveTextContent('With a temporary role: IT administrator')
    expect(ended).toHaveTextContent(`Request ${RUNNING_ID.slice(0, 8).toUpperCase()}`)
    expect(ended).toHaveTextContent(`About request ${PENDING_ID.slice(0, 8).toUpperCase()}`)
    expect(read).toHaveTextContent("Viewed an employee's passkeys")
    expect(read).not.toHaveTextContent('About request')

    // "Show only this request" on Bob's request event keeps the event that ended it, done under Carol's grant.
    const bobs = within(list).getAllByRole('listitem').find((item) => item.textContent?.includes('Asked for a temporary role'))
    await act(async () => {
      fireEvent.click(within(bobs as HTMLElement).getByRole('button', { name: 'Show only this request' }))
    })
    const shown = within(screen.getByRole('list', { name: 'Privileged activity' })).getAllByRole('listitem')
    expect(shown.map((item) => item.textContent?.includes('Temporary role ended early'))).toContain(true)
    expect(shown).toHaveLength(2) // the request itself, and the event that ended it
  })
})

// ------------------------------------------------------------------------------------------------ the header

describe('the header', () => {
  it('a running temporary role shows a badge, and an HR manager role brings the console link', () => {
    session.state = {
      status: 'signed_in',
      account: account([], [{ role: 'hr_manager', permissions: ['department:manage', 'employee:create', 'employee:invite', 'employee:offboard', 'employee:reactivate', 'employee:read', 'employee:suspend', 'employee:update', 'role:read'], expiresAt: '2026-12-07T10:35:00Z', secondsLeft: 1500 }]),
    }
    render(
      <Layout title="Your account">
        <h1>Your account</h1>
      </Layout>,
    )
    expect(screen.getByRole('link', { name: 'Temporary role: HR manager' })).toBeInTheDocument()
    expect(screen.getByRole('link', { name: 'Admin console' })).toBeInTheDocument()
  })

  it("when the database's time is up, /me is asked again (on any page) - the backend has already stopped counting it", async () => {
    vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout'] })
    try {
      refreshAccount.mockResolvedValue(undefined)
      session.state = {
        status: 'signed_in',
        account: account([], [{ role: 'it_admin', permissions: ['credential:read', 'credential:reset', 'employee:read', 'employee:suspend', 'role:read'], expiresAt: '2026-12-07T10:35:00Z', secondsLeft: 5 }]),
      }
      render(
        <Layout title="Admin console">
          <h1>Admin console</h1>
        </Layout>,
      )
      await act(async () => {
        await vi.advanceTimersByTimeAsync(5_000)
      })
      expect(refreshAccount).not.toHaveBeenCalled()
      await act(async () => {
        await vi.advanceTimersByTimeAsync(1_500)
      })
      expect(refreshAccount).toHaveBeenCalledTimes(1)
    } finally {
      vi.useRealTimers()
    }
  })

  it('without one: no badge and no console link for an ordinary employee', () => {
    session.state = { status: 'signed_in', account: account() }
    render(
      <Layout title="Your account">
        <h1>Your account</h1>
      </Layout>,
    )
    expect(screen.queryByRole('link', { name: /Temporary role/ })).toBeNull()
    expect(screen.queryByRole('link', { name: 'Admin console' })).toBeNull()
  })
})

// ------------------------------------------------------------------------------- Phase 7: specific permissions

const ALICE_FINAL = ['employee:create', 'employee:invite', 'employee:read']
const PERMISSION_PENDING: AccessRequestOut = {
  ...PENDING,
  id: 'aaaabbbb-0000-4000-8000-0000000000f3',
  role: null,
  permissions: ALICE_FINAL, // the STORED final list: what was asked plus the companion the backend added
  granted_permissions: ALICE_FINAL,
  duration_minutes: 60,
  reason: 'Onboarding two new hires, ticket HR-118',
}

async function openPicker(person: Account = account()) {
  data.loadMyRequests.mockResolvedValue(ok([]))
  await openCard(person)
  await screen.findByRole('form', { name: 'Ask for temporary access' })
  fireEvent.click(screen.getByRole('radio', { name: 'Specific permissions' }))
}

function box(name: RegExp | string) {
  return screen.getByRole('checkbox', { name })
}

describe('the account page: asking for specific permissions (Phase 7)', () => {
  it('a whole role stays the default, and the role form is unchanged', async () => {
    data.loadMyRequests.mockResolvedValue(ok([]))
    await openCard()
    await screen.findByRole('form', { name: 'Ask for temporary access' })
    expect(screen.getByRole('radio', { name: 'A whole role' })).toBeChecked()
    expect(screen.getByLabelText('Role')).toBeInTheDocument()
    expect(screen.queryByRole('checkbox')).toBeNull()
  })

  it('offers one group at a time: the HR group by default, the IT group instead - never both', async () => {
    await openPicker()
    expect(screen.queryByLabelText('Role')).toBeNull()
    expect(screen.getByRole('radio', { name: 'HR permissions' })).toBeChecked()
    const hr = screen.getAllByRole('checkbox').map((c) => c.closest('label')?.querySelector('.font-mono')?.textContent)
    expect(hr).toEqual([
      'employee:read',
      'employee:create',
      'employee:update',
      'employee:suspend',
      'employee:reactivate',
      'employee:offboard',
      'employee:invite',
      'department:manage',
      'role:read',
    ])
    expect(screen.queryByRole('checkbox', { name: /credential:/ })).toBeNull() // IT-only: not offered with HR

    fireEvent.click(box(/employee:create/))
    fireEvent.click(box(/employee:suspend/)) // shared by both groups
    fireEvent.click(screen.getByRole('radio', { name: 'IT permissions' }))

    const it = screen.getAllByRole('checkbox').map((c) => c.closest('label')?.querySelector('.font-mono')?.textContent)
    expect(it).toEqual(['employee:read', 'employee:suspend', 'credential:read', 'credential:reset', 'role:read'])
    expect(screen.queryByRole('checkbox', { name: /employee:create/ })).toBeNull()
    expect(box(/employee:suspend/)).toBeChecked() // kept: it belongs to the IT group too
    expect(screen.getByRole('group', { name: 'You will receive' })).not.toHaveTextContent('Add employees') // dropped
  })

  it('shows a required permission ticked and locked, marked as added automatically - and explains the whole set', async () => {
    await openPicker()
    fireEvent.click(box(/employee:create/))
    fireEvent.click(box(/employee:invite/))

    const read = box(/employee:read/)
    expect(read).toBeChecked()
    expect(read).toBeDisabled() // cannot be removed: the backend adds it anyway
    expect(read.closest('label')).toHaveTextContent('Required - added automatically, because Send onboarding invitations needs it')
    expect(box(/employee:create/)).toBeEnabled()
    const summary = screen.getByRole('group', { name: 'You will receive' })
    expect(within(summary).getAllByRole('listitem').map((li) => li.textContent)).toEqual([
      'View full employee records (required)',
      'Add employees (you chose it)',
      'Send onboarding invitations (you chose it)',
    ])
    expect(summary).toHaveTextContent('approves the complete set together - all of it or none of it')

    fireEvent.click(box(/employee:invite/)) // untick: nothing needs employee:read any more
    expect(box(/employee:read/)).not.toBeChecked()
    expect(box(/employee:read/)).toBeEnabled()
  })

  it('a passkey reset needs nothing else (least privilege)', async () => {
    await openPicker()
    fireEvent.click(screen.getByRole('radio', { name: 'IT permissions' }))
    fireEvent.click(box(/credential:reset/))
    expect(within(screen.getByRole('group', { name: 'You will receive' })).getAllByRole('listitem')).toHaveLength(1)
    expect(box(/employee:read/)).not.toBeChecked()
  })

  it("sends ONLY what the person chose, and then shows the backend's final list", async () => {
    data.askForAccess.mockResolvedValue(ok(PERMISSION_PENDING))
    await openPicker()
    data.loadMyRequests.mockResolvedValue(ok([PERMISSION_PENDING]))
    fireEvent.click(box(/employee:create/))
    fireEvent.click(box(/employee:invite/))
    fireEvent.change(screen.getByLabelText('For how long'), { target: { value: '60' } })
    fireEvent.change(screen.getByLabelText('Reason'), { target: { value: ' Onboarding two new hires, ticket HR-118 ' } })
    await click('Ask for access')

    expect(data.askForAccess).toHaveBeenCalledWith({
      permissions: ['employee:create', 'employee:invite'],
      duration_minutes: 60,
      reason: 'Onboarding two new hires, ticket HR-118',
    })
    expect(await screen.findByRole('status')).toHaveTextContent(
      'approve the whole set. Once approved, you have exactly these permissions for 1 hour: Add employees, Send onboarding invitations, View full employee records.',
    )
    const open = await screen.findByRole('region', { name: 'Your open request' })
    expect(open).toHaveTextContent('3 specific permissions for 1 hour')
    expect(within(open).getByRole('list', { name: 'Requested permissions' })).toHaveTextContent('employee:read')
  })

  it('nothing ticked: a fixed hint, and nothing is sent', async () => {
    await openPicker()
    fireEvent.change(screen.getByLabelText('Reason'), { target: { value: 'Onboarding two new hires' } })
    await click('Ask for access')
    expect(await screen.findByText('Choose at least one permission')).toBeInTheDocument()
    expect(data.askForAccess).not.toHaveBeenCalled()
  })

  it.each([
    ['invalid', 'Please check the details'],
    ['access_already_covered', 'You already have this access'],
  ])('a refusal of a permission request (%s) shows a fixed message', async (name, title) => {
    data.askForAccess.mockResolvedValue(problem(name))
    await openPicker()
    fireEvent.click(box(/employee:create/))
    fireEvent.change(screen.getByLabelText('Reason'), { target: { value: 'Onboarding two new hires' } })
    await click('Ask for access')
    expect(await screen.findByText(title)).toBeInTheDocument()
  })

  it('a running permission grant (from /me) lists exactly what it gives', () => {
    render(
      <TemporaryAccessCard
        account={account([], [{ role: null, permissions: ALICE_FINAL, expiresAt: '2026-12-07T10:35:00Z', secondsLeft: 1500 }])}
      />,
    )
    expect(screen.getByRole('list', { name: 'Running now' })).toHaveTextContent(
      'You have Add employees, Send onboarding invitations, View full employee records until',
    )
  })
})

describe('the admin console and the header: permission grants (Phase 7)', () => {
  it('a permission request shows its exact stored list, to be approved together', async () => {
    await openPanel(ADMIN_RIGHTS, [PERMISSION_PENDING])
    const waiting = await screen.findByRole('region', { name: 'Waiting for a decision' })
    expect(waiting).toHaveTextContent('3 specific permissions for 1 hour')
    expect(waiting).toHaveTextContent(
      'Exactly these permissions, approved together: Add employees (employee:create), Send onboarding invitations (employee:invite), View full employee records (employee:read)',
    )
  })

  it('approving one says what the person now has', async () => {
    await openPanel(ADMIN_RIGHTS, [PERMISSION_PENDING])
    data.decide.mockResolvedValue(ok({ ...PERMISSION_PENDING, status: 'approved', expires_at: '2026-12-07T11:00:00Z', seconds_left: 3600 }))
    await screen.findByRole('region', { name: 'Waiting for a decision' })
    await click("Approve Bob Example's request")
    expect(await screen.findByText('Temporary permissions approved')).toBeInTheDocument()
    expect(screen.getByText(/has exactly these permissions until/)).toHaveTextContent('View full employee records (employee:read)')
  })

  it('an action done with a permission grant names the exact permission', async () => {
    const created: PrivilegedActivityOut = { ...ACTIVITY[0], action: 'employee.created', role: null, permission: 'employee:create' }
    data.loadAccessRights.mockResolvedValue(ok(ADMIN_RIGHTS))
    data.loadOpenRequests.mockResolvedValue(ok([]))
    data.loadActivity.mockResolvedValue(ok([created]))
    render(<PrivilegedAccessPanel />)
    const list = await screen.findByRole('list', { name: 'Privileged activity' })
    expect(within(list).getByRole('listitem')).toHaveTextContent('With temporary permissions · Add employees (employee:create)')
  })

  it('the header badge counts the permissions of a running permission grant', () => {
    session.state = {
      status: 'signed_in',
      account: account([], [{ role: null, permissions: ALICE_FINAL, expiresAt: '2026-12-07T10:35:00Z', secondsLeft: 1500 }]),
    }
    render(
      <Layout title="Your account">
        <h1>Your account</h1>
      </Layout>,
    )
    expect(screen.getByRole('link', { name: 'Temporary: 3 permissions' })).toBeInTheDocument()
  })
})
