// /admin - the company's admin console (Phase 5, docs/phase-5-plan.md section 4.4): employees, onboarding invitations
// and HR application access.
//
// * Everything shown comes from the AccessHub API through src/admin/employees.ts; this page never sees a token.
// * Buttons are hidden or disabled only to spare people a refusal. The backend checks every permission, every rule
//   (R1: nobody changes their own access; R5: only active employees get access) and the company of every id itself.
// * Every message is fixed portal text: a backend 409 code only chooses which message. No internal id is shown.
// * Phase 7 (Stage 7.6): every part follows the PERMISSIONS /me lists - from standing roles, temporary roles or
//   temporary permission grants alike: the list and details need employee:read, the add form employee:create,
//   invitations employee:invite, HR access role:read (to see) and role:assign (to change). The page asks /me again
//   whenever the session's account is refreshed, on Refresh and after a refusal, so it never keeps offering what an
//   expired or revoked grant used to allow. Changing, suspending, reactivating and offboarding employees are not
//   offered here at all (the API checks employee:update, :suspend, :reactivate and :offboard one by one).
import { useEffect, useEffectEvent, useRef, useState, useSyncExternalStore, type FormEvent, type InputHTMLAttributes, type ReactNode } from 'react'
import {
  ADMIN_PATH,
  addEmployee,
  cancelInvitation,
  giveHrAccess,
  invite,
  loadAccess,
  loadDetails,
  loadEmployees,
  removeHrAccess,
  type AdminOutcome,
  type AdminProblem,
  type ConsoleAccess,
  type EmployeeDetails,
} from '../admin/employees.ts'
import type { EmployeeCreate, EmployeeOut, InvitationOut } from '../api/types.ts'
import { SignInButton } from '../auth/SignInButton.tsx'
import { ACCOUNT_PATH, refreshAccount, sessionState, subscribeToSession, type Account, type SessionState } from '../auth/session.ts'
import { Alert } from '../components/Alert.tsx'
import { Button } from '../components/Button.tsx'
import { Card } from '../components/Card.tsx'
import { AppsIcon, IconTile, LockIcon, MailIcon } from '../components/Icons.tsx'
import { Link } from '../components/Link.tsx'
import { PageHeading } from '../components/PageHeading.tsx'
import { Spinner } from '../components/Spinner.tsx'
import { StatusBadge } from '../components/StatusBadge.tsx'
import { buttonClassName } from '../components/buttonStyles.ts'
import { PrivilegedAccessPanel } from './PrivilegedAccessPanel.tsx'

type Load<T> = { status: 'loading' } | { status: 'ready'; value: T } | { status: 'problem'; problem: AdminProblem }
type Tone = 'success' | 'info' | 'warning' | 'error'
interface Notice {
  tone: Tone
  title: string
  text: string
}
type Action = 'add' | 'invite' | 'cancel_invitation' | 'grant' | 'revoke'

/** Fixed texts for every problem; a 409 without a code gets a text that depends on the action (below). */
const PROBLEMS: Readonly<Record<Exclude<AdminProblem, 'conflict'>, Notice>> = {
  session_ended: { tone: 'info', title: 'Your session has ended', text: 'Please sign in again.' },
  forbidden: {
    tone: 'error',
    title: "You can't do this",
    text: 'Your role does not allow this action, or it would change your own access. Nothing was changed.',
  },
  not_found: {
    tone: 'warning',
    title: 'This employee was not found',
    text: 'They may no longer be part of your company. The list has been reloaded.',
  },
  hr_app_not_set_up: {
    tone: 'warning',
    title: 'The HR application is not set up here',
    text: 'This AccessHub environment has no HR application configured, so HR access cannot be changed. Nothing was changed.',
  },
  hr_app_setup_unverified: {
    tone: 'error',
    title: 'HR access was not changed',
    text: "AccessHub could not verify the HR application's set-up, so it changed nothing. Please ask your IT team to check the HR application configuration.",
  },
  invalid: {
    tone: 'warning',
    title: 'Please check the details',
    text: 'Some values were not accepted. Check the names and the e-mail address, then try again.',
  },
  unavailable: { tone: 'warning', title: "AccessHub can't be reached right now", text: 'Please wait a moment, then try again.' },
  failed: { tone: 'error', title: 'Something went wrong', text: 'Please try again. If this keeps happening, contact your IT team.' },
}

/** What a 409 without a code means for each action (the backend's state rules). */
const CONFLICTS: Readonly<Record<Action, Notice>> = {
  add: {
    tone: 'warning',
    title: 'This e-mail address is already in use',
    text: 'Every employee needs their own e-mail address. Nothing was added.',
  },
  invite: {
    tone: 'warning',
    title: "This employee can't be invited",
    text: 'Only employees who have not finished setting up their account can get an onboarding invitation. The details have been reloaded.',
  },
  cancel_invitation: {
    tone: 'info',
    title: 'This invitation is already closed',
    text: 'It was used, has expired or was replaced. The details have been reloaded.',
  },
  grant: {
    tone: 'warning',
    title: 'Only active employees can get HR access',
    text: 'The employee must finish setting up their account first. The details have been reloaded.',
  },
  revoke: {
    tone: 'warning',
    title: 'HR access could not be removed right now',
    text: 'The employee changed meanwhile. The details have been reloaded; please try again.',
  },
}

/** The effective invitation statuses (backend/app/services/invitations.py). */
const INVITATION_STATUS: Readonly<Record<string, string>> = {
  pending: 'Sent - waiting for the employee to accept it',
  redeemed: 'Accepted - account set-up in progress',
  completed: 'Completed - the account is set up',
  revoked: 'Revoked - the link no longer works',
  expired: 'Expired - the link no longer works',
}
const OPEN_INVITATION = new Set(['pending', 'redeemed'])

function problemNotice(problem: AdminProblem, action: Action): Notice {
  return problem === 'conflict' ? CONFLICTS[action] : PROBLEMS[problem]
}

function formatDate(iso: string | null, withTime = false): string | null {
  if (iso === null) return null
  const date = new Date(iso)
  if (Number.isNaN(date.getTime())) return null
  const options: Intl.DateTimeFormatOptions = withTime ? { dateStyle: 'medium', timeStyle: 'short' } : { dateStyle: 'long' }
  return new Intl.DateTimeFormat(undefined, options).format(date)
}

function fullName(employee: EmployeeOut): string {
  return `${employee.first_name} ${employee.last_name}`
}

function toLoad<T>(outcome: AdminOutcome<T>): Load<T> {
  return outcome.ok ? { status: 'ready', value: outcome.value } : { status: 'problem', problem: outcome.problem }
}

// ------------------------------------------------------------------------------------------------- the page

export function AdminPage() {
  const session = useSyncExternalStore(subscribeToSession, sessionState)
  const region = useRef<HTMLDivElement>(null)
  const shown = useRef(session.status)

  // The view changes without a navigation (loading -> console, or -> signed out): move focus to the new heading.
  useEffect(() => {
    if (shown.current === session.status) return
    shown.current = session.status
    region.current?.querySelector<HTMLElement>('h1')?.focus()
  }, [session.status])

  return <div ref={region}>{view(session)}</div>
}

function view(session: SessionState): ReactNode {
  switch (session.status) {
    case 'signed_in':
      return <Console account={session.account} />
    case 'signed_out':
      return (
        <Narrow>
          <div className="mb-5">
            <IconTile size="lg">
              <LockIcon className="size-6" />
            </IconTile>
          </div>
          <PageHeading>Sign in to the admin console</PageHeading>
          <p className="mt-3 text-slate-600">
            The admin console is for your company&apos;s administrators, HR and IT teams. Sign in with your passkey.
          </p>
          <div className="mt-8">
            <SignInButton returnTo={ADMIN_PATH} />
          </div>
        </Narrow>
      )
    case 'loading':
    case 'activating':
      return <Working title="Admin console" label="Loading your account…" />
    case 'signing_out':
      return <Working title="Signing you out" label="Signing you out…" />
    case 'expired':
      return (
        <Narrow>
          <PageHeading>Your session has ended</PageHeading>
          <div className="mt-6">
            <Alert tone="info" title="Please sign in again">
              For your security you were signed out after 30 minutes without activity, or because your sign-in could
              not be renewed.
            </Alert>
          </div>
          <div className="mt-8">
            <SignInButton returnTo={ADMIN_PATH}>Sign in again</SignInButton>
          </div>
        </Narrow>
      )
    default:
      // platform_admin, activation_refused, access_denied, unavailable, failed: the account page explains each one.
      return (
        <Narrow>
          <PageHeading>Admin console</PageHeading>
          <div className="mt-6">
            <Alert tone="warning" title="The admin console isn't available right now">
              Your account page shows what is needed.
            </Alert>
          </div>
          <div className="mt-8">
            <Link to={ACCOUNT_PATH} className={buttonClassName('primary')}>
              Go to your account
            </Link>
          </div>
        </Narrow>
      )
  }
}

function ProblemAlert({ notice }: { notice: Notice }) {
  return (
    <Alert tone={notice.tone} title={notice.title}>
      {notice.text}
    </Alert>
  )
}

function Narrow({ children }: { children: ReactNode }) {
  return <div className="mx-auto max-w-2xl">{children}</div>
}

function Working({ title, label }: { title: string; label: string }) {
  return (
    <Narrow>
      <PageHeading>{title}</PageHeading>
      <p role="status" className="mt-4 text-slate-600">
        <Spinner label={label} />
      </p>
    </Narrow>
  )
}

// ---------------------------------------------------------------------------------------------- the console

/**
 * `account` is the session's account: a new one arrives whenever /me was asked again (sign-in, a temporary grant's
 * time ran out, a refusal, an approval). Each time, the console asks the backend again what it may offer.
 */
function Console({ account }: { account: Account }) {
  const [access, setAccess] = useState<Load<ConsoleAccess>>({ status: 'loading' })
  const [employees, setEmployees] = useState<Load<EmployeeOut[]>>({ status: 'loading' })
  const [selectedId, setSelectedId] = useState<string | null>(null)
  const [details, setDetails] = useState<Load<EmployeeDetails>>({ status: 'loading' })
  const [notice, setNotice] = useState<Notice | null>(null)
  const [busy, setBusy] = useState<Action | 'refresh' | null>(null)
  const [adding, setAdding] = useState(false)
  const mounted = useRef(true)
  const accessRequest = useRef(0)
  const detailsRequest = useRef(0)
  // One change at a time: while an action or refresh runs, choosing another employee (or starting a second action)
  // does nothing, so every answer is shown for - and patches the details of - the employee it was meant for.
  const running = useRef(false)

  /**
   * Asks /me what this person may do here now; an older, slower answer never replaces a newer one. On a re-check, a
   * temporary failure keeps the last answer (it unlocks nothing new and the backend still decides every request); any
   * other failure replaces the console with its message.
   */
  async function recheckAccess(): Promise<void> {
    const request = ++accessRequest.current
    const outcome = await loadAccess()
    if (!mounted.current || request !== accessRequest.current) return
    setAccess((current) =>
      !outcome.ok && outcome.problem === 'unavailable' && current.status === 'ready' ? current : toLoad(outcome),
    )
  }

  /** Asks for the selected employee's invitations and HR access; an older, slower answer never replaces a newer one. */
  async function askDetails(employeeId: string, rights: ConsoleAccess): Promise<void> {
    const request = ++detailsRequest.current
    const outcome = await loadDetails(employeeId, rights)
    if (mounted.current && request === detailsRequest.current) setDetails(toLoad(outcome))
  }

  /** The same, showing "Loading details…" meanwhile. */
  function refreshDetails(employeeId: string, rights: ConsoleAccess): Promise<void> {
    setDetails({ status: 'loading' })
    return askDetails(employeeId, rights)
  }

  async function refreshList(): Promise<void> {
    const list = await loadEmployees()
    if (mounted.current) setEmployees(toLoad(list))
  }

  useEffect(() => {
    mounted.current = true
    return () => {
      mounted.current = false
    }
  }, [])

  // Phase 7 (Stage 7.6): what the console offers follows the backend's LATEST answer - asked when the console opens
  // and again for every refreshed account, so a page left open loses what an expired or revoked grant allowed.
  const recheck = useEffectEvent(() => void recheckAccess())
  useEffect(() => {
    recheck()
  }, [account])

  const known = access.status === 'ready' ? access.value : null
  const canRead = known?.canRead === true
  const detailRights = known === null ? '' : `${known.canRead}:${known.canInvite}:${known.canReadRoles}`

  // The list only with employee:read: asked for when that permission is there - never without it. (Without it, the
  // list and the details are not shown at all.)
  const loadList = useEffectEvent(() => {
    if (canRead) void refreshList()
  })
  useEffect(() => {
    loadList()
  }, [canRead])

  // What may be seen of an employee changed: the selected employee's details are asked again with the new rights.
  // Meanwhile the shown details stay, each part still hidden unless the CURRENT rights allow it (EmployeeCard).
  const reloadDetails = useEffectEvent(() => {
    if (known !== null && known.canRead && selectedId !== null) void askDetails(selectedId, known)
  })
  useEffect(() => {
    reloadDetails()
  }, [detailRights])

  if (access.status === 'loading') return <Working title="Admin console" label="Loading the admin console…" />
  if (access.status === 'problem') {
    return (
      <Narrow>
        <PageHeading>Admin console</PageHeading>
        <div className="mt-6">
          <ProblemAlert notice={PROBLEMS[access.problem === 'conflict' ? 'failed' : access.problem]} />
        </div>
      </Narrow>
    )
  }
  const rights = access.value
  if (!rights.canRead && !rights.canCreate) {
    return (
      <Narrow>
        <PageHeading>Admin console</PageHeading>
        <div className="mt-6">
          <Alert tone="error" title="Access denied">
            The admin console is only for your company&apos;s administrators, HR and IT teams. If you think this is a
            mistake, contact your company administrator.
          </Alert>
        </div>
      </Narrow>
    )
  }

  const list = employees.status === 'ready' ? employees.value : []
  const selected = list.find((employee) => employee.id === selectedId) ?? null

  function select(employeeId: string): void {
    if (running.current) return
    setSelectedId(employeeId)
    setNotice(null)
    void refreshDetails(employeeId, rights)
  }

  /** Runs one action; afterwards the screen is brought back in line with the backend (it decides, not this page). */
  async function act<T>(action: Action, run: () => Promise<AdminOutcome<T>>, onSuccess: (value: T) => Notice): Promise<void> {
    if (running.current) return
    running.current = true
    setBusy(action)
    setNotice(null)
    const outcome = await run().finally(() => {
      running.current = false
    })
    if (!mounted.current) return
    setBusy(null)
    if (outcome.ok) {
      setNotice(onSuccess(outcome.value))
      return
    }
    if (outcome.problem === 'session_ended') return // the page shows "Your session has ended"
    setNotice(problemNotice(outcome.problem, action))
    // Phase 6/7: a refusal may mean a temporary grant ended meanwhile - the header, the navigation and this page catch
    // up with /me (the page hides what is no longer allowed).
    if (outcome.problem === 'forbidden') {
      void refreshAccount()
      void recheckAccess()
    }
    if (outcome.problem === 'not_found') {
      setSelectedId(null)
      await refreshList()
    } else if (outcome.problem !== 'unavailable' && outcome.problem !== 'failed' && selectedId !== null) {
      await refreshDetails(selectedId, rights)
    }
  }

  async function refresh(): Promise<void> {
    if (running.current) return
    running.current = true
    setBusy('refresh')
    setNotice(null)
    await Promise.all([
      recheckAccess(),
      rights.canRead ? refreshList() : Promise.resolve(),
      selectedId === null ? Promise.resolve() : refreshDetails(selectedId, rights),
    ]).finally(() => {
      running.current = false
    })
    if (mounted.current) setBusy(null)
  }

  return (
    <>
      <div className="flex flex-wrap items-end justify-between gap-4">
        <div>
          <PageHeading>Admin console</PageHeading>
          <p className="mt-3 max-w-2xl text-slate-600">
            {rights.canRead
              ? 'Add employees, send their onboarding invitations and manage their access to the HR application.'
              : 'Add new employees. Your access does not include the employee list.'}
          </p>
        </div>
        <Button variant="secondary" onClick={() => void refresh()} busy={busy === 'refresh'} busyLabel="Refreshing…">
          Refresh
        </Button>
      </div>

      {notice ? (
        <div className="mt-6">
          <ProblemAlert notice={notice} />
        </div>
      ) : null}

      <div className="mt-8 grid items-start gap-6 lg:grid-cols-5">
        <div className="grid gap-6 lg:col-span-2">
          {rights.canRead ? (
            <Card title="Employees" description="Everyone in your company.">
              {employees.status === 'loading' ? (
                <p role="status" className="text-slate-600">
                  <Spinner label="Loading employees…" />
                </p>
              ) : null}
              {employees.status === 'problem' ? (
                <div>
                  <Alert tone="warning" title="The employees could not be loaded">
                    Please wait a moment, then try again.
                  </Alert>
                  <div className="mt-3">
                    <Button variant="secondary" onClick={() => void refreshList()}>
                      Try again
                    </Button>
                  </div>
                </div>
              ) : null}
              {employees.status === 'ready' && list.length === 0 ? (
                <p className="rounded-lg border border-dashed border-slate-300 px-4 py-6 text-center text-sm text-slate-600">
                  No employees yet.
                </p>
              ) : null}
              {list.length > 0 ? (
                <ul aria-label="Employees" className="-mx-2 grid gap-1">
                  {list.map((employee) => (
                    <li key={employee.id}>
                      <button
                        type="button"
                        onClick={() => select(employee.id)}
                        aria-current={employee.id === selectedId ? 'true' : undefined}
                        aria-disabled={busy !== null ? true : undefined}
                        className={[
                          'flex w-full flex-wrap items-center justify-between gap-2 rounded-lg px-2 py-2.5 text-left aria-disabled:cursor-wait',
                          'hover:bg-slate-50 aria-[current=true]:bg-indigo-50 aria-[current=true]:ring-1 aria-[current=true]:ring-indigo-200',
                          'focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-indigo-600',
                        ].join(' ')}
                      >
                        <span className="min-w-0">
                          <span className="block font-medium text-slate-900 wrap-anywhere">{fullName(employee)}</span>
                          <span className="block text-sm text-slate-500 wrap-anywhere">{employee.email}</span>
                        </span>
                        <StatusBadge status={employee.status} />
                      </button>
                    </li>
                  ))}
                </ul>
              ) : null}
            </Card>
          ) : null}

          {rights.canCreate ? (
            adding ? (
              <AddEmployeeForm
                busy={busy === 'add'}
                onCancel={() => setAdding(false)}
                onSubmit={(input) =>
                  void act('add', () => addEmployee(input), (created) => {
                    setAdding(false)
                    if (rights.canRead) {
                      setEmployees((current) => (current.status === 'ready' ? { status: 'ready', value: [...current.value, created] } : current))
                      setSelectedId(created.id)
                      void refreshDetails(created.id, rights)
                    }
                    return {
                      tone: 'success',
                      title: `${fullName(created)} was added`,
                      text: rights.canInvite
                        ? 'Their account is not active yet. Send them an onboarding invitation to start.'
                        : 'Their account is not active yet. They need an onboarding invitation from someone who may send one.',
                    }
                  })
                }
              />
            ) : (
              <div>
                <Button onClick={() => setAdding(true)}>Add an employee</Button>
              </div>
            )
          ) : null}
        </div>

        {rights.canRead ? (
          <div className="lg:col-span-3">
            {selected === null ? (
              <Card>
                <p className="py-6 text-center text-sm text-slate-600">Select an employee to see their details.</p>
              </Card>
            ) : (
              <EmployeeCard
                employee={selected}
                details={details}
                rights={rights}
                busy={busy}
                onRetry={() => void refreshDetails(selected.id, rights)}
                onInvite={() =>
                  void act('invite', () => invite(selected.id), (invitation) => {
                    void refreshDetails(selected.id, rights)
                    return {
                      tone: 'success',
                      title: 'Invitation sent',
                      text: `An onboarding link was e-mailed to ${invitation.sent_to_email}. Any earlier link no longer works.`,
                    }
                  })
                }
                onCancelInvitation={(invitationId) =>
                  void act('cancel_invitation', () => cancelInvitation(selected.id, invitationId), () => {
                    void refreshDetails(selected.id, rights)
                    return { tone: 'success', title: 'Invitation revoked', text: 'Its link no longer works.' }
                  })
                }
                onGrant={() =>
                  void act('grant', () => giveHrAccess(selected.id), (hasAccess) => {
                    setDetails((current) => (current.status === 'ready' ? { status: 'ready', value: { ...current.value, hrAccess: hasAccess } } : current))
                    return {
                      tone: 'success',
                      title: 'HR access given',
                      text: `${fullName(selected)} can now sign in to the HR application.`,
                    }
                  })
                }
                onRevoke={() =>
                  void act('revoke', () => removeHrAccess(selected.id), (hasAccess) => {
                    setDetails((current) => (current.status === 'ready' ? { status: 'ready', value: { ...current.value, hrAccess: hasAccess } } : current))
                    return {
                      tone: 'success',
                      title: 'HR access removed',
                      text: `All of ${fullName(selected)}'s sign-in sessions were ended. They can no longer open the HR application.`,
                    }
                  })
                }
              />
            )}
          </div>
        ) : null}
      </div>

      {/* Phase 6: temporary access requests and privileged activity (company administrators only). */}
      <PrivilegedAccessPanel />
    </>
  )
}

// --------------------------------------------------------------------------------------------- add employee

function AddEmployeeForm({
  busy,
  onSubmit,
  onCancel,
}: {
  busy: boolean
  onSubmit: (input: EmployeeCreate) => void
  onCancel: () => void
}) {
  function submit(event: FormEvent<HTMLFormElement>): void {
    event.preventDefault()
    if (busy) return
    const form = new FormData(event.currentTarget)
    const value = (name: string) => {
      const entry = form.get(name)
      return typeof entry === 'string' ? entry.trim() : ''
    }
    const jobTitle = value('job_title')
    onSubmit({
      first_name: value('first_name'),
      last_name: value('last_name'),
      email: value('email'),
      ...(jobTitle === '' ? {} : { job_title: jobTitle }),
    })
  }

  return (
    <Card title="Add an employee" description="They start as invited, with no access, until they finish onboarding.">
      <form onSubmit={submit} className="grid gap-4" aria-label="Add an employee">
        <Field name="first_name" label="First name" autoComplete="off" maxLength={100} required />
        <Field name="last_name" label="Last name" autoComplete="off" maxLength={100} required />
        <Field name="email" label="Work e-mail address" type="email" autoComplete="off" maxLength={254} required />
        <Field name="job_title" label="Job title (optional)" autoComplete="off" maxLength={150} />
        <div className="flex flex-wrap gap-3">
          <Button type="submit" busy={busy} busyLabel="Adding…">
            Add employee
          </Button>
          <Button variant="secondary" onClick={onCancel}>
            Cancel
          </Button>
        </div>
      </form>
    </Card>
  )
}

function Field({ name, label, ...input }: { name: string; label: string } & Omit<InputHTMLAttributes<HTMLInputElement>, 'name' | 'id'>) {
  const id = `add-employee-${name}`
  return (
    <div className="grid gap-1.5">
      <label htmlFor={id} className="text-sm font-medium text-slate-700">
        {label}
      </label>
      <input
        id={id}
        name={name}
        type="text"
        {...input}
        className="rounded-lg border border-slate-300 bg-white px-3 py-2 text-slate-900 shadow-sm focus-visible:border-indigo-600 focus-visible:outline-2 focus-visible:outline-offset-0 focus-visible:outline-indigo-600"
      />
    </div>
  )
}

// ----------------------------------------------------------------------------------------- employee details

function Detail({ term, children }: { term: string; children: ReactNode }) {
  return (
    <div className="grid gap-1 py-3 sm:grid-cols-3 sm:gap-4">
      <dt className="text-sm font-medium text-slate-600">{term}</dt>
      <dd className="text-slate-900 wrap-anywhere sm:col-span-2">{children}</dd>
    </div>
  )
}

function Section({ title, icon, children }: { title: string; icon: ReactNode; children: ReactNode }) {
  return (
    <section className="mt-6 border-t border-slate-200 pt-6" aria-label={title}>
      <h3 className="flex items-center gap-2 text-sm font-semibold text-slate-900">
        <span aria-hidden="true" className="text-slate-500">
          {icon}
        </span>
        {title}
      </h3>
      <div className="mt-3">{children}</div>
    </section>
  )
}

interface EmployeeCardProps {
  employee: EmployeeOut
  details: Load<EmployeeDetails>
  rights: ConsoleAccess
  busy: Action | 'refresh' | null
  onRetry: () => void
  onInvite: () => void
  onCancelInvitation: (invitationId: string) => void
  onGrant: () => void
  onRevoke: () => void
}

function EmployeeCard({ employee, details, rights, busy, onRetry, onInvite, onCancelInvitation, onGrant, onRevoke }: EmployeeCardProps) {
  const added = formatDate(employee.created_at)
  const activated = formatDate(employee.activated_at)
  const offboarded = formatDate(employee.offboarded_at)
  return (
    <Card title={fullName(employee)} description={employee.job_title ?? 'Employee'}>
      <dl className="divide-y divide-slate-200">
        <Detail term="E-mail">{employee.email}</Detail>
        <Detail term="Status">
          <StatusBadge status={employee.status} />
        </Detail>
        {added !== null ? <Detail term="Added">{added}</Detail> : null}
        {activated !== null ? <Detail term="Active since">{activated}</Detail> : null}
        {offboarded !== null ? <Detail term="Offboarded">{offboarded}</Detail> : null}
      </dl>

      {details.status === 'loading' ? (
        <p role="status" className="mt-6 text-slate-600">
          <Spinner label="Loading details…" />
        </p>
      ) : null}
      {details.status === 'problem' && details.problem !== 'session_ended' ? (
        <div className="mt-6">
          <Alert tone="warning" title="Some details could not be loaded">
            Please wait a moment, then try again.
          </Alert>
          <div className="mt-3">
            <Button variant="secondary" onClick={onRetry}>
              Try again
            </Button>
          </div>
        </div>
      ) : null}
      {/* Stage 7.6: shown only while the CURRENT rights allow it, so details loaded earlier never outlive a grant. */}
      {details.status === 'ready' && rights.canInvite && details.value.invitations !== null ? (
        <InvitationSection
          employee={employee}
          invitations={details.value.invitations}
          busy={busy}
          onInvite={onInvite}
          onCancel={onCancelInvitation}
        />
      ) : null}
      {details.status === 'ready' && rights.canReadRoles && details.value.hrAccess !== null ? (
        <HrAccessSection
          key={`${employee.id}:${details.value.hrAccess}`} // a new employee or a change of access closes the confirmation
          employee={employee}
          hasAccess={details.value.hrAccess}
          rights={rights}
          busy={busy}
          onGrant={onGrant}
          onRevoke={onRevoke}
        />
      ) : null}
    </Card>
  )
}

function InvitationSection({
  employee,
  invitations,
  busy,
  onInvite,
  onCancel,
}: {
  employee: EmployeeOut
  invitations: InvitationOut[]
  busy: Action | 'refresh' | null
  onInvite: () => void
  onCancel: (invitationId: string) => void
}) {
  const latest = invitations[0] ?? null // newest first (the backend's order)
  const open = latest !== null && OPEN_INVITATION.has(latest.status)
  const sent = latest === null ? null : formatDate(latest.created_at, true)
  const expires = latest === null ? null : formatDate(latest.expires_at, true)
  return (
    <Section title="Onboarding invitation" icon={<MailIcon className="size-4" />}>
      {latest === null ? (
        <p className="text-sm text-slate-600">No invitation has been sent yet.</p>
      ) : (
        <div className="text-sm text-slate-700">
          <p className="font-medium text-slate-900">{INVITATION_STATUS[latest.status] ?? 'Unknown status'}</p>
          <p className="mt-1 wrap-anywhere">
            Sent to {latest.sent_to_email}
            {sent !== null ? ` on ${sent}` : ''}.
          </p>
          {latest.status === 'pending' && expires !== null ? <p className="mt-1">The link works until {expires}.</p> : null}
        </div>
      )}
      {employee.status === 'invited' || open ? (
        <div className="mt-4 flex flex-wrap gap-3">
          {employee.status === 'invited' ? (
            <Button onClick={onInvite} busy={busy === 'invite'} busyLabel="Sending…">
              {latest === null ? 'Send invitation' : 'Send a new invitation'}
            </Button>
          ) : null}
          {open ? (
            <Button variant="secondary" onClick={() => onCancel(latest.id)} busy={busy === 'cancel_invitation'} busyLabel="Revoking…">
              Revoke invitation
            </Button>
          ) : null}
        </div>
      ) : null}
      {employee.status === 'invited' && latest !== null ? (
        <p className="mt-3 text-sm text-slate-500">A new invitation replaces the previous link.</p>
      ) : null}
    </Section>
  )
}

function HrAccessSection({
  employee,
  hasAccess,
  rights,
  busy,
  onGrant,
  onRevoke,
}: {
  employee: EmployeeOut
  hasAccess: boolean
  rights: ConsoleAccess
  busy: Action | 'refresh' | null
  onGrant: () => void
  onRevoke: () => void
}) {
  const [confirming, setConfirming] = useState(false)
  const self = employee.id === rights.selfId
  const active = employee.status === 'active'

  return (
    <Section title="HR application access" icon={<AppsIcon className="size-4" />}>
      <p className="flex flex-wrap items-center gap-2 text-sm text-slate-700">
        <span>HR application:</span>
        <span
          className={`inline-flex items-center rounded-full px-2.5 py-0.5 text-xs font-medium ring-1 ring-inset ${
            hasAccess ? 'bg-emerald-50 text-emerald-800 ring-emerald-600/20' : 'bg-slate-100 text-slate-700 ring-slate-500/20'
          }`}
        >
          {hasAccess ? 'Access on' : 'No access'}
        </span>
      </p>

      {!rights.canAssignRoles ? (
        <p className="mt-3 text-sm text-slate-500">Only a company administrator can change HR access.</p>
      ) : null}

      {rights.canAssignRoles && self ? (
        <p className="mt-3 text-sm text-slate-500">You can&apos;t change your own access. Another company administrator must do it.</p>
      ) : null}

      {rights.canAssignRoles && !self && !hasAccess ? (
        <div className="mt-4">
          <Button onClick={onGrant} disabled={!active} busy={busy === 'grant'} busyLabel="Giving access…">
            Give HR access
          </Button>
          {!active ? (
            <p className="mt-2 text-sm text-slate-500">
              Only active employees can get HR access. {employee.first_name} must finish setting up their account first.
            </p>
          ) : null}
        </div>
      ) : null}

      {rights.canAssignRoles && !self && hasAccess ? (
        confirming ? (
          <div className="mt-4 rounded-lg border border-red-200 bg-red-50 p-4" role="group" aria-label="Remove HR access?">
            <p className="text-sm text-red-900">
              Remove HR access from {fullName(employee)}? AccessHub also ends all of their sign-in sessions, so they
              are signed out everywhere and must sign in again.
            </p>
            <div className="mt-3 flex flex-wrap gap-3">
              <Button variant="danger" onClick={onRevoke} busy={busy === 'revoke'} busyLabel="Removing access…">
                Remove HR access
              </Button>
              <Button variant="secondary" onClick={() => setConfirming(false)}>
                Cancel
              </Button>
            </div>
          </div>
        ) : (
          <div className="mt-4">
            <Button variant="secondary" onClick={() => setConfirming(true)}>
              Remove HR access…
            </Button>
          </div>
        )
      ) : null}
    </Section>
  )
}
