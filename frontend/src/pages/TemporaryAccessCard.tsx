// Phase 6: "Temporary access" on the account page (basic PAM, ADR-0009).
//
// * You ask for a temporary role for YOURSELF: HR manager or IT administrator (never company administrator), for 15
//   minutes to 4 hours, with a reason. A company administrator - never you - approves it.
// * Whether the role counts, and until when, is decided by the backend with the DATABASE clock on every request. This
//   card only shows the database's answer ("about 25 minutes left"); when that time is up it asks the backend again.
// * Your requests are loaded only when you open the card ("Manage temporary access"), so the account page itself asks
//   the API nothing new. A running role is known without that: /me reports it.
// * Every message is fixed portal text: a backend code only chooses which one.
// * Phase 7 (ADR-0017): instead of a whole role you may ask for SPECIFIC permissions from ONE group (HR or IT). The
//   permissions they need are shown ticked and locked ("required"); the backend adds them itself and stores the final
//   list, and an administrator approves that whole list together - all of it or none. After sending, the card shows
//   the backend's list, never one worked out here.
import { useEffect, useRef, useState, type FormEvent } from 'react'
import {
  FAMILY_LABELS,
  aRole,
  closeReasonLabel,
  durationLabel,
  formatDateTime,
  grantLabel,
  permissionLabel,
  problemNotice,
  roleLabel,
  statusLabel,
  timeLeftLabel,
  type Notice,
} from '../access/labels.ts'
import { askForAccess, endMyRequest, loadMyRequests, refreshMyAccess, type AccessProblem } from '../access/privileged.ts'
import {
  ACCESS_DURATIONS,
  COMPANION_PERMISSIONS,
  PERMISSION_FAMILIES,
  TEMPORARY_ROLES,
  type AccessDuration,
  type AccessRequestCreate,
  type AccessRequestOut,
  type ElevatablePermission,
  type TemporaryRole,
} from '../api/types.ts'
import type { Account } from '../auth/session.ts'
import { Alert } from '../components/Alert.tsx'
import { Button } from '../components/Button.tsx'
import { Card } from '../components/Card.tsx'
import { LockIcon } from '../components/Icons.tsx'
import { Spinner } from '../components/Spinner.tsx'

type View =
  | { status: 'closed' }
  | { status: 'loading' }
  | { status: 'ready'; requests: AccessRequestOut[] }
  | { status: 'problem'; problem: AccessProblem }

const OPEN = new Set(['pending', 'approved'])
const HISTORY_SHOWN = 5
/** The longest a timer waits (browsers cap timers at about 24.8 days; 4 hours is plenty). */
const MAX_WAIT_MS = 4 * 60 * 60 * 1000 + 60_000

export function StatusPill({ status }: { status: string }) {
  const { label, className } = statusLabel(status)
  return (
    <span className={`inline-flex items-center gap-1.5 rounded-full px-2.5 py-0.5 text-xs font-medium ring-1 ring-inset ${className}`}>
      <span aria-hidden="true" className="size-1.5 rounded-full bg-current" />
      {label}
    </span>
  )
}

export function TemporaryAccessCard({ account }: { account: Account }) {
  const [view, setView] = useState<View>({ status: 'closed' })
  const [notice, setNotice] = useState<Notice | null>(null)
  const [busy, setBusy] = useState<'ask' | 'end' | 'check' | null>(null)
  const [kind, setKind] = useState<'role' | 'permissions'>('role')
  const [role, setRole] = useState<TemporaryRole>('hr_manager')
  const [family, setFamily] = useState<TemporaryRole>('hr_manager')
  const [chosen, setChosen] = useState<readonly ElevatablePermission[]>([])
  const [duration, setDuration] = useState<AccessDuration>(30)
  const [reason, setReason] = useState('')
  const mounted = useRef(true)

  async function reload(): Promise<void> {
    const outcome = await loadMyRequests()
    if (!mounted.current) return
    setView(outcome.ok ? { status: 'ready', requests: outcome.value } : { status: 'problem', problem: outcome.problem })
  }

  useEffect(() => {
    mounted.current = true
    return () => {
      mounted.current = false
    }
  }, [])

  const opened = view.status !== 'closed'
  const requests = view.status === 'ready' ? view.requests : []
  const open = requests.find((request) => OPEN.has(request.status)) ?? null
  const history = requests.filter((request) => !OPEN.has(request.status)).slice(0, HISTORY_SHOWN)

  // A running role in the open list: when the DATABASE's time is up, load the list again (the backend, not this timer,
  // ends the role; the header asks /me again by itself - see Layout).
  const runningId = open?.status === 'approved' ? open.id : null
  const secondsLeft = open?.status === 'approved' ? open.seconds_left : null
  useEffect(() => {
    if (runningId === null || secondsLeft === null) return
    const timer = setTimeout(() => {
      void Promise.all([reload(), refreshMyAccess()])
    }, Math.min(secondsLeft * 1000 + 1000, MAX_WAIT_MS))
    return () => clearTimeout(timer)
  }, [runningId, secondsLeft])

  function openCard(): void {
    setView({ status: 'loading' })
    void Promise.all([reload(), refreshMyAccess()]) // something may have been approved or ended meanwhile
  }

  if (view.status === 'problem' && (view.problem === 'forbidden' || view.problem === 'session_ended')) return null

  async function ask(event: FormEvent<HTMLFormElement>): Promise<void> {
    event.preventDefault()
    if (busy !== null) return
    if (kind === 'permissions' && chosen.length === 0) {
      setNotice({ tone: 'warning', title: 'Choose at least one permission', text: 'Tick what you need for your task.' })
      return
    }
    setBusy('ask')
    setNotice(null)
    // Only what you chose: the backend adds the required permissions itself (and refuses anything else).
    const input: AccessRequestCreate =
      kind === 'role'
        ? { role, duration_minutes: duration, reason: reason.trim() }
        : { permissions: [...chosen], duration_minutes: duration, reason: reason.trim() }
    const outcome = await askForAccess(input)
    if (!mounted.current) return
    setBusy(null)
    if (outcome.ok) {
      setReason('')
      setChosen([])
      const sent = outcome.value
      setNotice({
        tone: 'success',
        title: 'Request sent',
        text:
          sent.role !== null
            ? `A company administrator must approve it. Once approved, you are ${aRole(sent.role)} for ${durationLabel(sent.duration_minutes)}.`
            : `A company administrator must approve the whole set. Once approved, you have exactly these permissions for ${durationLabel(sent.duration_minutes)}: ${sent.granted_permissions.map(permissionLabel).join(', ')}.`,
      })
    } else {
      setNotice(problemNotice(outcome.problem))
    }
    await reload()
  }

  async function end(request: AccessRequestOut): Promise<void> {
    if (busy !== null) return
    setBusy('end')
    setNotice(null)
    const outcome = await endMyRequest(request.id)
    if (!mounted.current) return
    setBusy(null)
    if (outcome.ok) {
      setNotice(
        request.status === 'pending'
          ? { tone: 'success', title: 'Request withdrawn', text: 'Nobody can approve it any more.' }
          : { tone: 'success', title: 'Temporary role ended', text: 'It no longer gives you any access.' },
      )
    } else {
      setNotice(problemNotice(outcome.problem))
    }
    await reload()
  }

  async function check(): Promise<void> {
    if (busy !== null) return
    setBusy('check')
    setNotice(null)
    await Promise.all([reload(), refreshMyAccess()])
    if (mounted.current) setBusy(null)
  }

  return (
    <Card
      title="Temporary access"
      description="Ask for an extra role for a short time. A company administrator must approve it."
      icon={<LockIcon className="size-5" />}
    >
      {!opened ? (
        <div className="grid gap-4">
          {account.temporaryRoles.length > 0 ? (
            <ul aria-label="Running now" className="grid gap-1 text-sm text-slate-700">
              {account.temporaryRoles.map((temporary, index) => (
                <li key={`${temporary.role ?? 'permissions'}-${index}`}>
                  {temporary.role !== null ? (
                    <>
                      You are <span className="font-medium">{aRole(temporary.role)}</span>
                    </>
                  ) : (
                    <>
                      You have <span className="font-medium">{temporary.permissions.map(permissionLabel).join(', ')}</span>
                    </>
                  )}{' '}
                  until {formatDateTime(temporary.expiresAt)} ({timeLeftLabel(temporary.secondsLeft)}).
                </li>
              ))}
            </ul>
          ) : (
            <p className="text-sm text-slate-600">
              Need to be an HR manager or IT administrator for a task - or only a few of their permissions? Ask here; it
              ends by itself.
            </p>
          )}
          <div>
            <Button variant="secondary" onClick={openCard}>
              Manage temporary access
            </Button>
          </div>
        </div>
      ) : null}

      {notice ? (
        <div className="mb-4">
          <Alert tone={notice.tone} title={notice.title}>
            {notice.text}
          </Alert>
        </div>
      ) : null}

      {view.status === 'loading' ? (
        <p role="status" className="text-slate-600">
          <Spinner label="Loading your requests…" />
        </p>
      ) : null}

      {view.status === 'problem' ? (
        <div>
          <Alert tone="warning" title="Your requests could not be loaded">
            Please wait a moment, then try again.
          </Alert>
          <div className="mt-3">
            <Button variant="secondary" onClick={() => void reload()}>
              Try again
            </Button>
          </div>
        </div>
      ) : null}

      {open !== null ? <OpenRequest request={open} busy={busy} onEnd={() => void end(open)} onCheck={() => void check()} /> : null}

      {view.status === 'ready' && open === null ? (
        <form onSubmit={(event) => void ask(event)} className="grid gap-4" aria-label="Ask for temporary access">
          <fieldset className="grid gap-2">
            <legend className="text-sm font-medium text-slate-700">What do you need?</legend>
            <div className="flex flex-wrap gap-x-6 gap-y-2">
              <label className="flex items-center gap-2 text-sm text-slate-700">
                <input type="radio" name="access-kind" checked={kind === 'role'} onChange={() => setKind('role')} />
                A whole role
              </label>
              <label className="flex items-center gap-2 text-sm text-slate-700">
                <input type="radio" name="access-kind" checked={kind === 'permissions'} onChange={() => setKind('permissions')} />
                Specific permissions
              </label>
            </div>
          </fieldset>
          {kind === 'permissions' ? (
            <PermissionPicker
              family={family}
              chosen={chosen}
              onFamily={(next) => {
                setFamily(next)
                setChosen((current) => current.filter((name) => PERMISSION_FAMILIES[next].includes(name))) // one group only
              }}
              onChosen={setChosen}
            />
          ) : null}
          <div className="grid gap-4 sm:grid-cols-2">
            {kind === 'role' ? (
              <div className="grid gap-1.5">
                <label htmlFor="access-role" className="text-sm font-medium text-slate-700">
                  Role
                </label>
                <select
                  id="access-role"
                  value={role}
                  onChange={(event) => setRole(event.target.value as TemporaryRole)}
                  className={FIELD}
                >
                  {TEMPORARY_ROLES.map((value) => (
                    <option key={value} value={value} disabled={account.roles.includes(value)}>
                      {roleLabel(value)}
                      {account.roles.includes(value) ? ' (you already have it)' : ''}
                    </option>
                  ))}
                </select>
              </div>
            ) : null}
            <div className="grid gap-1.5">
              <label htmlFor="access-duration" className="text-sm font-medium text-slate-700">
                For how long
              </label>
              <select
                id="access-duration"
                value={duration}
                onChange={(event) => setDuration(Number(event.target.value) as AccessDuration)}
                className={FIELD}
              >
                {ACCESS_DURATIONS.map((minutes) => (
                  <option key={minutes} value={minutes}>
                    {durationLabel(minutes)}
                  </option>
                ))}
              </select>
            </div>
          </div>
          <div className="grid gap-1.5">
            <label htmlFor="access-reason" className="text-sm font-medium text-slate-700">
              Reason
            </label>
            <input
              id="access-reason"
              type="text"
              value={reason}
              onChange={(event) => setReason(event.target.value)}
              minLength={10}
              maxLength={500}
              required
              autoComplete="off"
              aria-describedby="access-reason-help"
              className={FIELD}
            />
            <p id="access-reason-help" className="text-sm text-slate-500">
              Why do you need it? 10 to 500 characters, for example a ticket number. Administrators and the audit log
              will see it.
            </p>
          </div>
          <div>
            <Button type="submit" busy={busy === 'ask'} busyLabel="Sending…">
              Ask for access
            </Button>
          </div>
        </form>
      ) : null}

      {history.length > 0 ? (
        <div className="mt-6 border-t border-slate-200 pt-5">
          <h3 className="text-sm font-semibold text-slate-900">Earlier requests</h3>
          <ul aria-label="Earlier requests" className="mt-2 divide-y divide-slate-200">
            {history.map((request) => (
              <li key={request.id} className="flex flex-wrap items-center justify-between gap-2 py-3 text-sm">
                <span className="text-slate-700">
                  {grantLabel(request)} for {durationLabel(request.duration_minutes)}
                  <span className="text-slate-500"> · asked {formatDateTime(request.requested_at)}</span>
                  {closeReasonLabel(request.close_reason) !== null ? (
                    <span className="text-slate-500"> · {closeReasonLabel(request.close_reason)}</span>
                  ) : null}
                </span>
                <StatusPill status={request.status} />
              </li>
            ))}
          </ul>
        </div>
      ) : null}
    </Card>
  )
}

const FIELD =
  'rounded-lg border border-slate-300 bg-white px-3 py-2 text-slate-900 shadow-sm focus-visible:border-indigo-600 focus-visible:outline-2 focus-visible:outline-offset-0 focus-visible:outline-indigo-600'

function OpenRequest({
  request,
  busy,
  onEnd,
  onCheck,
}: {
  request: AccessRequestOut
  busy: 'ask' | 'end' | 'check' | null
  onEnd: () => void
  onCheck: () => void
}) {
  const running = request.status === 'approved'
  const until = formatDateTime(running ? request.expires_at : request.pending_until)
  return (
    <section aria-label={running ? 'Your temporary role' : 'Your open request'} className="rounded-lg border border-slate-200 p-4">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <p className="font-medium text-slate-900">
          {grantLabel(request)} for {durationLabel(request.duration_minutes)}
        </p>
        <StatusPill status={request.status} />
      </div>
      {request.permissions !== null ? (
        <ul aria-label="Requested permissions" className="mt-2 grid gap-1 text-sm text-slate-700">
          {request.permissions.map((name) => (
            <li key={name}>
              {permissionLabel(name)} <span className="font-mono text-xs text-slate-500">{name}</span>
            </li>
          ))}
        </ul>
      ) : null}
      <p className="mt-2 text-sm text-slate-700 wrap-anywhere">Reason: {request.reason}</p>
      {running ? (
        <p className="mt-2 text-sm text-slate-700">
          Approved by {request.decided_by_name ?? 'a company administrator'}. It ends at {until}
          {request.seconds_left !== null ? ` (${timeLeftLabel(request.seconds_left)})` : ''}.
        </p>
      ) : (
        <p className="mt-2 text-sm text-slate-700">
          A company administrator must approve it. If nobody decides, it expires at {until}.
        </p>
      )}
      <div className="mt-4 flex flex-wrap gap-3">
        <Button variant="secondary" onClick={onEnd} busy={busy === 'end'} busyLabel={running ? 'Ending…' : 'Withdrawing…'}>
          {running ? 'End it now' : 'Withdraw request'}
        </Button>
        {!running ? (
          <Button variant="secondary" onClick={onCheck} busy={busy === 'check'} busyLabel="Checking…">
            Check again
          </Button>
        ) : null}
      </div>
    </section>
  )
}

/** The permissions a chosen list needs as well (the backend adds exactly these), each with who needs it. */
function requiredBy(chosen: readonly ElevatablePermission[]): Map<ElevatablePermission, ElevatablePermission[]> {
  const needed = new Map<ElevatablePermission, ElevatablePermission[]>()
  for (const name of chosen) {
    for (const companion of COMPANION_PERMISSIONS[name] ?? []) {
      if (!chosen.includes(companion)) needed.set(companion, [...(needed.get(companion) ?? []), name])
    }
  }
  return needed
}

function PermissionPicker({
  family,
  chosen,
  onFamily,
  onChosen,
}: {
  family: TemporaryRole
  chosen: readonly ElevatablePermission[]
  onFamily: (family: TemporaryRole) => void
  onChosen: (chosen: readonly ElevatablePermission[]) => void
}) {
  const required = requiredBy(chosen)
  const offered = PERMISSION_FAMILIES[family]
  const total = offered.filter((name) => chosen.includes(name) || required.has(name))
  return (
    <div className="grid gap-4 rounded-lg border border-slate-200 p-4">
      <fieldset className="grid gap-2">
        <legend className="text-sm font-medium text-slate-700">Permission group</legend>
        <p className="text-sm text-slate-500">One group per request: HR and IT permissions cannot be mixed.</p>
        <div className="flex flex-wrap gap-x-6 gap-y-2">
          {TEMPORARY_ROLES.map((value) => (
            <label key={value} className="flex items-center gap-2 text-sm text-slate-700">
              <input type="radio" name="permission-family" checked={family === value} onChange={() => onFamily(value)} />
              {FAMILY_LABELS[value]}
            </label>
          ))}
        </div>
      </fieldset>
      <fieldset className="grid gap-2">
        <legend className="text-sm font-medium text-slate-700">{FAMILY_LABELS[family]}</legend>
        <ul className="grid gap-2">
          {offered.map((name) => {
            const neededBy = required.get(name)
            return (
              <li key={name} className="text-sm">
                <label className="flex items-start gap-2 text-slate-700">
                  <input
                    type="checkbox"
                    className="mt-1"
                    checked={chosen.includes(name) || neededBy !== undefined}
                    disabled={neededBy !== undefined}
                    onChange={(event) =>
                      onChosen(event.target.checked ? [...chosen, name] : chosen.filter((other) => other !== name))
                    }
                  />
                  <span>
                    {permissionLabel(name)} <span className="font-mono text-xs text-slate-500">{name}</span>
                    {neededBy !== undefined ? (
                      <span className="block text-xs text-violet-800">
                        Required - added automatically, because {neededBy.map(permissionLabel).join(' and ')} needs it
                      </span>
                    ) : null}
                  </span>
                </label>
              </li>
            )
          })}
        </ul>
      </fieldset>
      <div role="group" aria-label="You will receive" className="rounded-lg bg-slate-50 p-3 text-sm text-slate-700">
        <p className="font-medium text-slate-900">You will receive exactly:</p>
        {total.length > 0 ? (
          <ul className="mt-1 grid gap-0.5">
            {total.map((name) => (
              <li key={name}>
                {permissionLabel(name)}
                <span className="text-slate-500">{required.has(name) ? ' (required)' : ' (you chose it)'}</span>
              </li>
            ))}
          </ul>
        ) : (
          <p className="mt-1 text-slate-500">Nothing yet - tick at least one permission.</p>
        )}
        <p className="mt-2 text-slate-600">
          A company administrator reviews and approves the complete set together - all of it or none of it. Nothing is
          added later.
        </p>
      </div>
    </div>
  )
}
