// Phase 6: temporary access in the admin console (basic PAM, ADR-0009) - for company administrators.
// Phase 7 (ADR-0017): a request may be for specific permissions instead of a whole role. It is shown with its STORED
// list - exactly what approving it gives (the backend added any required permission before storing it); the portal
// never works the list out itself.
//
// * "Temporary access requests": the company's pending requests and the temporary roles running now. Approve (needs a
//   passkey sign-in from the last 5 minutes - step-up), reject, or end a running role early.
// * "Privileged activity" (E6, read-only): the workflow's own events and every action done WITH a temporary role, each
//   naming the exact request that allowed it.
// * Buttons are hidden only to spare people a refusal: the backend (and the database) refuse a decision on your own
//   request, a decision by anyone but an active company administrator, and an approval without a fresh sign-in.
import { useEffect, useRef, useState, type ReactNode } from 'react'
import {
  aRole,
  actionLabel,
  durationLabel,
  formatDateTime,
  grantLabel,
  permissionLabel,
  problemNotice,
  requestRef,
  roleLabel,
  timeLeftLabel,
  type Notice,
} from '../access/labels.ts'
import { decide, loadAccessRights, loadActivity, loadOpenRequests, type AccessProblem, type AccessRights } from '../access/privileged.ts'
import { ADMIN_PATH } from '../admin/employees.ts'
import type { AccessDecision } from '../api/endpoints.ts'
import type { AccessRequestOut, PrivilegedActivityOut } from '../api/types.ts'
import { SignInButton } from '../auth/SignInButton.tsx'
import { Alert } from '../components/Alert.tsx'
import { Button } from '../components/Button.tsx'
import { Card } from '../components/Card.tsx'
import { LockIcon, ShieldCheckIcon } from '../components/Icons.tsx'
import { Spinner } from '../components/Spinner.tsx'
import { StatusPill } from './TemporaryAccessCard.tsx'

type Load<T> = { status: 'loading' } | { status: 'ready'; value: T } | { status: 'problem'; problem: AccessProblem }
type Busy = { id: string; decision: AccessDecision } | 'refresh' | null

/** After these answers the lists no longer match the backend: load them again. */
const RELOAD_AFTER: ReadonlySet<AccessProblem> = new Set([
  'not_found',
  'conflict',
  'access_request_expired',
  'access_request_not_pending',
  'access_not_running',
  'requester_not_active',
  'access_already_covered',
  'access_decision_refused',
])

function toLoad<T>(outcome: { ok: true; value: T } | { ok: false; problem: AccessProblem }): Load<T> {
  return outcome.ok ? { status: 'ready', value: outcome.value } : { status: 'problem', problem: outcome.problem }
}

export function PrivilegedAccessPanel() {
  const [rights, setRights] = useState<Load<AccessRights>>({ status: 'loading' })
  const [requests, setRequests] = useState<Load<AccessRequestOut[]>>({ status: 'loading' })
  const [activity, setActivity] = useState<Load<PrivilegedActivityOut[]>>({ status: 'loading' })
  const [notice, setNotice] = useState<Notice | null>(null)
  const [stepUp, setStepUp] = useState(false)
  const [busy, setBusy] = useState<Busy>(null)
  const [onlyRequest, setOnlyRequest] = useState<string | null>(null)
  const mounted = useRef(true)
  const running = useRef(false)

  async function reload(current: AccessRights): Promise<void> {
    const [open, events] = await Promise.all([
      current.canDecide ? loadOpenRequests() : Promise.resolve(null),
      current.canReadActivity ? loadActivity() : Promise.resolve(null),
    ])
    if (!mounted.current) return
    if (open !== null) setRequests(toLoad(open))
    if (events !== null) setActivity(toLoad(events))
  }

  useEffect(() => {
    mounted.current = true
    void (async () => {
      const outcome = await loadAccessRights()
      if (!mounted.current) return
      setRights(toLoad(outcome))
      if (outcome.ok) await reload(outcome.value)
    })()
    return () => {
      mounted.current = false
    }
  }, [])

  if (rights.status !== 'ready') return null // the console above already explains a problem with the session
  const allowed = rights.value
  if (!allowed.canDecide && !allowed.canReadActivity) return null

  async function act(request: AccessRequestOut, decision: AccessDecision): Promise<void> {
    if (running.current) return
    running.current = true
    setBusy({ id: request.id, decision })
    setNotice(null)
    setStepUp(false)
    const outcome = await decide(request.id, decision).finally(() => {
      running.current = false
    })
    if (!mounted.current) return
    setBusy(null)
    if (outcome.ok) {
      const done = outcome.value
      const who = done.requester_name
      const texts: Record<AccessDecision, Notice> =
        done.role !== null
          ? {
              approve: {
                tone: 'success',
                title: 'Temporary role approved',
                text: `${who} is ${aRole(done.role)} until ${formatDateTime(done.expires_at)}. It ends by itself; you can end it earlier here.`,
              },
              reject: { tone: 'success', title: 'Request rejected', text: `${who} did not get the ${roleLabel(done.role)} role.` },
              revoke: { tone: 'success', title: 'Temporary role ended', text: `${who} is no longer ${aRole(done.role)}.` },
            }
          : {
              approve: {
                tone: 'success',
                title: 'Temporary permissions approved',
                text: `${who} has exactly these permissions until ${formatDateTime(done.expires_at)}: ${permissionList(done.granted_permissions)}. They end by themselves; you can end them earlier here.`,
              },
              reject: { tone: 'success', title: 'Request rejected', text: `${who} did not get the requested permissions.` },
              revoke: { tone: 'success', title: 'Temporary permissions ended', text: `${who} no longer has these temporary permissions.` },
            }
      setNotice(texts[decision])
      await reload(allowed)
      return
    }
    if (outcome.problem === 'session_ended') return // the console shows "Your session has ended"
    setNotice(problemNotice(outcome.problem))
    if (outcome.problem === 'step_up') setStepUp(true)
    if (RELOAD_AFTER.has(outcome.problem)) await reload(allowed)
  }

  async function refresh(): Promise<void> {
    if (running.current) return
    running.current = true
    setBusy('refresh')
    setNotice(null)
    setStepUp(false)
    await reload(allowed).finally(() => {
      running.current = false
    })
    if (mounted.current) setBusy(null)
  }

  const open = requests.status === 'ready' ? requests.value : []
  const pending = open.filter((request) => request.status === 'pending')
  const runningNow = open.filter((request) => request.status === 'approved')
  const events = activity.status === 'ready' ? activity.value : []
  const shownEvents = onlyRequest === null ? events : events.filter((event) => belongsTo(event, onlyRequest))

  return (
    <div className="mt-10 grid gap-6">
      <div className="flex flex-wrap items-end justify-between gap-4 border-t border-slate-200 pt-8">
        <div>
          <h2 className="text-xl font-semibold tracking-tight text-slate-900">Temporary access</h2>
          <p className="mt-2 max-w-2xl text-slate-600">
            Employees can ask to be an HR manager or IT administrator for a short time. Approve only what is needed: it
            ends by itself, and everything done with it is recorded.
          </p>
        </div>
        <Button variant="secondary" onClick={() => void refresh()} busy={busy === 'refresh'} busyLabel="Refreshing…">
          Refresh requests
        </Button>
      </div>

      {notice ? (
        <div>
          <Alert tone={notice.tone} title={notice.title}>
            {notice.text}
          </Alert>
          {stepUp ? (
            <div className="mt-3">
              <SignInButton returnTo={ADMIN_PATH} reauthenticate>
                Confirm with your passkey
              </SignInButton>
            </div>
          ) : null}
        </div>
      ) : null}

      {allowed.canDecide ? (
        <Card
          title="Temporary access requests"
          description="Waiting for a decision, and temporary roles running now."
          icon={<LockIcon className="size-5" />}
        >
          <Loading load={requests} label="Loading requests…" what="The requests" onRetry={() => void refresh()} />
          {requests.status === 'ready' && open.length === 0 ? (
            <p className="rounded-lg border border-dashed border-slate-300 px-4 py-6 text-center text-sm text-slate-600">
              No open requests and no temporary roles running.
            </p>
          ) : null}
          {pending.length > 0 ? (
            <RequestList label="Waiting for a decision">
              {pending.map((request) => (
                <RequestItem key={request.id} request={request}>
                  {request.employee_id === allowed.selfId ? (
                    <p className="text-sm text-slate-600">Your own request: another company administrator must decide it.</p>
                  ) : (
                    <>
                      <Button
                        onClick={() => void act(request, 'approve')}
                        busy={isBusy(busy, request.id, 'approve')}
                        busyLabel="Approving…"
                        aria-label={`Approve ${request.requester_name}'s request`}
                      >
                        Approve
                      </Button>
                      <Button
                        variant="secondary"
                        onClick={() => void act(request, 'reject')}
                        busy={isBusy(busy, request.id, 'reject')}
                        busyLabel="Rejecting…"
                        aria-label={`Reject ${request.requester_name}'s request`}
                      >
                        Reject
                      </Button>
                    </>
                  )}
                </RequestItem>
              ))}
            </RequestList>
          ) : null}
          {runningNow.length > 0 ? (
            <RequestList label="Running now">
              {runningNow.map((request) => (
                <RequestItem key={request.id} request={request}>
                  {request.employee_id === allowed.selfId ? (
                    <p className="text-sm text-slate-600">Your own temporary role: end it on your account page.</p>
                  ) : (
                    <Button
                      variant="danger"
                      onClick={() => void act(request, 'revoke')}
                      busy={isBusy(busy, request.id, 'revoke')}
                      busyLabel="Ending…"
                      aria-label={`End ${request.requester_name}'s temporary role now`}
                    >
                      End it now
                    </Button>
                  )}
                </RequestItem>
              ))}
            </RequestList>
          ) : null}
        </Card>
      ) : null}

      {allowed.canReadActivity ? (
        <Card
          title="Privileged activity"
          description="Requests, decisions, and every action done with a temporary role. Read-only."
          icon={<ShieldCheckIcon className="size-5" />}
        >
          <Loading load={activity} label="Loading activity…" what="The activity" onRetry={() => void refresh()} />
          {onlyRequest !== null ? (
            <div className="mb-3 flex flex-wrap items-center gap-3 text-sm text-slate-700">
              <span>
                Showing request <span className="font-mono">{requestRef(onlyRequest)}</span> only.
              </span>
              <Button variant="secondary" onClick={() => setOnlyRequest(null)}>
                Show everything
              </Button>
            </div>
          ) : null}
          {activity.status === 'ready' && shownEvents.length === 0 ? (
            <p className="rounded-lg border border-dashed border-slate-300 px-4 py-6 text-center text-sm text-slate-600">
              No privileged activity yet.
            </p>
          ) : null}
          {shownEvents.length > 0 ? (
            <ol aria-label="Privileged activity" className="divide-y divide-slate-200">
              {shownEvents.map((event) => (
                <ActivityItem key={event.id} event={event} onOnly={onlyRequest === null ? setOnlyRequest : null} />
              ))}
            </ol>
          ) : null}
        </Card>
      ) : null}
    </div>
  )
}

function isBusy(busy: Busy, id: string, decision: AccessDecision): boolean {
  return busy !== null && busy !== 'refresh' && busy.id === id && busy.decision === decision
}

function Loading<T>({ load, label, what, onRetry }: { load: Load<T>; label: string; what: string; onRetry: () => void }) {
  if (load.status === 'loading') {
    return (
      <p role="status" className="text-slate-600">
        <Spinner label={label} />
      </p>
    )
  }
  if (load.status === 'problem' && load.problem !== 'session_ended') {
    return (
      <div className="mb-3">
        <Alert tone="warning" title={`${what} could not be loaded`}>
          Please wait a moment, then try again.
        </Alert>
        <div className="mt-3">
          <Button variant="secondary" onClick={onRetry}>
            Try again
          </Button>
        </div>
      </div>
    )
  }
  return null
}

function RequestList({ label, children }: { label: string; children: ReactNode }) {
  return (
    <section aria-label={label} className="mt-2 first:mt-0">
      <h3 className="text-sm font-semibold text-slate-900">{label}</h3>
      <ul className="mt-2 divide-y divide-slate-200">{children}</ul>
    </section>
  )
}

function RequestItem({ request, children }: { request: AccessRequestOut; children: ReactNode }) {
  const running = request.status === 'approved'
  return (
    <li className="grid gap-3 py-4">
      <div className="flex flex-wrap items-start justify-between gap-2">
        <div className="min-w-0">
          <p className="font-medium text-slate-900 wrap-anywhere">
            {request.requester_name} <span className="font-normal text-slate-500">· {request.requester_email}</span>
          </p>
          <p className="text-sm text-slate-700">
            {grantLabel(request)} for {durationLabel(request.duration_minutes)}
            <span className="text-slate-500">
              {' '}
              · ref. <span className="font-mono">{requestRef(request.id)}</span>
            </span>
          </p>
        </div>
        <StatusPill status={request.status} />
      </div>
      {request.permissions !== null ? (
        <p className="text-sm text-slate-700 wrap-anywhere">
          <span className="font-medium">Exactly these permissions, approved together:</span> {permissionList(request.permissions)}
        </p>
      ) : null}
      <p className="text-sm text-slate-700 wrap-anywhere">Reason: {request.reason}</p>
      <p className="text-sm text-slate-500">
        {running
          ? `Approved by ${request.decided_by_name ?? 'a company administrator'}; ends at ${formatDateTime(request.expires_at)}${
              request.seconds_left !== null ? ` (${timeLeftLabel(request.seconds_left)})` : ''
            }.`
          : `Asked ${formatDateTime(request.requested_at)}; expires undecided at ${formatDateTime(request.pending_until)}.`}
      </p>
      <div className="flex flex-wrap items-center gap-3">{children}</div>
    </li>
  )
}

/** The same rule as the backend's `access_request_id` filter: done under the request, or about it. */
function belongsTo(event: PrivilegedActivityOut, requestId: string): boolean {
  return (
    event.access_request_id === requestId ||
    (event.target_type === 'privileged_access_request' && event.target_id === requestId)
  )
}

function ActivityItem({ event, onOnly }: { event: PrivilegedActivityOut; onOnly: ((id: string) => void) | null }) {
  const actor = event.actor_type === 'system' ? 'AccessHub (automatic)' : (event.actor_name ?? 'Unknown')
  // Done under one temporary role, ABOUT another request (e.g. an HR manager on a temporary role suspends someone,
  // which ends that person's own temporary role): name both, so neither can be mistaken for the other.
  const about =
    event.target_type === 'privileged_access_request' &&
    event.target_id !== null &&
    event.target_id !== event.access_request_id
      ? event.target_id
      : null
  return (
    <li className="grid gap-1 py-3 text-sm">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <span className="font-medium text-slate-900">{actionLabel(event.action)}</span>
        <span className="text-slate-500">{formatDateTime(event.occurred_at)}</span>
      </div>
      <p className="text-slate-700">
        By {actor}
        {event.outcome !== 'success' ? <span className="font-medium text-red-700"> · {event.outcome}</span> : null}
        {event.reason !== null ? <span className="text-slate-500"> · {event.reason}</span> : null}
      </p>
      {event.access_request_id !== null ? (
        <div className="flex flex-wrap items-center gap-2">
          {event.under_temporary_role ? (
            <span className="rounded-full bg-violet-50 px-2 py-0.5 text-xs font-medium text-violet-800 ring-1 ring-violet-600/20 ring-inset">
              {event.role !== null ? `With a temporary role: ${roleLabel(event.role)}` : 'With temporary permissions'}
              {event.permission !== null ? ` · ${permissionLabel(event.permission)} (${event.permission})` : ''}
            </span>
          ) : null}
          <span className="text-slate-500">
            Request <span className="font-mono">{requestRef(event.access_request_id)}</span>
          </span>
          {about !== null ? (
            <span className="text-slate-500">
              About request <span className="font-mono">{requestRef(about)}</span>
            </span>
          ) : null}
          {onOnly !== null ? (
            <button
              type="button"
              onClick={() => onOnly(event.access_request_id as string)}
              className="rounded text-indigo-700 underline-offset-2 hover:underline focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-indigo-600"
            >
              Show only this request
            </button>
          ) : null}
        </div>
      ) : null}
    </li>
  )
}

/** "Add employees (employee:create), ..." - every name as the backend stored it, with its plain label. */
function permissionList(names: readonly string[]): string {
  return names.map((name) => `${permissionLabel(name)} (${name})`).join(', ')
}
