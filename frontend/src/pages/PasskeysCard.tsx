// Step 3.7: "Your passkeys" on the account page (docs/phase-3-design.md section 8b).
//
// * Listing goes through the backend, which asks Keycloak (the owner of every passkey) live; only a label and a date are
//   shown - never an id or anything from the device.
// * "Add a passkey" runs Keycloak's OWN registration ceremony (kc_action); coming back, the list is loaded again and the
//   backend records the new passkey and e-mails the owner.
// * "Remove" needs a sign-in under 5 minutes old (step-up): if the backend asks for it, the person confirms with their
//   passkey and removes it again. The last passkey cannot be removed (also enforced by the backend).
import { useEffect, useState } from 'react'
import { loadMyPasskeys, removePasskey, type Passkey, type PasskeyProblem } from '../account/passkeys.ts'
import { SignInButton } from '../auth/SignInButton.tsx'
import { ACCOUNT_PATH } from '../auth/session.ts'
import { Alert } from '../components/Alert.tsx'
import { Button } from '../components/Button.tsx'
import { Card } from '../components/Card.tsx'
import { KeyIcon } from '../components/Icons.tsx'
import { Spinner } from '../components/Spinner.tsx'

type View = { status: 'loading' } | { status: 'ready'; passkeys: Passkey[] } | { status: 'problem'; problem: PasskeyProblem }
type Notice = PasskeyProblem | 'removed' | null

const NOTICES: Record<Exclude<Notice, null | 'session_ended'>, { tone: 'success' | 'warning' | 'error'; title: string; text: string }> = {
  removed: { tone: 'success', title: 'Passkey removed', text: 'That device can no longer sign you in. We have sent you an e-mail about it.' },
  step_up: {
    tone: 'warning',
    title: "Please confirm it's you",
    text: 'For your security, removing a passkey needs a sign-in from the last 5 minutes. Confirm with your passkey, then remove it again.',
  },
  last_passkey: { tone: 'warning', title: "You can't remove your only passkey", text: 'Add another passkey first.' },
  not_found: { tone: 'warning', title: 'That passkey is already gone', text: 'The list below is up to date.' },
  unavailable: { tone: 'warning', title: "AccessHub can't be reached right now", text: 'Please wait a moment, then try again.' },
  failed: { tone: 'error', title: 'Something went wrong', text: 'Please try again. If this keeps happening, contact your IT team.' },
}

function addedOn(iso: string | null): string | null {
  if (iso === null) return null
  const date = new Date(iso)
  return Number.isNaN(date.getTime()) ? null : new Intl.DateTimeFormat(undefined, { dateStyle: 'long' }).format(date)
}

export function PasskeysCard() {
  const [view, setView] = useState<View>({ status: 'loading' })
  const [notice, setNotice] = useState<Notice>(null)
  const [confirming, setConfirming] = useState<string | null>(null)
  const [removing, setRemoving] = useState(false)

  async function reload(): Promise<void> {
    const outcome = await loadMyPasskeys()
    setView(outcome.ok ? { status: 'ready', passkeys: outcome.value } : { status: 'problem', problem: outcome.problem })
  }

  useEffect(() => {
    let active = true
    void loadMyPasskeys().then((outcome) => {
      if (!active) return
      setView(outcome.ok ? { status: 'ready', passkeys: outcome.value } : { status: 'problem', problem: outcome.problem })
    })
    return () => {
      active = false
    }
  }, [])

  async function remove(id: string): Promise<void> {
    setRemoving(true)
    setNotice(null)
    const outcome = await removePasskey(id)
    setRemoving(false)
    setConfirming(null)
    if (outcome.ok) {
      setNotice('removed')
    } else {
      setNotice(outcome.problem)
      if (outcome.problem !== 'not_found') return
    }
    await reload()
  }

  const shown = notice === null || notice === 'session_ended' ? null : NOTICES[notice]
  return (
    <Card
      title="Your passkeys"
      description="The devices that can sign you in to AccessHub."
      icon={<KeyIcon className="size-5" />}
    >
      {shown ? (
        <div className="mb-4">
          <Alert tone={shown.tone} title={shown.title}>
            {shown.text}
          </Alert>
          {notice === 'step_up' ? (
            <div className="mt-3">
              <SignInButton returnTo={ACCOUNT_PATH} reauthenticate>
                Confirm with your passkey
              </SignInButton>
            </div>
          ) : null}
        </div>
      ) : null}

      {view.status === 'loading' ? (
        <p role="status" className="text-slate-600">
          <Spinner label="Loading your passkeys…" />
        </p>
      ) : null}

      {view.status === 'problem' && view.problem !== 'session_ended' ? (
        <div>
          <Alert tone="warning" title="Your passkeys could not be loaded">
            Please wait a moment, then try again.
          </Alert>
          <div className="mt-3">
            <Button variant="secondary" onClick={() => void reload()}>
              Try again
            </Button>
          </div>
        </div>
      ) : null}

      {view.status === 'ready' && view.passkeys.length === 0 ? (
        <p className="rounded-lg border border-dashed border-slate-300 px-4 py-6 text-center text-sm text-slate-600">
          No passkeys are registered for your account. Use &ldquo;Add a passkey&rdquo; below to register one.
        </p>
      ) : null}

      {view.status === 'ready' && view.passkeys.length > 0 ? (
        <ul aria-label="Your passkeys" className="divide-y divide-slate-200">
          {view.passkeys.map((passkey) => {
            const label = passkey.label ?? 'Unnamed passkey'
            const added = addedOn(passkey.createdAt)
            return (
              <li key={passkey.id} className="flex flex-wrap items-center justify-between gap-3 py-4 first:pt-0 last:pb-0">
                <div className="flex items-center gap-3">
                  <span aria-hidden="true" className="flex size-9 shrink-0 items-center justify-center rounded-lg bg-slate-100 text-slate-600">
                    <KeyIcon className="size-5" />
                  </span>
                  <div>
                    <p className="font-medium text-slate-900">{label}</p>
                    {added !== null ? <p className="text-sm text-slate-500">Added {added}</p> : null}
                  </div>
                </div>
                {view.passkeys.length > 1 ? (
                  confirming === passkey.id ? (
                    <div className="flex flex-wrap items-center gap-2" role="group" aria-label={`Remove ${label}?`}>
                      <span className="text-sm text-slate-700">This device will no longer sign you in.</span>
                      <Button variant="danger" onClick={() => void remove(passkey.id)} busy={removing} busyLabel="Removing…">
                        Remove passkey
                      </Button>
                      <Button variant="secondary" onClick={() => setConfirming(null)}>
                        Cancel
                      </Button>
                    </div>
                  ) : (
                    <Button variant="secondary" onClick={() => setConfirming(passkey.id)} aria-label={`Remove ${label}`}>
                      Remove
                    </Button>
                  )
                ) : null}
              </li>
            )
          })}
        </ul>
      ) : null}

      {view.status === 'ready' ? (
        <>
          {view.passkeys.length === 1 ? (
            <p className="mt-3 text-sm text-slate-600">
              This is your only passkey. Add another one before you can remove it.
            </p>
          ) : null}
          <div className="mt-5 border-t border-slate-200 pt-5">
            <SignInButton returnTo={ACCOUNT_PATH} addPasskey variant="secondary">
              Add a passkey
            </SignInButton>
          </div>
        </>
      ) : null}
    </Card>
  )
}
