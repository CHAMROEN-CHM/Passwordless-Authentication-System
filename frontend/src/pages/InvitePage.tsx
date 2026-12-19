// /invite - the page the invitation e-mail links to. The token itself never reaches this component:
// captureInvitationFromUrl() (main.tsx) holds it, and the "Continue" click asks that module to send it.
// Every message below is fixed portal text; nothing from the server or the URL is ever rendered.
import { useEffect, useRef, useSyncExternalStore, type ReactNode } from 'react'
import { SignInButton } from '../auth/SignInButton.tsx'
import { ACCOUNT_PATH } from '../auth/session.ts'
import { Alert } from '../components/Alert.tsx'
import { Button } from '../components/Button.tsx'
import { Card } from '../components/Card.tsx'
import { IconTile, MailIcon } from '../components/Icons.tsx'
import { PageHeading } from '../components/PageHeading.tsx'
import { Steps, type Step } from '../components/Steps.tsx'
import {
  invitationLink,
  redeemCapturedInvitation,
  redemptionState,
  subscribeToRedemption,
  type RedeemResult,
} from '../invitation/capture.ts'

/** Keycloak's passkey set-up link lifetime (backend/app/services/redemption.py, SETUP_LINK_LIFESPAN). */
const SETUP_LINK_MINUTES = 10

const ACCEPT = 'Accept the invitation'
const CREATE = 'Create your passkey'
const SIGN_IN = 'Sign in to AccessHub'

function NextSteps({ steps }: { steps: readonly Step[] }) {
  return (
    <div className="mt-6">
      <Card title="Your progress">
        <Steps label="Your next steps" steps={steps} />
      </Card>
    </div>
  )
}

/** The e-mail icon above the heading of the "open your link" screens. */
function MailTile() {
  return (
    <div className="mb-5">
      <IconTile size="lg">
        <MailIcon className="size-6" />
      </IconTile>
    </div>
  )
}

function Help({ children }: { children: ReactNode }) {
  return <p className="mt-6 text-sm text-slate-600">{children}</p>
}

/**
 * Sign-in after an invitation step. It always asks Keycloak for a fresh passkey check: the backend finishes the set-up
 * only with a sign-in made after the invitation was accepted (otherwise it answers "sign_in_again").
 */
function SignInToFinish({ children = 'Sign in' }: { children?: ReactNode }) {
  return (
    <div className="mt-6">
      <SignInButton returnTo={ACCOUNT_PATH} reauthenticate>
        {children}
      </SignInButton>
    </div>
  )
}

function MissingLink() {
  return (
    <>
      <MailTile />
      <PageHeading>Open the link from your invitation e-mail</PageHeading>
      <p className="mt-3 text-slate-600">
        This page only works with the personal link in your AccessHub invitation e-mail. Open that link again.
      </p>
      <Help>Has your invitation expired? Ask your HR team to send you a new one.</Help>
    </>
  )
}

function IncompleteLink() {
  return (
    <>
      <MailTile />
      <PageHeading>This invitation link is incomplete</PageHeading>
      <p className="mt-3 text-slate-600">
        Part of the link seems to be missing. Click the link in your invitation e-mail, or copy the whole link
        into the address bar.
      </p>
      <Help>Still not working? Ask your HR team to send you a new invitation.</Help>
    </>
  )
}

function CheckEmail() {
  return (
    <>
      <PageHeading>Check your e-mail</PageHeading>
      <div className="mt-6">
        <Alert tone="success" title="Invitation accepted">
          We have sent you a second e-mail with a link to create your passkey. That link works once, for{' '}
          {SETUP_LINK_MINUTES} minutes.
        </Alert>
      </div>
      <NextSteps
        steps={[
          { label: ACCEPT, state: 'done' },
          { label: CREATE, state: 'current' },
          { label: SIGN_IN, state: 'upcoming' },
        ]}
      />
      <div className="mt-6">
        <Card title="What to do now">
          <ol className="list-decimal space-y-2 pl-5 text-slate-700 marker:font-semibold marker:text-indigo-700">
            <li>Open the passkey set-up e-mail and follow its link.</li>
            <li>Create your passkey with your fingerprint, face or device PIN.</li>
            <li>
              When the page says &ldquo;Your account has been updated&rdquo;, come back to AccessHub and sign in with
              your passkey.
            </li>
          </ol>
          <SignInToFinish>I have created my passkey: sign in</SignInToFinish>
        </Card>
      </div>
      <Help>
        No e-mail after a few minutes? Check your spam folder. If the set-up link has expired, ask your HR team to
        send you a new invitation.
      </Help>
    </>
  )
}

function SignIn() {
  return (
    <>
      <PageHeading>Sign in to finish</PageHeading>
      <div className="mt-6">
        <Alert tone="success" title="Invitation accepted">
          A passkey is already set up for your account. Sign in with it to finish setting up your account.
        </Alert>
      </div>
      <NextSteps
        steps={[
          { label: ACCEPT, state: 'done' },
          { label: CREATE, state: 'done' },
          { label: SIGN_IN, state: 'current' },
        ]}
      />
      <SignInToFinish />
    </>
  )
}

/** The message shown above the "Continue" button after an unsuccessful click. */
function Problem({ result }: { result: RedeemResult }) {
  switch (result) {
    case 'invalid':
      return (
        <>
          <Alert tone="error" title="This invitation link is no longer valid">
            <p>Invitation links work only once and only for a limited time, and HR can cancel them.</p>
            <p className="mt-2">
              If you already have a passkey for AccessHub, you don&apos;t need this link any more: just sign in.
            </p>
            <p className="mt-2">
              If you already clicked Continue, look for the passkey set-up e-mail we sent you. Otherwise, ask your HR
              team to send you a new invitation.
            </p>
          </Alert>
          <SignInToFinish />
        </>
      )
    case 'rate_limited':
      return (
        <Alert tone="warning" title="Too many attempts">
          Please wait a minute, then click Continue again.
        </Alert>
      )
    case 'unavailable':
      return (
        <Alert tone="warning" title="AccessHub can't be reached right now">
          Please wait a few minutes, then click Continue again.
        </Alert>
      )
    default: // 'failed', and 'no_token' (the token was already used up or forgotten)
      return (
        <Alert tone="error" title="Something went wrong">
          Open the link from your invitation e-mail again. If this keeps happening, contact your HR team.
        </Alert>
      )
  }
}

/** Results after which "Continue" is offered again: the token was kept for exactly this retry. */
const RETRYABLE: ReadonlySet<RedeemResult> = new Set(['rate_limited', 'unavailable'])

export function InvitePage() {
  const link = invitationLink() // how the page was opened; fixed for this page load
  // The outcome lives in the capture module, not in this component: leaving /invite inside the portal and
  // coming back shows the same screen, and an answer that arrives while away is not lost.
  const { sending, result } = useSyncExternalStore(subscribeToRedemption, redemptionState)
  const region = useRef<HTMLDivElement>(null)
  const shown = useRef(result)

  // Finding L1 (3.6.2 review): when an answer replaces the screen without a navigation, Continue - which had focus -
  // disappears. Move focus to the heading so keyboard and screen-reader users start at the new content. (After a
  // retryable failure Continue stays, keeps its focus, and the alert announces itself.)
  useEffect(() => {
    if (shown.current === result) return
    shown.current = result
    if (result !== null && !RETRYABLE.has(result)) region.current?.querySelector<HTMLElement>('h1')?.focus()
  }, [result])

  return (
    <div ref={region} className="mx-auto max-w-2xl">
      {invitationView(link, sending, result, onContinue)}
    </div>
  )
}

/** The ONLY place a request is started: an explicit click. Nothing is sent when the page opens. */
function onContinue() {
  void redeemCapturedInvitation() // never rejects; the outcome arrives through redemptionState()
}

function invitationView(
  link: ReturnType<typeof invitationLink>,
  sending: boolean,
  result: RedeemResult | null,
  continueClicked: () => void,
): ReactNode {
  if (result === 'check_email') return <CheckEmail />
  if (result === 'sign_in') return <SignIn />
  if (result === null && link === 'missing') return <MissingLink />
  if (result === null && link === 'incomplete') return <IncompleteLink />

  const canContinue = result === null || RETRYABLE.has(result)
  return (
    <>
      <PageHeading>You&apos;re invited to AccessHub</PageHeading>
      <p className="mt-3 text-slate-600">
        Your company uses AccessHub to sign you in with a passkey (your fingerprint, face or device PIN) instead of
        a password.
      </p>

      {result !== null ? (
        <div className="mt-6">
          <Problem result={result} />
        </div>
      ) : null}

      {canContinue ? (
        <div className="mt-8">
          <Card title="Accept your invitation" icon={<MailIcon className="size-5" />}>
            <p className="text-slate-700">Click Continue to accept your invitation. Nothing happens until you do.</p>
            <div className="mt-5">
              <Button onClick={continueClicked} busy={sending} busyLabel="Checking your invitation…">
                Continue
              </Button>
            </div>
          </Card>
        </div>
      ) : null}
    </>
  )
}
