// /auth/callback - where Keycloak sends the browser back after the passkey sign-in. The work is done by
// signInFromCallback() (src/auth/session.ts), which starts the tab's session ONLY from step 3's verified result (code
// exchange + independent ID-token verification, at most once per page load). This page only shows the status,
// continues to the stored return path, or shows a fixed message. Nothing from Keycloak, the address or a token is ever
// rendered.
import { useEffect, useRef, useState } from 'react'
import { SignInButton } from '../auth/SignInButton.tsx'
import type { CallbackFailure } from '../auth/callback.ts'
import { ACCOUNT_PATH, signInFromCallback } from '../auth/session.ts'
import { Alert } from '../components/Alert.tsx'
import { buttonClassName } from '../components/buttonStyles.ts'
import { Link } from '../components/Link.tsx'
import { PageHeading } from '../components/PageHeading.tsx'
import { Spinner } from '../components/Spinner.tsx'
import { navigate } from '../router.ts'

const FAILURES: Record<Exclude<CallbackFailure, 'no_sign_in'>, { title: string; text: string }> = {
  not_completed: {
    title: 'Sign-in was not completed',
    text: 'You may have cancelled it, or it took too long. Please sign in again.',
  },
  invalid: {
    title: 'This sign-in could not be completed safely',
    text: 'It could not be verified, or this sign-in link was already used. Please sign in again.',
  },
  unavailable: {
    title: "AccessHub can't reach the sign-in service right now",
    text: 'Please wait a few minutes, then sign in again.',
  },
}

/** The callback page's column: the same width as the other single-task pages. */
const COLUMN = 'mx-auto max-w-2xl'

export function CallbackPage() {
  const [failure, setFailure] = useState<CallbackFailure | null>(null)
  const region = useRef<HTMLDivElement>(null)

  useEffect(() => {
    let active = true
    void signInFromCallback().then((outcome) => {
      if (!active) return // StrictMode's first run, or the person already left the page
      if (outcome.ok) navigate(outcome.returnTo, { replace: true }) // Back never returns to the callback
      else setFailure(outcome.failure)
    })
    return () => {
      active = false
    }
  }, [])

  // The heading changes without a navigation: move keyboard and screen-reader focus to it.
  useEffect(() => {
    if (failure !== null) region.current?.querySelector<HTMLElement>('h1')?.focus()
  }, [failure])

  if (failure === null) {
    return (
      <div ref={region} className={COLUMN}>
        <PageHeading>Signing you in</PageHeading>
        <p role="status" className="mt-4 text-slate-600">
          <Spinner label="Checking your sign-in…" />
        </p>
      </div>
    )
  }

  if (failure === 'no_sign_in') {
    // K21: e.g. Keycloak's "Back to application" link after setting up a passkey. Nothing was signed in and nothing
    // is wrong; the same clean-up as any failure has already happened.
    return (
      <div ref={region} className={COLUMN}>
        <PageHeading>Sign in to continue</PageHeading>
        <div className="mt-6">
          <Alert tone="info" title="There is no sign-in to finish here">
            If you have just set up your passkey, you can now sign in with it.
          </Alert>
        </div>
        <div className="mt-8 flex flex-wrap items-start gap-4">
          <SignInButton returnTo={ACCOUNT_PATH}>Sign in</SignInButton>
          <Link to="/" className={buttonClassName('secondary')}>
            Go to the start page
          </Link>
        </div>
      </div>
    )
  }

  const { title, text } = FAILURES[failure]
  return (
    <div ref={region} className={COLUMN}>
      <PageHeading>Sign-in could not be completed</PageHeading>
      <div className="mt-6">
        <Alert tone="error" title={title}>
          {text}
        </Alert>
      </div>
      <div className="mt-8 flex flex-wrap items-start gap-4">
        <SignInButton returnTo={ACCOUNT_PATH}>Sign in again</SignInButton>
        <Link to="/" className={buttonClassName('secondary')}>
          Go to the start page
        </Link>
      </div>
    </div>
  )
}
