// The one "Sign in" button. Every sign-in in the portal goes through session.signIn(): while the browser is being sent
// to Keycloak, EVERY sign-in button is busy and further clicks start nothing. A failure shows one fixed sentence.
import { useState, useSyncExternalStore, type ReactNode } from 'react'
import { Button } from '../components/Button.tsx'
import { ACCOUNT_PATH, signIn, signInPending, subscribeToSession } from './session.ts'

interface SignInButtonProps {
  /** Where to come back to after signing in (an internal path). */
  returnTo?: string
  /** Ask Keycloak for a fresh passkey check even if its own session is still open. */
  reauthenticate?: boolean
  /** Step 3.7: after signing in, Keycloak runs its own ceremony to add a passkey. */
  addPasskey?: boolean
  variant?: 'primary' | 'secondary'
  children?: ReactNode
}

export function SignInButton({
  returnTo = ACCOUNT_PATH,
  reauthenticate = false,
  addPasskey = false,
  variant,
  children = 'Sign in',
}: SignInButtonProps) {
  const pending = useSyncExternalStore(subscribeToSession, signInPending)
  const [failed, setFailed] = useState(false)

  async function onClick() {
    setFailed(false)
    const options = addPasskey ? { reauthenticate, addPasskey } : { reauthenticate }
    if ((await signIn(returnTo, options)) === 'failed') setFailed(true)
  }

  return (
    <div className="flex flex-col items-start gap-3">
      <Button variant={variant} onClick={() => void onClick()} busy={pending} busyLabel="Opening the sign-in page…">
        {children}
      </Button>
      {failed ? (
        <p role="alert" className="text-sm text-red-700">
          AccessHub couldn&apos;t open the sign-in page. Please wait a moment, then try again.
        </p>
      ) : null}
    </div>
  )
}
