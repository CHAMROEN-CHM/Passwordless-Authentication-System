// /account - the signed-in employee's own account, built ONLY from the AccessHub API's /me answer (src/auth/session.ts).
// Never from ID-token claims, the address or browser storage. No internal ids and no token are rendered; every message
// is fixed portal text (the backend's 409 codes choose a message, they are never displayed).
import { useEffect, useRef, useSyncExternalStore, type ReactNode } from 'react'
import { formatDateTime, grantLabel } from '../access/labels.ts'
import { SignInButton } from '../auth/SignInButton.tsx'
import {
  ACCOUNT_PATH,
  retryLoadingAccount,
  sessionState,
  signOut,
  subscribeToSession,
  type Account,
} from '../auth/session.ts'
import type { ActivationRefusalCode } from '../api/types.ts'
import { Alert } from '../components/Alert.tsx'
import { Button } from '../components/Button.tsx'
import { Card } from '../components/Card.tsx'
import { IconTile, LockIcon } from '../components/Icons.tsx'
import { PageHeading } from '../components/PageHeading.tsx'
import { Spinner } from '../components/Spinner.tsx'
import { StatusBadge } from '../components/StatusBadge.tsx'
import { PasskeysCard } from './PasskeysCard.tsx'
import { TemporaryAccessCard } from './TemporaryAccessCard.tsx'

/** Decision P6, word for word. */
const PLATFORM_ADMIN_MESSAGE = 'Platform administrator access is not available yet.'

interface Refusal {
  title: string
  text: string
  /** Offer a new sign-in (always with a fresh passkey check): the person can fix this themselves. */
  signInAgain: boolean
}

/** One fixed message per 409 code of POST /api/v1/activation (backend/app/services/activation.py). */
const REFUSALS: Readonly<Record<ActivationRefusalCode, Refusal>> = {
  invitation_not_redeemed: {
    title: 'Accept your invitation first',
    text: 'Open the link in your AccessHub invitation e-mail and click Continue. Then sign in again.',
    signInAgain: false,
  },
  activation_window_expired: {
    title: 'The time to finish setting up your account has run out',
    text: 'An account must be finished within 30 minutes of accepting the invitation. Ask your HR team to send you a new invitation.',
    signInAgain: false,
  },
  sign_in_again: {
    title: 'Please sign in once more',
    text: 'To finish setting up your account, AccessHub needs a sign-in made after you accepted your invitation. Sign in again with your passkey.',
    signInAgain: true,
  },
  passkey_missing: {
    title: 'Create your passkey first',
    text: 'Your account has no passkey yet. Open the passkey set-up e-mail, create your passkey, then sign in again.',
    signInAgain: true,
  },
  account_needs_review: {
    title: 'Your account needs to be checked',
    text: 'AccessHub could not confirm that this account matches your invitation, so the invitation was closed. Please contact your HR or IT team.',
    signInAgain: false,
  },
}

function formatDate(iso: string | null): string | null {
  if (iso === null) return null
  const date = new Date(iso)
  return Number.isNaN(date.getTime()) ? null : new Intl.DateTimeFormat(undefined, { dateStyle: 'long' }).format(date)
}

function SignOutButton({ variant = 'secondary' }: { variant?: 'primary' | 'secondary' }) {
  return (
    <Button variant={variant} onClick={() => void signOut()}>
      Sign out
    </Button>
  )
}

/** "Ada Lovelace" -> "AL", for the decorative circle beside the profile title (whole characters, never half of one). */
function initials(account: Account): string {
  const first = (name: string) => Array.from(name.trim())[0] ?? ''
  return (first(account.firstName) + first(account.lastName)).toUpperCase()
}

function Actions({ children }: { children: ReactNode }) {
  return <div className="mt-8 flex flex-wrap items-start gap-4">{children}</div>
}

function Working({ title, label }: { title: string; label: string }) {
  return (
    <>
      <PageHeading>{title}</PageHeading>
      <p role="status" className="mt-4 text-slate-600">
        <Spinner label={label} />
      </p>
    </>
  )
}

function Problem({ heading, tone, title, children, actions }: { heading: string; tone: 'error' | 'warning' | 'info'; title: string; children: ReactNode; actions: ReactNode }) {
  return (
    <>
      <PageHeading>{heading}</PageHeading>
      <div className="mt-6">
        <Alert tone={tone} title={title}>
          {children}
        </Alert>
      </div>
      <Actions>{actions}</Actions>
    </>
  )
}

function Detail({ term, children }: { term: string; children: ReactNode }) {
  return (
    <div className="grid gap-1 py-3 sm:grid-cols-3 sm:gap-4">
      <dt className="text-sm font-medium text-slate-600">{term}</dt>
      <dd className="text-slate-900 wrap-anywhere sm:col-span-2">{children}</dd>
    </div>
  )
}

function AccountDetails({ account }: { account: Account }) {
  const activated = formatDate(account.activatedAt)
  const letters = initials(account)
  return (
    <>
      <PageHeading>Your account</PageHeading>
      <p className="mt-3 text-slate-600">
        You are signed in with your passkey. For your security, AccessHub keeps your sign-in only in this tab: reloading
        or closing it signs you out.
      </p>
      <div className="mt-8">
        <Card
          title="Profile"
          description="Your details as your company has recorded them."
          icon={letters ? <span className="text-sm font-semibold">{letters}</span> : undefined}
        >
          <dl className="divide-y divide-slate-200">
            <Detail term="Name">
              {account.firstName} {account.lastName}
            </Detail>
            <Detail term="E-mail">{account.email}</Detail>
            {account.jobTitle !== null ? <Detail term="Job title">{account.jobTitle}</Detail> : null}
            <Detail term="Company">{account.companyName}</Detail>
            <Detail term="Status">
              <StatusBadge status={account.status} />
            </Detail>
            {activated !== null ? <Detail term="Active since">{activated}</Detail> : null}
            <Detail term="Roles">
              {account.roles.length > 0 ? (
                <ul aria-label="Your roles" className="flex flex-wrap gap-2">
                  {account.roles.map((role) => (
                    <li
                      key={role}
                      className="rounded-md bg-slate-100 px-2 py-1 font-mono text-xs text-slate-700 ring-1 ring-slate-200 ring-inset"
                    >
                      {role}
                    </li>
                  ))}
                </ul>
              ) : (
                'No roles yet'
              )}
            </Detail>
            {account.temporaryRoles.length > 0 ? (
              <Detail term="Temporary roles">
                <ul aria-label="Your temporary roles" className="grid gap-1">
                  {account.temporaryRoles.map((temporary, index) => (
                    <li key={`${temporary.role ?? 'permissions'}-${index}`} className="text-sm">
                      <span className="font-medium">{grantLabel(temporary)}</span>
                      <span className="text-slate-600"> until {formatDateTime(temporary.expiresAt)}</span>
                    </li>
                  ))}
                </ul>
              </Detail>
            ) : null}
          </dl>
        </Card>
      </div>
      <div className="mt-6">
        <PasskeysCard />
      </div>
      <div className="mt-6">
        <TemporaryAccessCard account={account} />
      </div>
      <Actions>
        <SignOutButton />
      </Actions>
    </>
  )
}

export function AccountPage() {
  const session = useSyncExternalStore(subscribeToSession, sessionState)
  const region = useRef<HTMLDivElement>(null)
  const shown = useRef(session.status)

  // The view changes without a navigation (loading -> account, or -> a problem): move focus to the new heading, so
  // keyboard and screen-reader users are not left on a button that has disappeared.
  useEffect(() => {
    if (shown.current === session.status) return
    shown.current = session.status
    region.current?.querySelector<HTMLElement>('h1')?.focus()
  }, [session.status])

  return (
    <div ref={region} className="mx-auto max-w-2xl">
      {view(session)}
    </div>
  )
}

function view(session: ReturnType<typeof sessionState>): ReactNode {
  switch (session.status) {
    case 'signed_out':
      return (
        <>
          <div className="mb-5">
            <IconTile size="lg">
              <LockIcon className="size-6" />
            </IconTile>
          </div>
          <PageHeading>Sign in to see your account</PageHeading>
          <p className="mt-3 text-slate-600">
            Sign in with your passkey: your fingerprint, face or device PIN. AccessHub keeps your sign-in only in this
            tab, so after a reload you sign in again.
          </p>
          <Actions>
            <SignInButton returnTo={ACCOUNT_PATH} />
          </Actions>
        </>
      )
    case 'loading':
      return <Working title="Your account" label="Loading your account…" />
    case 'activating':
      return <Working title="Finishing your account set-up" label="Finishing your account set-up…" />
    case 'signing_out':
      return <Working title="Signing you out" label="Signing you out…" />
    case 'signed_in':
      return <AccountDetails account={session.account} />
    case 'platform_admin':
      return (
        <Problem heading="Platform administrator" tone="info" title={PLATFORM_ADMIN_MESSAGE} actions={<SignOutButton variant="primary" />}>
          The portal&apos;s employee pages are for company employees. Sign out to end your session.
        </Problem>
      )
    case 'activation_refused': {
      const refusal = REFUSALS[session.reason]
      return (
        <Problem
          heading="Your account is not ready yet"
          tone="warning"
          title={refusal.title}
          actions={
            <>
              {refusal.signInAgain ? (
                <SignInButton returnTo={ACCOUNT_PATH} reauthenticate>
                  Sign in again
                </SignInButton>
              ) : null}
              <SignOutButton variant={refusal.signInAgain ? 'secondary' : 'primary'} />
            </>
          }
        >
          {refusal.text}
        </Problem>
      )
    }
    case 'access_denied':
      return (
        <Problem heading="Access denied" tone="error" title="Your account can't use AccessHub right now" actions={<SignOutButton variant="primary" />}>
          If you think this is a mistake, please contact your HR or IT team.
        </Problem>
      )
    case 'expired':
      return (
        <Problem
          heading="Your session has ended"
          tone="info"
          title="Please sign in again"
          actions={<SignInButton returnTo={ACCOUNT_PATH}>Sign in again</SignInButton>}
        >
          For your security you were signed out after 30 minutes without activity, or because your sign-in could not be
          renewed.
        </Problem>
      )
    case 'unavailable':
      return (
        <Problem
          heading="Your account"
          tone="warning"
          title="AccessHub can't be reached right now"
          actions={
            <>
              <Button onClick={() => void retryLoadingAccount()}>Try again</Button>
              <SignOutButton />
            </>
          }
        >
          Please wait a moment, then try again.
        </Problem>
      )
    case 'failed':
      return (
        <Problem
          heading="Something went wrong"
          tone="error"
          title="AccessHub could not load your account"
          actions={
            <>
              <SignInButton returnTo={ACCOUNT_PATH}>Sign in again</SignInButton>
              <SignOutButton />
            </>
          }
        >
          Please sign in again. If this keeps happening, contact your IT team.
        </Problem>
      )
  }
}
