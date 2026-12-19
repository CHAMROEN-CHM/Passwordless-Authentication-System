import { useSyncExternalStore } from 'react'
import { SignInButton } from '../auth/SignInButton.tsx'
import { ACCOUNT_PATH, hasSession, sessionState, subscribeToSession } from '../auth/session.ts'
import { buttonClassName } from '../components/buttonStyles.ts'
import { AppsIcon, IconTile, LockIcon, ShieldCheckIcon } from '../components/Icons.tsx'
import { Link } from '../components/Link.tsx'
import { PageHeading } from '../components/PageHeading.tsx'

const PLANNED_FEATURES = [
  { title: 'Passkey sign-in', detail: 'Phishing-resistant login with WebAuthn. No passwords.', Icon: ShieldCheckIcon },
  { title: 'Single sign-on', detail: 'One login for connected apps through OpenID Connect.', Icon: AppsIcon },
  {
    title: 'Access control',
    detail: 'Roles checked on every request, kept separate per company, with an audit trail.',
    Icon: LockIcon,
  },
] as const

/** The employee's path through the portal, as it really works (invitation -> passkey -> sign-in). */
const HOW_IT_WORKS = [
  { title: 'Accept your invitation', detail: 'Open the personal link in your invitation e-mail and click Continue.' },
  { title: 'Create your passkey', detail: 'Follow the set-up e-mail and use your fingerprint, face or device PIN.' },
  { title: 'Sign in', detail: 'Sign in here with your passkey. There is no password to remember.' },
] as const

export function LandingPage() {
  const session = useSyncExternalStore(subscribeToSession, sessionState)

  return (
    <>
      <section className="max-w-3xl">
        <p className="inline-flex rounded-full bg-indigo-50 px-3 py-1 text-xs font-semibold text-indigo-700 ring-1 ring-indigo-600/20 ring-inset">
          Employee self-service portal
        </p>
        <div className="mt-5">
          <PageHeading large>Passwordless identity and access for your company</PageHeading>
        </div>
        <p className="mt-4 max-w-2xl text-lg leading-relaxed text-slate-600">
          Accept your employee invitation, sign in with a passkey, see your profile and manage your registered passkeys.
          A passkey is your fingerprint, face or device PIN. No passwords.
        </p>

        <div className="mt-8">
          {hasSession(session) ? (
            <Link to={ACCOUNT_PATH} className={buttonClassName('primary')}>
              Go to your account
            </Link>
          ) : (
            <>
              <SignInButton returnTo={ACCOUNT_PATH}>Sign in with your passkey</SignInButton>
              <p className="mt-4 text-sm text-slate-500">New employee? Start with the personal link in your invitation e-mail.</p>
            </>
          )}
        </div>
      </section>

      <ul className="mt-14 grid gap-4 sm:grid-cols-3" aria-label="Planned features">
        {PLANNED_FEATURES.map(({ title, detail, Icon }) => (
          <li key={title} className="rounded-xl border border-slate-200 bg-white p-6 shadow-sm">
            <IconTile>
              <Icon className="size-5" />
            </IconTile>
            <h2 className="mt-4 font-semibold text-slate-900">{title}</h2>
            <p className="mt-1.5 text-sm leading-relaxed text-slate-600">{detail}</p>
          </li>
        ))}
      </ul>

      <section aria-labelledby="how-it-works" className="mt-14 border-t border-slate-200 pt-10">
        <h2 id="how-it-works" className="text-lg font-semibold text-slate-900">
          How it works
        </h2>
        <ol className="mt-6 grid gap-6 sm:grid-cols-3">
          {HOW_IT_WORKS.map(({ title, detail }, index) => (
            <li key={title} className="flex gap-4">
              <span
                aria-hidden="true"
                className="flex size-8 shrink-0 items-center justify-center rounded-full bg-indigo-600 text-sm font-semibold text-white"
              >
                {index + 1}
              </span>
              <div>
                <p className="font-medium text-slate-900">{title}</p>
                <p className="mt-1 text-sm leading-relaxed text-slate-600">{detail}</p>
              </div>
            </li>
          ))}
        </ol>
      </section>
    </>
  )
}
