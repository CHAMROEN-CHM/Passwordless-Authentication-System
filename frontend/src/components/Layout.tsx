import { useEffect, useRef, useSyncExternalStore, type ReactNode } from 'react'
import { grantLabel, roleLabel } from '../access/labels.ts'
import { ADMIN_PATH, showsConsoleLink } from '../admin/employees.ts'
import { ACCOUNT_PATH, hasSession, refreshAccount, sessionState, subscribeToSession } from '../auth/session.ts'
import { usePathname } from '../router.ts'
import { ShieldCheckIcon } from './Icons.tsx'
import { Link } from './Link.tsx'

interface LayoutProps {
  /** The page title, shown in the browser tab as "<title> · AccessHub". */
  title: string
  children: ReactNode
}

/** The longest a timer waits (the longest temporary role is 4 hours). */
const MAX_WAIT_MS = 4 * 60 * 60 * 1000 + 60_000

const NAV_LINK = [
  'rounded-lg px-3 py-2 text-sm font-medium text-slate-700 hover:bg-slate-100 hover:text-slate-900',
  'aria-[current=page]:bg-indigo-50 aria-[current=page]:text-indigo-700',
  'focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-indigo-600',
].join(' ')

export function Layout({ title, children }: LayoutProps) {
  const pathname = usePathname()
  const session = useSyncExternalStore(subscribeToSession, sessionState)
  const mainRef = useRef<HTMLElement>(null)
  const previousPathname = useRef(pathname)
  // Phase 5: the console link only for roles that can use it (hiding it is a courtesy; the API decides access).
  // Phase 6/7 (Stage 7.6): a running temporary grant counts by the PERMISSIONS /me listed for it - a whole role or
  // specific permissions alike - and only if they unlock a console function (src/admin/employees.ts). When it ends,
  // /me is asked again (below, or after a refusal) and the link goes; the backend re-checks on every request anyway.
  const temporary = session.status === 'signed_in' ? session.account.temporaryRoles : []
  const temporaryRoles = temporary.flatMap((t) => (t.role !== null ? [t.role] : []))
  const showConsole = session.status === 'signed_in' && showsConsoleLink(session.account)

  useEffect(() => {
    document.title = `${title} · AccessHub`
  }, [title])

  // Phase 6: when the soonest temporary role's time (by the DATABASE clock, as /me said) is up, ask /me again, so the
  // badge and the console link disappear. Display only: the backend already stopped counting the role by itself.
  const soonest = temporary.length > 0 ? Math.min(...temporary.map((t) => t.secondsLeft)) : null
  useEffect(() => {
    if (soonest === null) return
    const timer = setTimeout(() => void refreshAccount(), Math.min(soonest * 1000 + 1000, MAX_WAIT_MS))
    return () => clearTimeout(timer)
  }, [soonest])

  // After an in-page navigation (not on the first load), move focus to the new page's heading, so keyboard
  // and screen-reader users start reading the new page instead of staying on the old link.
  useEffect(() => {
    if (previousPathname.current === pathname) return
    previousPathname.current = pathname
    mainRef.current?.querySelector<HTMLElement>('h1')?.focus()
  }, [pathname])

  return (
    <div className="min-h-screen bg-slate-50 text-slate-900 antialiased">
      <header className="border-b border-slate-200 bg-white">
        <div className="mx-auto flex max-w-5xl items-center justify-between gap-4 px-4 py-3 sm:px-6">
          <Link
            to="/"
            className="flex items-center gap-2.5 rounded-lg focus-visible:outline-2 focus-visible:outline-offset-4 focus-visible:outline-indigo-600"
          >
            <span aria-hidden="true" className="flex size-8 items-center justify-center rounded-lg bg-indigo-600 text-white shadow-sm">
              <ShieldCheckIcon className="size-5" />
            </span>
            <span className="text-lg font-semibold tracking-tight text-slate-900">AccessHub</span>
          </Link>
          <div className="flex items-center gap-3">
            {/* Only while this tab has a session: the account page is the one page that needs it. */}
            {hasSession(session) ? (
              <nav aria-label="Main" className="flex items-center gap-1">
                <Link to={ACCOUNT_PATH} current={pathname === ACCOUNT_PATH} className={NAV_LINK}>
                  Your account
                </Link>
                {showConsole ? (
                  <Link to={ADMIN_PATH} current={pathname === ADMIN_PATH} className={NAV_LINK}>
                    Admin console
                  </Link>
                ) : null}
              </nav>
            ) : null}
            {temporary.length > 0 ? (
              <Link
                to={ACCOUNT_PATH}
                className="rounded-full bg-violet-50 px-2.5 py-1 text-xs font-medium text-violet-800 ring-1 ring-violet-600/20 ring-inset focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-indigo-600"
              >
                {temporary.every((t) => t.role !== null)
                  ? `Temporary role: ${temporaryRoles.map(roleLabel).join(', ')}`
                  : `Temporary: ${temporary.map((t) => grantLabel(t).replace(' specific ', ' ')).join(', ')}`}
              </Link>
            ) : null}
            <span className="hidden rounded-full bg-amber-50 px-2.5 py-1 text-xs font-medium text-amber-800 ring-1 ring-amber-600/20 ring-inset sm:inline-flex">
              Development build
            </span>
          </div>
        </div>
      </header>

      <main ref={mainRef} className="mx-auto max-w-5xl px-4 py-10 sm:px-6 sm:py-14">
        {children}
      </main>
    </div>
  )
}
