import { ADMIN_PATH } from './admin/employees.ts'
import { CALLBACK_PATH } from './auth/oidc.ts'
import { ACCOUNT_PATH } from './auth/session.ts'
import { ErrorBoundary } from './components/ErrorBoundary.tsx'
import { Layout } from './components/Layout.tsx'
import { INVITE_PATH } from './invitation/capture.ts'
import { AccountPage } from './pages/AccountPage.tsx'
import { AdminPage } from './pages/AdminPage.tsx'
import { CallbackPage } from './pages/CallbackPage.tsx'
import { InvitePage } from './pages/InvitePage.tsx'
import { LandingPage } from './pages/LandingPage.tsx'
import { NotFoundPage } from './pages/NotFoundPage.tsx'
import { matchRoute, usePathname, type Route } from './router.ts'

// Exact paths only. /account is protected by the page itself: without a session in this tab it shows only a sign-in
// prompt, and everything it shows about the person comes from the AccessHub API (/me), never from a token.
const ROUTES: readonly Route[] = [
  { path: '/', title: 'Welcome', render: () => <LandingPage /> },
  { path: INVITE_PATH, title: 'Your invitation', render: () => <InvitePage /> },
  { path: CALLBACK_PATH, title: 'Signing in', render: () => <CallbackPage /> },
  { path: ACCOUNT_PATH, title: 'Your account', render: () => <AccountPage /> },
  // Phase 5: protected the same way; what it may show and do is decided by the API (/me permissions), never here.
  { path: ADMIN_PATH, title: 'Admin console', render: () => <AdminPage /> },
]

function App() {
  const pathname = usePathname()
  const route = matchRoute(ROUTES, pathname)

  return (
    <Layout title={route?.title ?? 'Page not found'}>
      {/* A new boundary per page: a crash on one page does not stick after navigating away. */}
      <ErrorBoundary key={pathname}>{route ? route.render() : <NotFoundPage />}</ErrorBoundary>
    </Layout>
  )
}

export default App
