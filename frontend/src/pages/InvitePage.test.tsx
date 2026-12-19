// The invitation journey through the WHOLE portal (router, page, capture module, API client), with only
// fetch() replaced. StrictMode is on, as in main.tsx, so effects run twice: still no request may be sent
// before "Continue" is clicked.
import { act, fireEvent, render, screen } from '@testing-library/react'
import { StrictMode } from 'react'
import { afterEach, beforeEach, describe, expect, it, vi, type Mock } from 'vitest'

// Real token shape (43 URL-safe characters), obviously fake and low-entropy (nothing for the secret scanner).
const TOKEN = `fake-invitation-token_${'0'.repeat(21)}`
const START_PAGE_HEADING = 'Passwordless identity and access for your company'

let fetchMock: Mock<(input: URL, init: RequestInit) => Promise<Response>>
let navigate: (path: string) => void

function json(status: number, body: unknown): Response {
  return new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json' } })
}

/** A message from the server that the portal must never display: it shows only its own fixed text. */
function serverText(label: string): string {
  return `SERVER-TEXT-${label}-must-never-be-shown`
}

function expectNotShown(text: string) {
  expect(document.body.textContent).not.toContain(text)
  expect(document.body.innerHTML).not.toContain(text)
}

/** Opens the address as a fresh page load: main.tsx's capture step, then the app. */
async function open(address: string) {
  window.history.replaceState(null, '', address)
  vi.resetModules()
  const { captureInvitationFromUrl } = await import('../invitation/capture.ts')
  captureInvitationFromUrl()
  const { default: App } = await import('../App.tsx')
  navigate = (await import('../router.ts')).navigate // the same module instance the app uses
  const view = render(
    <StrictMode>
      <App />
    </StrictMode>,
  )
  await act(async () => {}) // let every effect (twice, StrictMode) run
  return view
}

function continueButton() {
  return screen.getByRole('button', { name: 'Continue' })
}

async function clickContinue() {
  await act(async () => {
    fireEvent.click(continueButton())
  })
}

function heading() {
  return screen.getByRole('heading', { level: 1 })
}

function expectTokenNowhere() {
  expect(document.body.innerHTML).not.toContain(TOKEN)
  expect(document.title).not.toContain(TOKEN)
  expect(window.location.href).not.toContain(TOKEN)
}

/** Leaves /invite inside the portal (as an in-app link would): to the start page, without a page load. */
async function leave() {
  await act(async () => navigate('/'))
  expect(heading()).toHaveTextContent(START_PAGE_HEADING)
}

/** The browser's Back button: back to /invite, without a page load (the same capture module). */
async function comeBack() {
  await act(async () => {
    // jsdom moves through history in a later task: wait for its popstate event, not for a fixed delay.
    const arrived = new Promise((resolve) => window.addEventListener('popstate', resolve, { once: true }))
    window.history.back()
    await arrived
  })
  expect(window.location.pathname).toBe('/invite')
  expect(window.location.hash).toBe('')
}

beforeEach(() => {
  // By default a request NEVER gets an answer. A request sent by mistake (for example when the page opens) then
  // stays pending, the one-request-at-a-time guard holds, and the test fails on its assertion at once. A fetch()
  // that failed instantly instead would let such a bug retry in a tight loop that starves the test's timeout.
  fetchMock = vi.fn(() => new Promise<Response>(() => {}))
  vi.stubGlobal('fetch', fetchMock)
})

afterEach(() => {
  vi.unstubAllGlobals()
  vi.doUnmock('../auth/oidc.ts')
  window.history.replaceState(null, '', '/')
})

let signInCalls: unknown[][]

/** Replaces leaving for Keycloak with a recorder (jsdom cannot navigate). Call BEFORE open(). */
function recordSignIns() {
  signInCalls = []
  vi.doMock('../auth/oidc.ts', async (original) => ({
    ...(await original<typeof import('../auth/oidc.ts')>()),
    startSignIn: vi.fn((...args: unknown[]) => {
      signInCalls.push(args)
      return new Promise<void>(() => {}) // the browser leaves
    }),
  }))
}

describe('/invite with a valid-looking link', () => {
  // Bounded: if a broken page left something waiting forever, this test fails after 2 seconds instead of 5.
  it('explains the invitation and sends NOTHING when the page opens; Continue then sends exactly one request', { timeout: 2_000 }, async () => {
    await open(`/invite#${TOKEN}`)

    expect(fetchMock, 'a request was sent when the page opened, before any click').not.toHaveBeenCalled()
    expect(heading()).toHaveTextContent("You're invited to AccessHub")
    expect(screen.getByText(/Click Continue to accept your invitation\. Nothing happens until you do\./)).toBeInTheDocument()
    expect(continueButton()).toBeEnabled()
    expect(document.title).toBe('Your invitation · AccessHub')
    expect(window.location.href).toBe(`${window.location.origin}/invite`)
    expectTokenNowhere()

    await clickContinue() // the default fake fetch() never answers, so the request stays open
    expect(fetchMock).toHaveBeenCalledTimes(1)
    expect(fetchMock.mock.calls[0][1].body).toBe(JSON.stringify({ token: TOKEN }))
    expect(screen.getByRole('button', { name: /Checking your invitation/ })).toHaveAttribute('aria-disabled', 'true')
    expectTokenNowhere()
  })

  it('marks Continue busy while sending, keeps keyboard focus on it, and a second click sends no second request', async () => {
    let answer!: (response: Response) => void
    fetchMock.mockReturnValue(new Promise<Response>((resolve) => (answer = resolve)))
    await open(`/invite#${TOKEN}`)

    continueButton().focus()
    await clickContinue()
    const busy = screen.getByRole('button', { name: /Checking your invitation/ })
    expect(busy).toHaveAttribute('aria-disabled', 'true')
    expect(busy).toHaveAttribute('aria-busy', 'true')
    expect(document.activeElement, 'the busy button lost keyboard focus').toBe(busy)
    await act(async () => {
      fireEvent.click(busy)
    })
    expect(fetchMock).toHaveBeenCalledTimes(1)

    await act(async () => answer(json(200, { next_step: 'check_email' })))
    expect(heading()).toHaveTextContent('Check your e-mail')
  })

  it('check_email: says to open the passkey set-up e-mail, and shows the steps', async () => {
    fetchMock.mockResolvedValue(json(200, { next_step: 'check_email' }))
    await open(`/invite#${TOKEN}`)
    await clickContinue()

    expect(fetchMock.mock.calls[0][1].body).toBe(JSON.stringify({ token: TOKEN }))
    expect(heading()).toHaveTextContent('Check your e-mail')
    expect(screen.getByRole('status')).toHaveTextContent(/Invitation accepted.*works once, for 10 minutes/)
    const steps = screen.getByRole('list', { name: 'Your next steps' })
    expect(steps.querySelector('[aria-current="step"]')).toHaveTextContent('Create your passkey')
    expect(screen.getByText(/Your account has been updated/)).toBeInTheDocument()
    expect(screen.queryByRole('button', { name: 'Continue' })).toBeNull()
    expectTokenNowhere()
  })

  it('sign_in: says a passkey already exists and that signing in is the next step', async () => {
    fetchMock.mockResolvedValue(json(200, { next_step: 'sign_in' }))
    await open(`/invite#${TOKEN}`)
    await clickContinue()

    expect(heading()).toHaveTextContent('Sign in to finish')
    expect(screen.getByRole('status')).toHaveTextContent(/A passkey is already set up for your account/)
    const steps = screen.getByRole('list', { name: 'Your next steps' })
    expect(steps.querySelector('[aria-current="step"]')).toHaveTextContent('Sign in to AccessHub')
    expect(screen.queryByRole('button', { name: 'Continue' })).toBeNull()
  })

  it("410: one message for every invalid link (used, expired, cancelled, unknown), no Continue, never the server's text", async () => {
    fetchMock.mockResolvedValue(json(410, { detail: serverText('410') }))
    await open(`/invite#${TOKEN}`)
    await clickContinue()

    expect(screen.getByRole('alert')).toHaveTextContent('This invitation link is no longer valid')
    expect(screen.getByRole('alert')).toHaveTextContent(/If you already clicked Continue, look for the passkey set-up e-mail/)
    expect(screen.getByRole('alert')).toHaveTextContent(/ask your HR team to send you a new invitation/)
    expect(screen.queryByRole('button', { name: 'Continue' })).toBeNull()
    expectNotShown(serverText('410'))
  })

  it.each([
    ['429', () => Promise.resolve(json(429, { detail: serverText('429') })), serverText('429'), 'Too many attempts', /wait a minute, then click Continue again/],
    ['503', () => Promise.resolve(json(503, { detail: serverText('503') })), serverText('503'), "AccessHub can't be reached right now", /wait a few minutes, then click Continue again/],
    ['a network failure', () => Promise.reject(new TypeError(serverText('network'))), serverText('network'), "AccessHub can't be reached right now", /click Continue again/],
  ])("%s: explains in the portal's own words, keeps Continue, and the retry sends the same token", async (_label, failure, hidden, title, advice) => {
    fetchMock.mockImplementationOnce(failure).mockResolvedValueOnce(json(200, { next_step: 'check_email' }))
    await open(`/invite#${TOKEN}`)
    await clickContinue()

    expect(screen.getByRole('alert')).toHaveTextContent(title)
    expect(screen.getByRole('alert')).toHaveTextContent(advice)
    expectNotShown(hidden)
    await clickContinue()
    expect(heading()).toHaveTextContent('Check your e-mail')
    expect(fetchMock.mock.calls.map(([, init]) => init.body)).toEqual([
      JSON.stringify({ token: TOKEN }),
      JSON.stringify({ token: TOKEN }),
    ])
  })

  it('an answer the portal does not understand: asks to open the link again, no Continue, no server text shown', async () => {
    fetchMock.mockResolvedValue(json(422, { detail: `<b>${serverText('422')}</b>` }))
    await open(`/invite#${TOKEN}`)
    await clickContinue()

    expect(screen.getByRole('alert')).toHaveTextContent('Something went wrong')
    expect(screen.getByRole('alert')).toHaveTextContent(/Open the link from your invitation e-mail again/)
    expectNotShown(serverText('422'))
    expect(screen.queryByRole('button', { name: 'Continue' })).toBeNull()
  })
})

describe('leaving /invite inside the portal and coming back (Back button, no page load)', () => {
  it('after "Check your e-mail": the same next steps, no Continue, nothing sent again', async () => {
    fetchMock.mockResolvedValue(json(200, { next_step: 'check_email' }))
    await open(`/invite#${TOKEN}`)
    await clickContinue()

    await leave()
    await comeBack()
    expect(heading()).toHaveTextContent('Check your e-mail')
    expect(screen.queryByRole('button', { name: 'Continue' })).toBeNull()
    expect(fetchMock).toHaveBeenCalledTimes(1)
    expectTokenNowhere()
  })

  it('after a 410: still "no longer valid", with no Continue', async () => {
    fetchMock.mockResolvedValue(json(410, { detail: serverText('410') }))
    await open(`/invite#${TOKEN}`)
    await clickContinue()

    await leave()
    await comeBack()
    expect(screen.getByRole('alert')).toHaveTextContent('This invitation link is no longer valid')
    expect(screen.queryByRole('button', { name: 'Continue' })).toBeNull()
    expect(fetchMock).toHaveBeenCalledTimes(1)
  })

  it('after a temporary failure: the warning and Continue are still there, and the retry sends the same token', async () => {
    fetchMock.mockResolvedValueOnce(json(503, { detail: serverText('503') })).mockResolvedValueOnce(json(200, { next_step: 'sign_in' }))
    await open(`/invite#${TOKEN}`)
    await clickContinue()

    await leave()
    await comeBack()
    expect(screen.getByRole('alert')).toHaveTextContent("AccessHub can't be reached right now")
    await clickContinue()
    expect(heading()).toHaveTextContent('Sign in to finish')
    expect(fetchMock.mock.calls.map(([, init]) => init.body)).toEqual([
      JSON.stringify({ token: TOKEN }),
      JSON.stringify({ token: TOKEN }),
    ])
  })

  it('leaving while the request runs: coming back shows it still running, then its answer; one request in total', async () => {
    let answer!: (response: Response) => void
    fetchMock.mockReturnValue(new Promise<Response>((resolve) => (answer = resolve)))
    await open(`/invite#${TOKEN}`)
    await clickContinue()

    await leave()
    await comeBack()
    const busy = screen.getByRole('button', { name: /Checking your invitation/ })
    expect(busy).toHaveAttribute('aria-disabled', 'true')
    await act(async () => {
      fireEvent.click(busy)
    })
    await act(async () => answer(json(200, { next_step: 'check_email' })))
    expect(heading()).toHaveTextContent('Check your e-mail')
    expect(fetchMock).toHaveBeenCalledTimes(1)
  })

  it('an answer that arrives while away is shown on coming back', async () => {
    let answer!: (response: Response) => void
    fetchMock.mockReturnValue(new Promise<Response>((resolve) => (answer = resolve)))
    await open(`/invite#${TOKEN}`)
    await clickContinue()

    await leave()
    await act(async () => answer(json(200, { next_step: 'sign_in' })))
    expect(heading()).toHaveTextContent(START_PAGE_HEADING) // still away: the answer does not pull the person back
    await comeBack()
    expect(heading()).toHaveTextContent('Sign in to finish')
    expect(screen.queryByRole('button', { name: 'Continue' })).toBeNull()
    expect(fetchMock).toHaveBeenCalledTimes(1)
  })
})

describe('focus after the answer (finding L1 of the 3.6.2 review)', () => {
  it.each([
    ['check_email', () => json(200, { next_step: 'check_email' }), 'Check your e-mail'],
    ['sign_in', () => json(200, { next_step: 'sign_in' }), 'Sign in to finish'],
    ['410', () => json(410, {}), "You're invited to AccessHub"],
    ['an answer the portal does not understand', () => json(422, {}), "You're invited to AccessHub"],
  ])('%s: Continue disappears, so focus moves to the heading', async (_label, answer, title) => {
    fetchMock.mockImplementation(async () => answer())
    await open(`/invite#${TOKEN}`)
    continueButton().focus()

    await clickContinue()

    expect(heading()).toHaveTextContent(title)
    expect(document.activeElement).toBe(heading())
  })

  it('a temporary failure: Continue stays, and so does the focus on it', async () => {
    fetchMock.mockImplementation(async () => json(503, {}))
    await open(`/invite#${TOKEN}`)
    continueButton().focus()

    await clickContinue()

    expect(screen.getByRole('alert')).toHaveTextContent("AccessHub can't be reached right now")
    expect(document.activeElement).toBe(continueButton())
  })
})

describe('signing in after the invitation (step 4)', () => {
  it.each([
    ['check_email', { next_step: 'check_email' }, 'I have created my passkey: sign in'],
    ['sign_in', { next_step: 'sign_in' }, 'Sign in'],
  ])('%s: offers a sign-in for /account that asks for a fresh passkey check', async (_label, body, label) => {
    recordSignIns()
    fetchMock.mockResolvedValue(json(200, body))
    await open(`/invite#${TOKEN}`)
    await clickContinue()

    await act(async () => {
      fireEvent.click(screen.getByRole('button', { name: label }))
    })

    expect(signInCalls).toEqual([['/account', undefined, { reauthenticate: true }]])
    expect(fetchMock).toHaveBeenCalledTimes(1) // signing in sends nothing to the AccessHub API
    expectTokenNowhere()
  })

  it('410 (finding L3): explains that someone who already has a passkey can just sign in, and offers it', async () => {
    recordSignIns()
    fetchMock.mockResolvedValue(json(410, { detail: serverText('410') }))
    await open(`/invite#${TOKEN}`)
    await clickContinue()

    expect(screen.getByRole('alert')).toHaveTextContent(
      "If you already have a passkey for AccessHub, you don't need this link any more: just sign in.",
    )
    await act(async () => {
      fireEvent.click(screen.getByRole('button', { name: 'Sign in' }))
    })
    expect(signInCalls).toEqual([['/account', undefined, { reauthenticate: true }]])
    expectNotShown(serverText('410'))
  })

  it('no sign-in is offered before an answer, or for a missing or broken link', async () => {
    for (const address of [`/invite#${TOKEN}`, '/invite', '/invite#broken']) {
      const { unmount } = await open(address)
      expect(screen.queryByRole('button', { name: /sign in/i })).toBeNull()
      unmount()
    }
  })
})

describe('/invite without a usable link', () => {
  it('no token: asks to open the e-mail link, with nothing to click and nothing sent', async () => {
    await open('/invite')

    expect(heading()).toHaveTextContent('Open the link from your invitation e-mail')
    expect(screen.queryByRole('button')).toBeNull()
    expect(fetchMock).not.toHaveBeenCalled()
  })

  it('a token in the query string is ignored (and removed from the address)', async () => {
    await open(`/invite?token=${TOKEN}`)

    expect(heading()).toHaveTextContent('Open the link from your invitation e-mail')
    expect(screen.queryByRole('button')).toBeNull()
    expectTokenNowhere()
  })

  it('a damaged fragment: says the link is incomplete, and cleans the address', async () => {
    await open(`/invite#${TOKEN.slice(0, 30)}`)

    expect(heading()).toHaveTextContent('This invitation link is incomplete')
    expect(screen.queryByRole('button')).toBeNull()
    expect(window.location.href).toBe(`${window.location.origin}/invite`)
    expect(fetchMock).not.toHaveBeenCalled()
  })

  it('offers no password field on any invitation view', async () => {
    for (const address of [`/invite#${TOKEN}`, '/invite', '/invite#broken']) {
      const { container, unmount } = await open(address)
      expect(container.querySelector('input')).toBeNull()
      unmount()
    }
  })
})
