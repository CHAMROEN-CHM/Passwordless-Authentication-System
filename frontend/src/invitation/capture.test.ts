import { afterEach, beforeEach, describe, expect, it, vi, type Mock } from 'vitest'

type CaptureModule = typeof import('./capture.ts')

// The shape the backend creates (secrets.token_urlsafe(32) = 43 URL-safe base64 characters), but obviously
// fake and low-entropy, so the secret scanner has nothing to flag.
const TOKEN = `fake-invitation-token_${'0'.repeat(21)}`
const OTHER = `other-invitation-token_${'1'.repeat(20)}`
const REDEEM_URL = 'http://localhost:8010/api/v1/invitations/redeem'

let fetchMock: Mock<(input: URL, init: RequestInit) => Promise<Response>>

function json(status: number, body: unknown): Response {
  return new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json' } })
}

/** A fresh page load: put the address in place, then load a NEW copy of the module (its state is per page). */
async function pageLoad(address: string): Promise<CaptureModule> {
  window.history.replaceState(null, '', address)
  vi.resetModules()
  return import('./capture.ts')
}

async function capturedAt(address: string): Promise<CaptureModule> {
  const capture = await pageLoad(address)
  capture.captureInvitationFromUrl()
  return capture
}

function sentBodies(): unknown[] {
  return fetchMock.mock.calls.map(([, init]) => init.body)
}

beforeEach(() => {
  fetchMock = vi.fn()
  vi.stubGlobal('fetch', fetchMock)
})

afterEach(() => {
  vi.unstubAllGlobals()
  vi.useRealTimers()
  window.history.replaceState(null, '', '/')
})

describe('captureInvitationFromUrl', () => {
  it('the test token has the backend shape', () => {
    expect(TOKEN).toMatch(/^[A-Za-z0-9_-]{43}$/)
  })

  it('takes the token from /invite#<token> and leaves only "/invite" in the address, without a new history entry', async () => {
    const capture = await pageLoad(`/invite#${TOKEN}`)
    const entries = window.history.length
    capture.captureInvitationFromUrl()

    expect(capture.invitationLink()).toBe('ready')
    expect(capture.hasInvitationToken()).toBe(true)
    expect(window.location.href).toBe(`${window.location.origin}/invite`)
    expect(window.location.hash).toBe('')
    expect(window.history.state).toBeNull()
    expect(window.history.length).toBe(entries) // replaced, not pushed: Back does not lead to the token
  })

  it('reads the fragment only once per page load', async () => {
    const capture = await capturedAt(`/invite#${TOKEN}`)
    window.history.replaceState(null, '', `/invite#${OTHER}`)
    capture.captureInvitationFromUrl()

    expect(window.location.hash).toBe(`#${OTHER}`) // the second call did not even look
    fetchMock.mockResolvedValue(json(200, { next_step: 'check_email' }))
    await capture.redeemCapturedInvitation()
    expect(sentBodies()).toEqual([JSON.stringify({ token: TOKEN })])
  })

  it('never takes the token from a query string, and removes the query string', async () => {
    const capture = await capturedAt(`/invite?token=${TOKEN}`)

    expect(capture.invitationLink()).toBe('missing')
    expect(capture.hasInvitationToken()).toBe(false)
    expect(window.location.href).toBe(`${window.location.origin}/invite`)
  })

  it('uses the fragment when a query string is also present, and removes both', async () => {
    const capture = await capturedAt(`/invite?utm_source=mail#${TOKEN}`)

    expect(capture.invitationLink()).toBe('ready')
    expect(window.location.href).toBe(`${window.location.origin}/invite`)
  })

  it('treats "/invite" and "/invite#" as a missing link, and leaves no "#" behind', async () => {
    for (const address of ['/invite', '/invite#']) {
      const capture = await capturedAt(address)
      expect(capture.invitationLink()).toBe('missing')
      expect(window.location.href).toBe(`${window.location.origin}/invite`)
    }
  })

  it.each([
    ['too short (cut off by a mail program)', TOKEN.slice(0, 30)],
    ['one character too long', `${TOKEN}A`],
    ['standard base64 "+"', `+${TOKEN.slice(1)}`],
    ['standard base64 "/"', `/${TOKEN.slice(1)}`],
    ['padding', `${TOKEN.slice(1)}=`],
    ['percent-encoded', `%41${TOKEN.slice(3)}`],
    ['a key=value fragment', `token=${TOKEN}`],
    ['spaces', `${TOKEN.slice(0, 20)} ${TOKEN.slice(21)}`],
  ])('refuses a fragment that is %s, and still cleans the address', async (_label, fragment) => {
    const capture = await capturedAt(`/invite#${fragment}`)

    expect(capture.invitationLink()).toBe('incomplete')
    expect(capture.hasInvitationToken()).toBe(false)
    expect(window.location.href).toBe(`${window.location.origin}/invite`)
  })

  it.each(['/', '/invite/', '/invites', '/INVITE', '/x/invite'])('ignores the fragment on %s (only the exact /invite path)', async (path) => {
    const capture = await capturedAt(`${path}#${TOKEN}`)

    expect(capture.invitationLink()).toBe('missing')
    expect(capture.hasInvitationToken()).toBe(false)
    expect(window.location.pathname).toBe(path) // not this module's page: left alone
  })
})

describe('redeemCapturedInvitation', () => {
  it('sends nothing when there is no token', async () => {
    const capture = await capturedAt('/invite')

    await expect(capture.redeemCapturedInvitation()).resolves.toBe('no_token')
    expect(fetchMock).not.toHaveBeenCalled()
  })

  it('POSTs exactly {"token": ...} to the redeem endpoint, with no access token, cookie or Referer', async () => {
    const capture = await capturedAt(`/invite#${TOKEN}`)
    fetchMock.mockResolvedValue(json(200, { next_step: 'check_email' }))
    await capture.redeemCapturedInvitation()

    expect(fetchMock).toHaveBeenCalledTimes(1)
    const [url, init] = fetchMock.mock.calls[0]
    expect(url.href).toBe(REDEEM_URL)
    expect(url.href).not.toContain(TOKEN)
    expect(init.method).toBe('POST')
    expect(init.body).toBe(JSON.stringify({ token: TOKEN }))
    expect((init.headers as Headers).has('Authorization')).toBe(false)
    expect(init.credentials).toBe('omit')
    expect(init.referrerPolicy).toBe('no-referrer')
  })

  it.each(['check_email', 'sign_in'] as const)('returns %s and forgets the token after it was accepted', async (nextStep) => {
    const capture = await capturedAt(`/invite#${TOKEN}`)
    fetchMock.mockResolvedValue(json(200, { next_step: nextStep }))

    await expect(capture.redeemCapturedInvitation()).resolves.toBe(nextStep)
    expect(capture.hasInvitationToken()).toBe(false)
    await expect(capture.redeemCapturedInvitation()).resolves.toBe('no_token')
    expect(fetchMock).toHaveBeenCalledTimes(1)
  })

  it('returns "invalid" for 410 and forgets the token', async () => {
    const capture = await capturedAt(`/invite#${TOKEN}`)
    fetchMock.mockResolvedValue(json(410, { detail: 'This invitation link is no longer valid.' }))

    await expect(capture.redeemCapturedInvitation()).resolves.toBe('invalid')
    expect(capture.hasInvitationToken()).toBe(false)
  })

  it.each([
    [400, { detail: 'x' }],
    [401, { detail: 'x' }],
    [403, { detail: 'x' }],
    [404, { detail: 'Not Found' }],
    [409, { detail: 'x' }],
    [413, { detail: 'x' }],
    [422, { detail: 'Expected a JSON body {"token": "..."}' }],
    [200, { next_step: 'somewhere_else' }],
    [200, ['not', 'an', 'object']],
  ])('returns "failed" for HTTP %i %j and forgets the token', async (status, body) => {
    const capture = await capturedAt(`/invite#${TOKEN}`)
    fetchMock.mockResolvedValue(json(status, body))

    await expect(capture.redeemCapturedInvitation()).resolves.toBe('failed')
    expect(capture.hasInvitationToken()).toBe(false)
  })

  it.each([
    [429, 'rate_limited'],
    [503, 'unavailable'],
    [500, 'unavailable'],
    [502, 'unavailable'],
  ] as const)('returns %s -> %j and keeps the token for a retry with the same body', async (status, result) => {
    const capture = await capturedAt(`/invite#${TOKEN}`)
    fetchMock.mockResolvedValueOnce(json(status, { detail: 'x' })).mockResolvedValueOnce(json(200, { next_step: 'sign_in' }))

    await expect(capture.redeemCapturedInvitation()).resolves.toBe(result)
    expect(capture.hasInvitationToken()).toBe(true)
    await expect(capture.redeemCapturedInvitation()).resolves.toBe('sign_in')
    expect(sentBodies()).toEqual([JSON.stringify({ token: TOKEN }), JSON.stringify({ token: TOKEN })])
  })

  it('returns "unavailable" and keeps the token when the network fails', async () => {
    const capture = await capturedAt(`/invite#${TOKEN}`)
    fetchMock.mockRejectedValue(new TypeError('Failed to fetch'))

    await expect(capture.redeemCapturedInvitation()).resolves.toBe('unavailable')
    expect(capture.hasInvitationToken()).toBe(true)
  })

  it('returns "unavailable" and keeps the token when the request times out', async () => {
    const capture = await capturedAt(`/invite#${TOKEN}`)
    vi.useFakeTimers()
    fetchMock.mockImplementation(
      (_url, init) =>
        new Promise((_resolve, reject) => {
          init.signal?.addEventListener('abort', () => reject(new DOMException('The operation was aborted.', 'AbortError')))
        }),
    )

    const pending = capture.redeemCapturedInvitation()
    await vi.advanceTimersByTimeAsync(15_000)
    await expect(pending).resolves.toBe('unavailable')
    expect(capture.hasInvitationToken()).toBe(true)
  })

  it('sends one request at a time: a second call while one is running shares its result', async () => {
    const capture = await capturedAt(`/invite#${TOKEN}`)
    let answer!: (response: Response) => void
    fetchMock.mockReturnValue(new Promise<Response>((resolve) => (answer = resolve)))

    const first = capture.redeemCapturedInvitation()
    const second = capture.redeemCapturedInvitation()
    answer(json(200, { next_step: 'check_email' }))

    await expect(first).resolves.toBe('check_email')
    await expect(second).resolves.toBe('check_email')
    expect(fetchMock).toHaveBeenCalledTimes(1)
  })

  it('never writes the token to the console, storage or cookies, whatever the outcome', async () => {
    const consoleSpies = (['log', 'info', 'warn', 'error', 'debug'] as const).map((name) =>
      vi.spyOn(console, name).mockImplementation(() => {}),
    )
    const setItem = vi.spyOn(Storage.prototype, 'setItem')
    try {
      for (const respond of [
        () => fetchMock.mockRejectedValueOnce(new TypeError('Failed to fetch')),
        () => fetchMock.mockResolvedValueOnce(json(503, { detail: 'x' })),
        () => fetchMock.mockResolvedValueOnce(json(410, { detail: 'x' })),
      ]) {
        const capture = await capturedAt(`/invite#${TOKEN}`)
        respond()
        await capture.redeemCapturedInvitation()
      }
      for (const spy of consoleSpies) expect(spy).not.toHaveBeenCalled()
      expect(setItem).not.toHaveBeenCalled()
      expect(document.cookie).toBe('')
    } finally {
      for (const spy of consoleSpies) spy.mockRestore()
      setItem.mockRestore()
    }
  })
})

describe('redemptionState (what the page shows; kept for the whole page load)', () => {
  it('starts idle', async () => {
    const capture = await capturedAt(`/invite#${TOKEN}`)

    expect(capture.redemptionState()).toEqual({ sending: false, result: null })
  })

  it('is "sending" while a request runs, then holds the result; listeners are told, with no arguments', async () => {
    const capture = await capturedAt(`/invite#${TOKEN}`)
    const calls: unknown[][] = []
    capture.subscribeToRedemption((...args: unknown[]) => {
      calls.push(args)
    })
    let answer!: (response: Response) => void
    fetchMock.mockReturnValue(new Promise<Response>((resolve) => (answer = resolve)))

    const pending = capture.redeemCapturedInvitation()
    expect(capture.redemptionState()).toEqual({ sending: true, result: null })
    answer(json(200, { next_step: 'check_email' }))
    await pending

    expect(capture.redemptionState()).toEqual({ sending: false, result: 'check_email' })
    expect(calls).toEqual([[], []])
  })

  it('keeps the previous message while a retry runs', async () => {
    const capture = await capturedAt(`/invite#${TOKEN}`)
    fetchMock.mockResolvedValueOnce(json(503, { detail: 'x' }))
    await capture.redeemCapturedInvitation()
    let answer!: (response: Response) => void
    fetchMock.mockReturnValueOnce(new Promise<Response>((resolve) => (answer = resolve)))

    const retry = capture.redeemCapturedInvitation()
    expect(capture.redemptionState()).toEqual({ sending: true, result: 'unavailable' })
    answer(json(200, { next_step: 'sign_in' }))
    await retry
    expect(capture.redemptionState()).toEqual({ sending: false, result: 'sign_in' })
  })

  it('returns the same object until something changes (as useSyncExternalStore requires)', async () => {
    const capture = await capturedAt(`/invite#${TOKEN}`)
    fetchMock.mockResolvedValue(json(410, { detail: 'x' }))
    await capture.redeemCapturedInvitation()

    expect(capture.redemptionState()).toBe(capture.redemptionState())
    expect(capture.redemptionState()).toEqual({ sending: false, result: 'invalid' })
  })

  it('"no_token" changes nothing and tells nobody', async () => {
    const capture = await capturedAt('/invite')
    const listener = vi.fn()
    capture.subscribeToRedemption(listener)
    const before = capture.redemptionState()

    await capture.redeemCapturedInvitation()
    expect(capture.redemptionState()).toBe(before)
    expect(listener).not.toHaveBeenCalled()
  })

  it('stops telling a listener once it unsubscribes', async () => {
    const capture = await capturedAt(`/invite#${TOKEN}`)
    const listener = vi.fn()
    const unsubscribe = capture.subscribeToRedemption(listener)
    unsubscribe()
    fetchMock.mockResolvedValue(json(200, { next_step: 'sign_in' }))

    await capture.redeemCapturedInvitation()
    expect(listener).not.toHaveBeenCalled()
  })
})

describe('nothing the module exports can reveal the token', () => {
  // Every name the module exports at runtime (types do not exist at runtime). A new export is a new way out
  // of the module, so it must be added here deliberately - and is then checked by the test below.
  const REVIEWED_EXPORTS = [
    'INVITE_PATH',
    'captureInvitationFromUrl',
    'hasInvitationToken',
    'invitationLink',
    'redeemCapturedInvitation',
    'redemptionState',
    'subscribeToRedemption',
  ]

  function containsToken(value: unknown): boolean {
    return (typeof value === 'string' ? value : (JSON.stringify(value) ?? '')).includes(TOKEN)
  }

  it('exports exactly the reviewed names', async () => {
    const capture = await pageLoad('/')

    expect(Object.keys(capture).sort()).toEqual([...REVIEWED_EXPORTS].sort())
  })

  it('no exported value, function result or notification contains it - before, during and after redemption', async () => {
    const capture = await capturedAt(`/invite#${TOKEN}`)
    const notifications: unknown[][] = []
    capture.subscribeToRedemption((...args: unknown[]) => {
      notifications.push(args)
    })
    const seen: unknown[] = []
    /** Everything a caller can get from the module right now, without sending anything. */
    function readEverything() {
      for (const [name, value] of Object.entries(capture)) {
        if (typeof value !== 'function') seen.push(value)
        else if (name !== 'redeemCapturedInvitation' && name !== 'subscribeToRedemption') seen.push((value as () => unknown)())
      }
    }

    readEverything() // just captured: the token is held
    expect(capture.hasInvitationToken()).toBe(true)

    let answer!: (response: Response) => void
    fetchMock.mockReturnValueOnce(new Promise<Response>((resolve) => (answer = resolve)))
    const first = capture.redeemCapturedInvitation()
    readEverything() // while the request runs
    answer(json(503, { detail: 'x' }))
    seen.push(await first)
    readEverything() // after a temporary failure: the token is still held
    expect(capture.hasInvitationToken()).toBe(true)

    fetchMock.mockResolvedValueOnce(json(200, { next_step: 'check_email' }))
    seen.push(await capture.redeemCapturedInvitation())
    readEverything() // after success: forgotten
    expect(capture.hasInvitationToken()).toBe(false)

    expect(sentBodies()).toEqual([JSON.stringify({ token: TOKEN }), JSON.stringify({ token: TOKEN })]) // it WAS there to find
    expect(seen.length).toBeGreaterThan(20)
    expect(seen.filter(containsToken)).toEqual([])
    expect(notifications.length).toBeGreaterThan(0)
    expect(notifications.filter((args) => args.length > 0)).toEqual([])
  })
})
