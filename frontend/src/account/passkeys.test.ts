// Step 3.7: the account page's passkey calls on their own. The session and the two endpoints are fakes, so every
// answer can be driven exactly; the whole card with the real session, OIDC library and pages is tested in
// src/pages/AccountPage.test.tsx. The token value is obviously fake.
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { ApiError, type ApiErrorKind } from '../api/client.ts'
import { SessionEnded } from '../auth/session.ts'

const TOKEN = `fake-access-token-${'0'.repeat(16)}`
const LAPTOP = { id: '0f1e2d3c-4b5a-4968-8776-655443322110', label: 'Work laptop', created_at: '2026-11-02T09:00:00Z' }
const PHONE = { id: '1a2b3c4d-5e6f-4071-8293-a4b5c6d7e8f9', label: null, created_at: null }

const mocks = vi.hoisted(() => ({
  withAccessToken: vi.fn(),
  syncMyPasskeys: vi.fn(),
  removeMyPasskey: vi.fn(),
  listMyPasskeys: vi.fn(),
}))

vi.mock('../auth/session.ts', async (original) => ({
  ...(await original<typeof import('../auth/session.ts')>()),
  withAccessToken: mocks.withAccessToken,
}))
vi.mock('../api/endpoints.ts', () => ({
  syncMyPasskeys: mocks.syncMyPasskeys,
  removeMyPasskey: mocks.removeMyPasskey,
  listMyPasskeys: mocks.listMyPasskeys,
}))

const { loadMyPasskeys, removePasskey } = await import('./passkeys.ts')

beforeEach(() => {
  vi.resetAllMocks()
  mocks.withAccessToken.mockImplementation((call: (token: string) => Promise<unknown>) => call(TOKEN))
  mocks.syncMyPasskeys.mockResolvedValue({ passkeys: [LAPTOP, PHONE], added: 0, removed: 0 })
  mocks.removeMyPasskey.mockResolvedValue(undefined)
})

afterEach(() => {
  vi.restoreAllMocks()
})

describe('loadMyPasskeys', () => {
  it('asks the backend through the session (its token only - no id of a person) and keeps label and date', async () => {
    const outcome = await loadMyPasskeys()

    expect(outcome).toEqual({
      ok: true,
      value: [
        { id: LAPTOP.id, label: 'Work laptop', createdAt: '2026-11-02T09:00:00Z' },
        { id: PHONE.id, label: null, createdAt: null },
      ],
    })
    expect(mocks.withAccessToken).toHaveBeenCalledTimes(1)
    expect(mocks.syncMyPasskeys).toHaveBeenCalledTimes(1)
    expect(mocks.syncMyPasskeys.mock.calls[0]).toEqual([TOKEN])
    expect(mocks.listMyPasskeys).not.toHaveBeenCalled() // sync: so a passkey added on Keycloak's page is recorded
    expect(JSON.stringify(outcome)).not.toContain(TOKEN)
  })

  it('one request at a time: a second call while loading gets the same answer (React StrictMode)', async () => {
    let answer: (value: unknown) => void = () => {}
    mocks.syncMyPasskeys.mockReturnValueOnce(new Promise((resolve) => (answer = resolve)))

    const first = loadMyPasskeys()
    const second = loadMyPasskeys()
    answer({ passkeys: [LAPTOP], added: 0, removed: 0 })

    expect(second).toBe(first)
    expect((await first).ok).toBe(true)
    expect(mocks.syncMyPasskeys).toHaveBeenCalledTimes(1)
  })

  it('once an answer is in, the next call asks again (e.g. after removing one)', async () => {
    await loadMyPasskeys()
    await loadMyPasskeys()
    expect(mocks.syncMyPasskeys).toHaveBeenCalledTimes(2)
  })

  it('a failed load does not block the next one', async () => {
    mocks.syncMyPasskeys.mockRejectedValueOnce(new ApiError('unavailable', 503))
    expect(await loadMyPasskeys()).toEqual({ ok: false, problem: 'unavailable' })
    expect((await loadMyPasskeys()).ok).toBe(true)
  })
})

describe('removePasskey', () => {
  it('sends only the token and the passkey id', async () => {
    expect(await removePasskey(PHONE.id)).toEqual({ ok: true, value: null })
    expect(mocks.removeMyPasskey.mock.calls).toEqual([[TOKEN, PHONE.id]])
  })
})

describe('what a failure becomes: a fixed problem name, never the error or its text', () => {
  const apiFailures: Array<[ApiErrorKind, number, string]> = [
    ['step_up_required', 401, 'step_up'],
    ['conflict', 409, 'last_passkey'],
    ['not_found', 404, 'not_found'],
    ['network', 0, 'unavailable'],
    ['timeout', 0, 'unavailable'],
    ['unavailable', 503, 'unavailable'],
    ['server_error', 500, 'unavailable'],
    ['rate_limited', 429, 'unavailable'],
    ['forbidden', 403, 'failed'],
    ['invalid_request', 422, 'failed'],
    ['unexpected_response', 200, 'failed'],
    ['unauthorized', 401, 'failed'], // never reached in practice: the session turns a 401 into SessionEnded
  ]

  it.each(apiFailures)('ApiError %s (%i) -> %s, when loading and when removing', async (kind, status, problem) => {
    mocks.syncMyPasskeys.mockRejectedValueOnce(new ApiError(kind, status))
    mocks.removeMyPasskey.mockRejectedValueOnce(new ApiError(kind, status))

    expect(await loadMyPasskeys()).toEqual({ ok: false, problem })
    expect(await removePasskey(LAPTOP.id)).toEqual({ ok: false, problem })
  })

  it('the session ended (SessionEnded) -> "session_ended": the account page shows that, not the card', async () => {
    mocks.withAccessToken.mockRejectedValue(new SessionEnded())

    expect(await loadMyPasskeys()).toEqual({ ok: false, problem: 'session_ended' })
    expect(await removePasskey(LAPTOP.id)).toEqual({ ok: false, problem: 'session_ended' })
    expect(mocks.syncMyPasskeys).not.toHaveBeenCalled()
    expect(mocks.removeMyPasskey).not.toHaveBeenCalled()
  })

  it('anything else (e.g. a bad id refused before sending) -> "failed", without its message', async () => {
    mocks.removeMyPasskey.mockRejectedValueOnce(new Error('DETAIL-not-kept'))
    const outcome = await removePasskey('not-an-id')
    expect(outcome).toEqual({ ok: false, problem: 'failed' })
    expect(JSON.stringify(outcome)).not.toContain('DETAIL')
  })
})
