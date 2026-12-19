import { act, fireEvent, render, screen } from '@testing-library/react'
import { afterEach, beforeEach, describe, expect, it } from 'vitest'
import App from './App.tsx'
import { Link } from './components/Link.tsx'
import { isInternalPath, matchRoute, navigate } from './router.ts'

// Stop jsdom from attempting real page loads when a click is NOT handled in-page, and remember whether the
// portal's own handler prevented the default action. (This listener runs after React's.)
let lastClickPrevented: boolean | null = null
function recordClick(event: Event) {
  lastClickPrevented = event.defaultPrevented
  event.preventDefault()
}

beforeEach(() => {
  window.history.replaceState(null, '', '/')
  lastClickPrevented = null
  document.addEventListener('click', recordClick)
})

afterEach(() => {
  document.removeEventListener('click', recordClick)
  window.history.replaceState(null, '', '/')
})

describe('isInternalPath', () => {
  it.each(['/', '/account', '/auth/callback', '/account/passkeys'])('accepts %j', (path) => {
    expect(isInternalPath(path)).toBe(true)
  })

  it.each([
    '//evil.example',
    '/\\evil.example',
    'https://evil.example/',
    'javascript:alert(1)',
    'account',
    '',
    '/\t/evil.example',
    '/\n/evil.example',
    '/account\u0000',
  ])('rejects %j', (path) => {
    expect(isInternalPath(path)).toBe(false)
  })
})

describe('navigate', () => {
  it('pushes a history entry, or replaces the current one', () => {
    const before = window.history.length
    navigate('/one')
    expect(window.location.pathname).toBe('/one')
    expect(window.history.length).toBe(before + 1)
    navigate('/two', { replace: true })
    expect(window.location.pathname).toBe('/two')
    expect(window.history.length).toBe(before + 1)
  })

  it('refuses anything that could leave the site', () => {
    expect(() => navigate('//evil.example')).toThrow()
    expect(() => navigate('https://evil.example/')).toThrow()
    expect(window.location.pathname).toBe('/')
  })
})

describe('matchRoute', () => {
  const routes = [{ path: '/account', title: 'Account', render: () => null }]

  it('matches exact paths only', () => {
    expect(matchRoute(routes, '/account')?.title).toBe('Account')
    expect(matchRoute(routes, '/account/')).toBeUndefined()
    expect(matchRoute(routes, '/ACCOUNT')).toBeUndefined()
    expect(matchRoute(routes, '/account/x')).toBeUndefined()
  })
})

describe('App routing', () => {
  it('shows the landing page at / and names the browser tab', () => {
    render(<App />)
    expect(screen.getByRole('heading', { level: 1 })).toHaveTextContent(/passwordless identity/i)
    expect(document.title).toBe('Welcome · AccessHub')
  })

  it('shows "Page not found" for unknown paths', () => {
    window.history.replaceState(null, '', '/no-such-page')
    render(<App />)
    expect(screen.getByRole('heading', { level: 1 })).toHaveTextContent('Page not found')
    expect(document.title).toBe('Page not found · AccessHub')
  })

  it('does not move focus on the first load, but moves it to the new heading after navigating', () => {
    render(<App />)
    expect(document.activeElement).toBe(document.body)

    act(() => navigate('/no-such-page'))
    expect(screen.getByRole('heading', { level: 1 })).toHaveTextContent('Page not found')
    expect(document.activeElement).toBe(screen.getByRole('heading', { level: 1 }))
  })

  it('follows the Back and Forward buttons (popstate)', () => {
    render(<App />)
    act(() => {
      window.history.pushState(null, '', '/elsewhere')
      window.dispatchEvent(new PopStateEvent('popstate'))
    })
    expect(screen.getByRole('heading', { level: 1 })).toHaveTextContent('Page not found')
  })

  it('goes home from the not-found page without a full page load', () => {
    window.history.replaceState(null, '', '/no-such-page')
    render(<App />)
    fireEvent.click(screen.getByRole('link', { name: 'Go to the start page' }))
    expect(lastClickPrevented).toBe(true)
    expect(window.location.pathname).toBe('/')
    expect(screen.getByRole('heading', { level: 1 })).toHaveTextContent(/passwordless identity/i)
  })
})

describe('Link', () => {
  it('is a real link to the path', () => {
    render(<Link to="/account">Account</Link>)
    expect(screen.getByRole('link', { name: 'Account' })).toHaveAttribute('href', '/account')
  })

  it.each([{ ctrlKey: true }, { metaKey: true }, { shiftKey: true }, { button: 1 }])(
    'leaves new-tab clicks (%j) to the browser',
    (modifiers) => {
      render(<Link to="/account">Account</Link>)
      fireEvent.click(screen.getByRole('link', { name: 'Account' }), modifiers)
      expect(lastClickPrevented).toBe(false)
      expect(window.location.pathname).toBe('/')
    },
  )

  it('refuses a destination outside the site', () => {
    expect(() => render(<Link to="//evil.example">x</Link>)).toThrow()
  })
})
