// A deliberately small router (decision P2: no new dependency). Exact paths only, browser history only.
import { useSyncExternalStore, type ReactNode } from 'react'

const NAVIGATE_EVENT = 'accesshub:navigate'

export interface Route {
  /** Exact pathname, e.g. "/account". No patterns, no parameters. */
  path: string
  /** Used for the browser tab: "<title> · AccessHub". */
  title: string
  render: () => ReactNode
}

function subscribe(onChange: () => void): () => void {
  window.addEventListener('popstate', onChange) // Back / Forward buttons
  window.addEventListener(NAVIGATE_EVENT, onChange) // navigate() below
  return () => {
    window.removeEventListener('popstate', onChange)
    window.removeEventListener(NAVIGATE_EVENT, onChange)
  }
}

function currentPathname(): string {
  return window.location.pathname
}

/** The current pathname; re-renders the caller whenever it changes. */
export function usePathname(): string {
  return useSyncExternalStore(subscribe, currentPathname)
}

/**
 * True only for a path on THIS site, such as "/account". Rejects anything a browser could treat as another
 * site: "//evil.example", "/\evil.example", "https://...", and paths with control characters (browsers drop
 * tabs and newlines, which can turn "/\t/evil.example" into "//evil.example").
 */
export function isInternalPath(value: string): boolean {
  if (!value.startsWith('/') || value.startsWith('//') || value.includes('\\')) return false
  for (let i = 0; i < value.length; i += 1) {
    const code = value.charCodeAt(i)
    if (code < 0x20 || code === 0x7f) return false
  }
  return true
}

export function navigate(path: string, options: { replace?: boolean } = {}): void {
  if (!isInternalPath(path)) throw new Error('navigate() only accepts paths on this site')
  if (options.replace) window.history.replaceState(null, '', path)
  else window.history.pushState(null, '', path)
  window.dispatchEvent(new Event(NAVIGATE_EVENT))
}

export function matchRoute(routes: readonly Route[], pathname: string): Route | undefined {
  return routes.find((route) => route.path === pathname)
}
