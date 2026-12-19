import type { MouseEvent, ReactNode } from 'react'
import { isInternalPath, navigate } from '../router.ts'

interface LinkProps {
  /** A path on this site, e.g. "/account". */
  to: string
  children: ReactNode
  className?: string
  /** Marks the link to the page being shown (aria-current="page"), e.g. in the header. */
  current?: boolean
}

const TEXT_LINK = [
  'rounded-sm font-medium text-indigo-700 underline decoration-indigo-300 underline-offset-4',
  'hover:text-indigo-900 hover:decoration-indigo-600',
  'focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-indigo-600',
].join(' ')

/** An internal link: a real <a href> (so it works with the keyboard and "open in new tab"), handled in-page. */
export function Link({ to, children, className, current = false }: LinkProps) {
  if (!isInternalPath(to)) throw new Error('Link only accepts paths on this site')

  function onClick(event: MouseEvent<HTMLAnchorElement>) {
    // Let the browser handle new-tab / new-window clicks itself.
    if (event.defaultPrevented || event.button !== 0 || event.metaKey || event.ctrlKey || event.shiftKey || event.altKey) {
      return
    }
    event.preventDefault()
    navigate(to)
  }

  return (
    <a href={to} onClick={onClick} aria-current={current ? 'page' : undefined} className={className ?? TEXT_LINK}>
      {children}
    </a>
  )
}
