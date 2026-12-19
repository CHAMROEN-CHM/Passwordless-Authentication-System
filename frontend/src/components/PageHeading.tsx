import type { ReactNode } from 'react'

/**
 * The page's single <h1>. It can receive focus (tabIndex -1) so that, after an in-page navigation, the
 * Layout moves keyboard and screen-reader focus to the new page's title. `large` is for the start page only.
 */
export function PageHeading({ children, large = false }: { children: ReactNode; large?: boolean }) {
  const size = large ? 'text-3xl sm:text-4xl' : 'text-2xl sm:text-3xl'
  return (
    <h1 tabIndex={-1} className={`${size} font-bold tracking-tight text-balance text-slate-900 focus:outline-none`}>
      {children}
    </h1>
  )
}
