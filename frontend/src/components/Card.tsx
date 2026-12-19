import type { ReactNode } from 'react'
import { IconTile } from './Icons.tsx'

interface CardProps {
  title?: string
  /** One short sentence under the title. */
  description?: string
  /** A decorative icon beside the title (hidden from screen readers). */
  icon?: ReactNode
  children: ReactNode
}

export function Card({ title, description, icon, children }: CardProps) {
  return (
    <section className="rounded-xl border border-slate-200 bg-white p-5 shadow-sm sm:p-6">
      {title ? (
        <div className="flex items-center gap-3">
          {icon ? <IconTile>{icon}</IconTile> : null}
          <div>
            <h2 className="text-base font-semibold text-slate-900">{title}</h2>
            {description ? <p className="mt-0.5 text-sm text-slate-600">{description}</p> : null}
          </div>
        </div>
      ) : null}
      <div className={title ? 'mt-5' : undefined}>{children}</div>
    </section>
  )
}
