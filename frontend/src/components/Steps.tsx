export interface Step {
  label: string
  state: 'done' | 'current' | 'upcoming'
}

const MARKERS = {
  done: { srText: 'Completed: ', className: 'border-emerald-600 bg-emerald-600 text-white' },
  current: { srText: 'Current step: ', className: 'border-indigo-600 bg-indigo-50 text-indigo-700' },
  upcoming: { srText: 'Next: ', className: 'border-slate-300 bg-white text-slate-500' },
} as const

/** A numbered list of steps; the current one carries aria-current="step". */
export function Steps({ steps, label }: { steps: readonly Step[]; label: string }) {
  return (
    <ol aria-label={label} className="space-y-3">
      {steps.map((step, index) => {
        const marker = MARKERS[step.state]
        return (
          <li key={step.label} aria-current={step.state === 'current' ? 'step' : undefined} className="flex items-center gap-3">
            <span
              aria-hidden="true"
              className={`inline-flex size-7 shrink-0 items-center justify-center rounded-full border-2 text-xs font-bold ${marker.className}`}
            >
              {step.state === 'done' ? '✓' : index + 1}
            </span>
            <span className={step.state === 'upcoming' ? 'text-slate-500' : 'font-medium text-slate-900'}>
              <span className="sr-only">{marker.srText}</span>
              {step.label}
            </span>
          </li>
        )
      })}
    </ol>
  )
}
