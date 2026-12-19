import type { ReactNode } from 'react'
import { CheckCircleIcon, ErrorIcon, InfoIcon, WarningIcon } from './Icons.tsx'

type Tone = 'info' | 'success' | 'warning' | 'error'

const TONES: Record<Tone, { box: string; icon: string; Icon: typeof InfoIcon }> = {
  info: { box: 'border-sky-200 bg-sky-50 text-sky-900', icon: 'text-sky-600', Icon: InfoIcon },
  success: { box: 'border-emerald-200 bg-emerald-50 text-emerald-900', icon: 'text-emerald-600', Icon: CheckCircleIcon },
  warning: { box: 'border-amber-200 bg-amber-50 text-amber-900', icon: 'text-amber-600', Icon: WarningIcon },
  error: { box: 'border-red-200 bg-red-50 text-red-900', icon: 'text-red-600', Icon: ErrorIcon },
}

interface AlertProps {
  tone: Tone
  title?: string
  children?: ReactNode
}

/**
 * A message box. Warnings and errors use role="alert" (read out immediately); information and success use
 * role="status" (read out politely). Only fixed portal text belongs here - never raw server or Keycloak text.
 * The icon is decorative: the colour and the icon repeat what the title already says.
 */
export function Alert({ tone, title, children }: AlertProps) {
  const { box, icon, Icon } = TONES[tone]
  return (
    <div role={tone === 'error' || tone === 'warning' ? 'alert' : 'status'} className={`flex gap-3 rounded-lg border p-4 ${box}`}>
      <Icon className={`mt-0.5 size-5 shrink-0 ${icon}`} />
      <div className="min-w-0">
        {title ? <p className="font-semibold">{title}</p> : null}
        {children ? <div className={`text-sm leading-relaxed ${title ? 'mt-1' : ''}`}>{children}</div> : null}
      </div>
    </div>
  )
}
