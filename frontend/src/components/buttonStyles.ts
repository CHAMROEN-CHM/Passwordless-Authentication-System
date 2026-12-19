// The look of every button - and of the few links that act as the main action on a page (they must stay real links,
// so they share the button's classes instead of becoming <button>s). One accent colour: indigo.

export type ButtonVariant = 'primary' | 'secondary' | 'danger'

const BASE = [
  'inline-flex min-h-10 items-center justify-center gap-2 rounded-lg px-4 py-2 text-sm font-semibold',
  'motion-safe:transition-colors',
  'focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-indigo-600',
].join(' ')

const VARIANTS: Record<ButtonVariant, string> = {
  primary: 'bg-indigo-600 text-white shadow-sm hover:bg-indigo-700',
  secondary: 'bg-white text-slate-800 shadow-sm ring-1 ring-inset ring-slate-300 hover:bg-slate-50',
  danger: 'bg-red-600 text-white shadow-sm hover:bg-red-700',
}

export function buttonClassName(variant: ButtonVariant): string {
  return `${BASE} ${VARIANTS[variant]}`
}
