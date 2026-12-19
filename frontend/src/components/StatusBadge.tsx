// Employee status values come from the backend (employees.status: invited, active, suspended, offboarded).
const STATUSES: Record<string, { label: string; className: string }> = {
  invited: { label: 'Invited', className: 'bg-amber-50 text-amber-800 ring-amber-600/20' },
  active: { label: 'Active', className: 'bg-emerald-50 text-emerald-800 ring-emerald-600/20' },
  suspended: { label: 'Suspended', className: 'bg-red-50 text-red-800 ring-red-600/20' },
  offboarded: { label: 'Offboarded', className: 'bg-slate-100 text-slate-700 ring-slate-500/20' },
}

export function StatusBadge({ status }: { status: string }) {
  const known = Object.hasOwn(STATUSES, status) ? STATUSES[status] : undefined
  return (
    <span
      className={`inline-flex items-center gap-1.5 rounded-full px-2.5 py-0.5 text-xs font-medium ring-1 ring-inset ${known?.className ?? 'bg-slate-100 text-slate-700 ring-slate-500/20'}`}
    >
      <span aria-hidden="true" className="size-1.5 rounded-full bg-current" />
      {known?.label ?? 'Unknown status'}
    </span>
  )
}
