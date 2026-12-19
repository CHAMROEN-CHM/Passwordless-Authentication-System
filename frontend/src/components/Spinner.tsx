interface SpinnerProps {
  /** What is happening, e.g. "Signing you in…". Always announced to screen readers. */
  label: string
  /** Hide the label visually (it is still read out). */
  hideLabel?: boolean
}

export function Spinner({ label, hideLabel = false }: SpinnerProps) {
  return (
    <span className="inline-flex items-center gap-2">
      <span
        aria-hidden="true"
        className="inline-block size-4 rounded-full border-2 border-current border-t-transparent motion-safe:animate-spin"
      />
      <span className={hideLabel ? 'sr-only' : undefined}>{label}</span>
    </span>
  )
}
