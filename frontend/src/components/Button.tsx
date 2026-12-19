import type { ButtonHTMLAttributes, MouseEvent } from 'react'
import { buttonClassName, type ButtonVariant } from './buttonStyles.ts'
import { Spinner } from './Spinner.tsx'

interface ButtonProps extends ButtonHTMLAttributes<HTMLButtonElement> {
  /** "danger" is only for confirming something that cannot be undone (removing a passkey). */
  variant?: ButtonVariant
  /**
   * While true the button ignores clicks (no double submits) and shows `busyLabel`. It is marked aria-disabled but
   * NOT `disabled`: a disabled button loses keyboard focus, so a keyboard user would lose their place.
   */
  busy?: boolean
  busyLabel?: string
}

export function Button({
  variant = 'primary',
  busy = false,
  busyLabel = 'Please wait…',
  type = 'button', // never an accidental form submit
  disabled,
  className,
  children,
  onClick,
  ...rest
}: ButtonProps) {
  function handleClick(event: MouseEvent<HTMLButtonElement>) {
    if (busy) {
      event.preventDefault() // busy: stays focusable, but a second click does nothing
      return
    }
    onClick?.(event)
  }

  return (
    <button
      {...rest}
      type={type}
      disabled={disabled}
      aria-disabled={busy || disabled ? true : undefined}
      aria-busy={busy || undefined}
      onClick={handleClick}
      className={[
        buttonClassName(variant),
        // Busy keeps its colour (the spinner and its label say what is happening); truly disabled turns grey.
        'aria-busy:cursor-wait disabled:cursor-not-allowed disabled:bg-slate-200 disabled:text-slate-500 disabled:shadow-none',
        className ?? '',
      ].join(' ')}
    >
      {busy ? <Spinner label={busyLabel} /> : children}
    </button>
  )
}
