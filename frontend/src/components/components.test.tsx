import { fireEvent, render, screen } from '@testing-library/react'
import { describe, expect, it, vi } from 'vitest'
import { Alert } from './Alert.tsx'
import { Button } from './Button.tsx'
import { Card } from './Card.tsx'
import { ErrorBoundary } from './ErrorBoundary.tsx'
import { Spinner } from './Spinner.tsx'
import { StatusBadge } from './StatusBadge.tsx'
import { Steps } from './Steps.tsx'

describe('Button', () => {
  it('is type="button" by default, so it never submits a form by accident', () => {
    render(<Button>Continue</Button>)
    expect(screen.getByRole('button', { name: 'Continue' })).toHaveAttribute('type', 'button')
  })

  it('while busy: announces progress, is aria-disabled, ignores clicks (no double submits) and keeps keyboard focus', () => {
    const onClick = vi.fn()
    render(
      <Button busy busyLabel="Sending…" onClick={onClick}>
        Continue
      </Button>,
    )
    const button = screen.getByRole('button')
    expect(button).toHaveAttribute('aria-disabled', 'true')
    expect(button).toHaveAttribute('aria-busy', 'true')
    expect(button).toHaveTextContent('Sending…')
    fireEvent.click(button)
    fireEvent.click(button)
    expect(onClick).not.toHaveBeenCalled()
    // Not `disabled`: a disabled button drops keyboard focus; this one keeps it (Phase 3.6.2 finding L2).
    expect(button).not.toHaveAttribute('disabled')
    button.focus()
    expect(document.activeElement).toBe(button)
  })

  it('keeps focus when it BECOMES busy after a click, and works again afterwards', () => {
    const onClick = vi.fn()
    const { rerender } = render(<Button onClick={onClick}>Continue</Button>)
    const button = screen.getByRole('button')
    button.focus()
    fireEvent.click(button)
    expect(onClick).toHaveBeenCalledTimes(1)

    rerender(<Button busy onClick={onClick}>Continue</Button>)
    expect(document.activeElement).toBe(button)
    fireEvent.click(button)
    expect(onClick).toHaveBeenCalledTimes(1)

    rerender(<Button onClick={onClick}>Continue</Button>)
    expect(button).not.toHaveAttribute('aria-disabled')
    fireEvent.click(button)
    expect(onClick).toHaveBeenCalledTimes(2)
  })

  it('a button that is explicitly disabled stays truly disabled', () => {
    const onClick = vi.fn()
    render(
      <Button disabled onClick={onClick}>
        Continue
      </Button>,
    )
    expect(screen.getByRole('button')).toBeDisabled()
    expect(screen.getByRole('button')).toHaveAttribute('aria-disabled', 'true')
  })
})

describe('Alert', () => {
  it.each([
    ['error', 'alert'],
    ['warning', 'alert'],
    ['info', 'status'],
    ['success', 'status'],
  ] as const)('a %s message uses role=%s', (tone, role) => {
    render(<Alert tone={tone} title="Title">Body</Alert>)
    expect(screen.getByRole(role)).toHaveTextContent('TitleBody')
  })
})

describe('Card', () => {
  it('renders its title as a heading', () => {
    render(<Card title="Your profile">x</Card>)
    expect(screen.getByRole('heading', { level: 2, name: 'Your profile' })).toBeInTheDocument()
  })
})

describe('Spinner', () => {
  it('keeps a hidden label readable by screen readers', () => {
    render(<Spinner label="Signing you in…" hideLabel />)
    expect(screen.getByText('Signing you in…')).toHaveClass('sr-only')
  })
})

describe('StatusBadge', () => {
  it.each([
    ['invited', 'Invited'],
    ['active', 'Active'],
    ['suspended', 'Suspended'],
    ['offboarded', 'Offboarded'],
  ])('shows %j as %j', (status, label) => {
    render(<StatusBadge status={status} />)
    expect(screen.getByText(label)).toBeInTheDocument()
  })

  it.each(['<img src=x onerror=alert(1)>', 'toString', '__proto__'])('never displays an unknown value (%j)', (status) => {
    const { container } = render(<StatusBadge status={status} />)
    expect(container).toHaveTextContent('Unknown status')
    expect(container.querySelector('img')).toBeNull()
  })
})

describe('Steps', () => {
  it('marks the current step for assistive technology', () => {
    render(
      <Steps
        label="Account set-up"
        steps={[
          { label: 'Invitation accepted', state: 'done' },
          { label: 'Set up your passkey', state: 'current' },
          { label: 'Sign in to finish', state: 'upcoming' },
        ]}
      />,
    )
    const items = screen.getAllByRole('listitem')
    expect(items[0]).toHaveTextContent('Completed: Invitation accepted')
    expect(items[1]).toHaveAttribute('aria-current', 'step')
    expect(items[2]).not.toHaveAttribute('aria-current')
  })
})

describe('ErrorBoundary', () => {
  function Broken(): never {
    throw new Error('internal detail: token=abc123')
  }

  it('shows a fixed message and never the error itself', () => {
    const silence = vi.spyOn(console, 'error').mockImplementation(() => undefined) // React logs caught errors
    try {
      const { container } = render(
        <ErrorBoundary>
          <Broken />
        </ErrorBoundary>,
      )
      expect(screen.getByRole('alert')).toHaveTextContent('Something went wrong')
      expect(container).not.toHaveTextContent('internal detail')
      expect(container).not.toHaveTextContent('abc123')
      expect(screen.getByRole('button', { name: 'Reload the page' })).toBeInTheDocument()
    } finally {
      silence.mockRestore()
    }
  })
})
