import { render, screen } from '@testing-library/react'
import { describe, expect, it } from 'vitest'
import App from './App'

describe('App', () => {
  it('shows the AccessHub product name and headline', () => {
    render(<App />)

    expect(screen.getByText('AccessHub')).toBeInTheDocument()
    expect(screen.getByRole('heading', { level: 1 })).toHaveTextContent(/passwordless identity/i)
  })

  it('lists the planned features', () => {
    render(<App />)

    const list = screen.getByRole('list', { name: /planned features/i })
    expect(list.querySelectorAll('li')).toHaveLength(3)
  })

  it('does not offer a password field anywhere', () => {
    const { container } = render(<App />)

    expect(container.querySelector('input[type="password"]')).toBeNull()
  })
})
