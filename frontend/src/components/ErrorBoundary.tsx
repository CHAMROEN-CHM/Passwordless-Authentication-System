import { Component, type ReactNode } from 'react'
import { Alert } from './Alert.tsx'
import { Button } from './Button.tsx'

interface ErrorBoundaryState {
  failed: boolean
}

/**
 * Catches rendering crashes and shows a fixed, generic message. The error itself (message, stack, any data)
 * is never shown on the page.
 */
export class ErrorBoundary extends Component<{ children: ReactNode }, ErrorBoundaryState> {
  state: ErrorBoundaryState = { failed: false }

  static getDerivedStateFromError(): ErrorBoundaryState {
    return { failed: true }
  }

  render() {
    if (!this.state.failed) return this.props.children
    return (
      <div className="space-y-4">
        <Alert tone="error" title="Something went wrong">
          Please reload the page. If this keeps happening, contact your company's IT team.
        </Alert>
        <Button onClick={() => window.location.reload()}>Reload the page</Button>
      </div>
    )
  }
}
