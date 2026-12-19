import { cleanup } from '@testing-library/react'
import { afterEach } from 'vitest'
// Adds DOM matchers such as toBeInTheDocument() to Vitest's expect().
import '@testing-library/jest-dom/vitest'

// Unmount whatever a test rendered, so tests never see each other's DOM.
// (Testing Library only does this automatically when Vitest "globals" are enabled.)
afterEach(() => {
  cleanup()
})
