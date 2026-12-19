import { StrictMode } from 'react'
import { createRoot } from 'react-dom/client'
import './index.css'
import App from './App.tsx'
import { captureInvitationFromUrl } from './invitation/capture.ts'

// FIRST, before React renders anything: on /invite, copy the invitation token out of the URL fragment into
// memory and rewrite the address to plain "/invite" (see invitation/capture.ts).
captureInvitationFromUrl()

createRoot(document.getElementById('root')!).render(
  <StrictMode>
    <App />
  </StrictMode>,
)
