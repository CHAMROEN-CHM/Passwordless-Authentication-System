import { parsePortalConfig, type PortalConfig } from './portalConfig.ts'

// `__ACCESSHUB_PORTAL_CONFIG__` is replaced at build time with the values `vite.config.ts` already validated
// (see portal-env.ts). They are checked once more here, so a broken bundle fails loudly instead of sending
// requests somewhere unexpected.
let cached: PortalConfig | undefined

export function getConfig(): PortalConfig {
  cached ??= parsePortalConfig(__ACCESSHUB_PORTAL_CONFIG__)
  return cached
}
