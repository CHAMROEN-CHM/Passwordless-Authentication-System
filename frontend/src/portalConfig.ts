// The portal's public configuration: where the AccessHub API and Keycloak live, and which realm and OIDC
// client to use. These values are NOT secret - they ship inside the JavaScript every visitor downloads - so
// nothing secret may ever be added here.
//
// This file is shared: `vite.config.ts` validates the values when the dev server starts or a build runs
// (a bad value stops it immediately), and the browser code validates them again in `config.ts`.

export interface RawPortalConfig {
  apiUrl?: string
  keycloakUrl?: string
  keycloakRealm?: string
  oidcClientId?: string
}

export interface PortalConfig {
  /** e.g. "http://localhost:8010" - the only place the portal ever sends an access token. */
  readonly apiOrigin: string
  /** e.g. "http://localhost:8080" */
  readonly keycloakOrigin: string
  readonly keycloakRealm: string
  readonly oidcClientId: string
  /** The OIDC issuer, e.g. "http://localhost:8080/realms/accesshub". */
  readonly authority: string
}

export interface ConfigProblem {
  key: keyof RawPortalConfig
  reason: string
}

export class PortalConfigError extends Error {
  readonly problems: readonly ConfigProblem[]

  constructor(problems: readonly ConfigProblem[], describeKey: (key: keyof RawPortalConfig) => string = String) {
    // Names and reasons only: never echo the rejected values back.
    super(`Invalid portal configuration: ${problems.map((p) => `${describeKey(p.key)} ${p.reason}`).join('; ')}`)
    this.name = 'PortalConfigError'
    this.problems = problems
  }
}

// http:// is accepted only for this computer (the local development stack). Anywhere else it must be https.
const LOOPBACK_HOSTNAMES = new Set(['localhost', '127.0.0.1', '[::1]'])
// Realm and client ids end up in URLs, so only a conservative set of characters is accepted.
const REALM = /^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$/
const CLIENT_ID = /^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$/

function checkOrigin(value: string | undefined): { origin: string } | { reason: string } {
  if (value === undefined || value === '') return { reason: 'is missing' }
  let url: URL
  try {
    url = new URL(value)
  } catch {
    return { reason: 'is not a valid URL' }
  }
  if (url.protocol !== 'https:' && url.protocol !== 'http:') return { reason: 'must be an http(s) URL' }
  if (url.username !== '' || url.password !== '') return { reason: 'must not contain a user name or password' }
  if (url.pathname !== '/' || url.search !== '' || url.hash !== '' || /[?#]/.test(value)) {
    return { reason: 'must be an origin only (no path, query or fragment)' }
  }
  if (url.protocol === 'http:' && !LOOPBACK_HOSTNAMES.has(url.hostname)) {
    return { reason: 'must use https (http is allowed only for localhost)' }
  }
  return { origin: url.origin }
}

/** Validates raw values and returns a frozen config. Throws PortalConfigError listing every problem. */
export function parsePortalConfig(
  raw: RawPortalConfig,
  describeKey?: (key: keyof RawPortalConfig) => string,
): PortalConfig {
  const problems: ConfigProblem[] = []
  const api = checkOrigin(raw.apiUrl)
  if ('reason' in api) problems.push({ key: 'apiUrl', reason: api.reason })
  const keycloak = checkOrigin(raw.keycloakUrl)
  if ('reason' in keycloak) problems.push({ key: 'keycloakUrl', reason: keycloak.reason })
  const realm = raw.keycloakRealm ?? ''
  if (!REALM.test(realm)) problems.push({ key: 'keycloakRealm', reason: realm ? 'has unsupported characters' : 'is missing' })
  const clientId = raw.oidcClientId ?? ''
  if (!CLIENT_ID.test(clientId)) {
    problems.push({ key: 'oidcClientId', reason: clientId ? 'has unsupported characters' : 'is missing' })
  }
  if ('reason' in api || 'reason' in keycloak || problems.length > 0) throw new PortalConfigError(problems, describeKey)

  return Object.freeze({
    apiOrigin: api.origin,
    keycloakOrigin: keycloak.origin,
    keycloakRealm: realm,
    oidcClientId: clientId,
    authority: `${keycloak.origin}/realms/${realm}`,
  })
}

/** The same values in raw form (what `vite.config.ts` hands to the browser bundle). */
export function toRawPortalConfig(config: PortalConfig): Required<RawPortalConfig> {
  return {
    apiUrl: config.apiOrigin,
    keycloakUrl: config.keycloakOrigin,
    keycloakRealm: config.keycloakRealm,
    oidcClientId: config.oidcClientId,
  }
}
