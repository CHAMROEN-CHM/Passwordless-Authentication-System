// @vitest-environment node
import { describe, expect, it } from 'vitest'
import { LOCAL_DEFAULTS, PORTAL_HOST, PORTAL_PORT, resolvePortalConfig } from '../portal-env.ts'

const PRODUCTION_ENV = {
  PORTAL_API_URL: 'https://api.accesshub.example',
  PORTAL_KEYCLOAK_URL: 'https://id.accesshub.example',
  PORTAL_KEYCLOAK_REALM: 'accesshub',
  PORTAL_OIDC_CLIENT_ID: 'accesshub-portal',
}

function errorMessage(run: () => unknown): string {
  try {
    run()
  } catch (error) {
    return (error as Error).message
  }
  throw new Error('expected an error')
}

describe('resolvePortalConfig', () => {
  it.each(['development', 'test', 'localhost'])('uses the local stack in mode %j', (mode) => {
    expect(resolvePortalConfig(mode, {})).toMatchObject({
      apiOrigin: LOCAL_DEFAULTS.apiUrl,
      keycloakOrigin: LOCAL_DEFAULTS.keycloakUrl,
      keycloakRealm: 'accesshub',
      oidcClientId: 'accesshub-portal',
    })
  })

  it('lets environment variables override the local defaults (e.g. a temporary test realm)', () => {
    const config = resolvePortalConfig('localhost', {
      PORTAL_KEYCLOAK_REALM: 'aht-realm-0123456789ab',
      PORTAL_API_URL: 'http://localhost:8011',
    })
    expect(config.keycloakRealm).toBe('aht-realm-0123456789ab')
    expect(config.apiOrigin).toBe('http://localhost:8011')
    expect(config.keycloakOrigin).toBe(LOCAL_DEFAULTS.keycloakUrl)
  })

  it('treats an empty variable as not set', () => {
    expect(resolvePortalConfig('development', { PORTAL_API_URL: '' }).apiOrigin).toBe(LOCAL_DEFAULTS.apiUrl)
  })

  it('has NO defaults in production: every missing variable is named', () => {
    const message = errorMessage(() => resolvePortalConfig('production', {}))
    for (const name of Object.keys(PRODUCTION_ENV)) expect(message).toContain(`${name} is missing`)
  })

  it('accepts a complete https production configuration', () => {
    expect(resolvePortalConfig('production', PRODUCTION_ENV).authority).toBe('https://id.accesshub.example/realms/accesshub')
  })

  it('refuses plain http to another computer, naming the variable but not echoing the value', () => {
    const message = errorMessage(() =>
      resolvePortalConfig('production', { ...PRODUCTION_ENV, PORTAL_API_URL: 'http://secret-host.example' }),
    )
    expect(message).toContain('PORTAL_API_URL must use https')
    expect(message).not.toContain('secret-host')
  })

  it('ignores unrelated variables', () => {
    expect(resolvePortalConfig('development', { VITE_SECRET: 'x', PORTAL_OTHER: 'y' })).toEqual(resolvePortalConfig('development', {}))
  })
})

describe('the portal address', () => {
  it('binds to this computer only, on the port the OIDC redirect URI names', () => {
    expect(PORTAL_HOST).toBe('127.0.0.1')
    expect(PORTAL_PORT).toBe(5173)
  })
})
