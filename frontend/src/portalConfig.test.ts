import { describe, expect, it } from 'vitest'
import { getConfig } from './config.ts'
import { PortalConfigError, parsePortalConfig, type RawPortalConfig } from './portalConfig.ts'

const LOCAL: Required<RawPortalConfig> = {
  apiUrl: 'http://localhost:8010',
  keycloakUrl: 'http://localhost:8080',
  keycloakRealm: 'accesshub',
  oidcClientId: 'accesshub-portal',
}

function problemsFor(raw: RawPortalConfig): string[] {
  try {
    parsePortalConfig(raw)
  } catch (error) {
    if (error instanceof PortalConfigError) return error.problems.map((p) => `${p.key}: ${p.reason}`)
    throw error
  }
  return []
}

describe('parsePortalConfig', () => {
  it('accepts the local stack and derives the OIDC issuer', () => {
    expect(parsePortalConfig(LOCAL)).toEqual({
      apiOrigin: 'http://localhost:8010',
      keycloakOrigin: 'http://localhost:8080',
      keycloakRealm: 'accesshub',
      oidcClientId: 'accesshub-portal',
      authority: 'http://localhost:8080/realms/accesshub',
    })
  })

  it('returns a frozen object', () => {
    expect(Object.isFrozen(parsePortalConfig(LOCAL))).toBe(true)
  })

  it('normalises a trailing slash to a plain origin', () => {
    expect(parsePortalConfig({ ...LOCAL, apiUrl: 'http://localhost:8010/' }).apiOrigin).toBe('http://localhost:8010')
  })

  it.each([
    ['https://api.example.com', 'https://api.example.com'],
    ['http://127.0.0.1:8011', 'http://127.0.0.1:8011'],
    ['http://[::1]:8010', 'http://[::1]:8010'],
  ])('accepts %s', (apiUrl, origin) => {
    expect(parsePortalConfig({ ...LOCAL, apiUrl }).apiOrigin).toBe(origin)
  })

  it.each([
    ['http://api.example.com', 'apiUrl: must use https (http is allowed only for localhost)'],
    ['http://localhost:8010/api', 'apiUrl: must be an origin only (no path, query or fragment)'],
    ['http://localhost:8010?x=1', 'apiUrl: must be an origin only (no path, query or fragment)'],
    ['http://localhost:8010#x', 'apiUrl: must be an origin only (no path, query or fragment)'],
    ['http://localhost:8010?', 'apiUrl: must be an origin only (no path, query or fragment)'],
    ['https://user:pw@api.example.com', 'apiUrl: must not contain a user name or password'],
    ['ftp://localhost', 'apiUrl: must be an http(s) URL'],
    ['javascript:alert(1)', 'apiUrl: must be an http(s) URL'],
    ['not a url', 'apiUrl: is not a valid URL'],
    ['', 'apiUrl: is missing'],
  ])('rejects the API URL %j', (apiUrl, problem) => {
    expect(problemsFor({ ...LOCAL, apiUrl })).toEqual([problem])
  })

  it.each(['', 'accesshub/../master', 'a b', '-realm', 'r'.repeat(65)])('rejects the realm %j', (keycloakRealm) => {
    expect(problemsFor({ ...LOCAL, keycloakRealm })).toHaveLength(1)
  })

  it.each(['', 'portal?x', 'a/b', '.portal'])('rejects the client id %j', (oidcClientId) => {
    expect(problemsFor({ ...LOCAL, oidcClientId })).toHaveLength(1)
  })

  it('accepts temporary test realms', () => {
    expect(parsePortalConfig({ ...LOCAL, keycloakRealm: 'aht-realm-0123456789ab' }).authority).toBe(
      'http://localhost:8080/realms/aht-realm-0123456789ab',
    )
  })

  it('reports every problem at once, and never echoes the rejected values', () => {
    const error = (() => {
      try {
        parsePortalConfig({ apiUrl: 'http://evil.example/secret-path' })
      } catch (e) {
        return e as PortalConfigError
      }
      throw new Error('expected a PortalConfigError')
    })()
    expect(error.problems.map((p) => p.key)).toEqual(['apiUrl', 'keycloakUrl', 'keycloakRealm', 'oidcClientId'])
    expect(error.message).not.toContain('secret-path')
    expect(error.message).not.toContain('evil.example')
  })
})

describe('getConfig', () => {
  it('uses the values injected at build time (local defaults under Vitest)', () => {
    expect(getConfig()).toEqual(parsePortalConfig(LOCAL))
  })
})
