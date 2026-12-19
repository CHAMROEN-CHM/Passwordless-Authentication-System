// @vitest-environment node
//
// Source-level security rules for the portal. They run with the normal tests, so a risky API cannot
// creep into the code unnoticed. (The linter enforces some of these as well; this is the second line.)
//
// Every rule looks at CODE only. Comments are removed first, using Vite's own TypeScript/JSX parser: a
// comment can neither trigger a rule nor satisfy one, and "//" inside a string, regex, template or JSX text
// is not mistaken for a comment. Every rule also proves that it catches its own examples.
import { readFileSync, readdirSync } from 'node:fs'
import path from 'node:path'
import { parseSync } from 'vite'
import { describe, expect, it } from 'vitest'
import { inlineCodeProblems } from '../csp-plugins.ts'

const ROOT = path.resolve(import.meta.dirname, '..')

/** The parsed file. A file that does not parse fails the test: never a silent "nothing found". */
function parse(file: string, text: string) {
  const result = parseSync(file, text)
  if (result.errors.length > 0) throw new Error(`${file} does not parse`)
  return result
}

/** The code without its comments. Each comment becomes spaces (newlines kept), so nothing else moves. */
function withoutComments(file: string, text: string): string {
  let code = ''
  let last = 0
  for (const { start, end } of parse(file, text).comments) {
    code += text.slice(last, start) + text.slice(start, end).replace(/[^\n]/g, ' ')
    last = end
  }
  return code + text.slice(last)
}

function sourceFiles(dir: string): string[] {
  return readdirSync(dir, { withFileTypes: true }).flatMap((entry) => {
    const full = path.join(dir, entry.name)
    if (entry.isDirectory()) return entry.name === 'test' ? [] : sourceFiles(full)
    return /\.(ts|tsx)$/.test(entry.name) && !/\.test\.(ts|tsx)$/.test(entry.name) ? [full] : []
  })
}

const SOURCES = sourceFiles(path.join(ROOT, 'src')).map((file) => ({
  file: path.relative(ROOT, file).split(path.sep).join('/'),
  code: withoutComments(file, readFileSync(file, 'utf8')),
}))

function codeOf(file: string): string {
  const source = SOURCES.find((s) => s.file === file)
  if (source === undefined) throw new Error(`${file} is missing`)
  return source.code
}

interface Rule {
  name: string
  pattern: RegExp
  /** Files where the API is allowed (decided in the Phase 3.6 plan). */
  allowedIn?: string[]
  /** Code the rule must catch: proof that the pattern works. */
  catches: string[]
}

// Any way to read the FULL page address. On /invite it holds the invitation token until capture.ts removes
// it, so only capture.ts may read it. Caught: `location` used for anything except .pathname, .origin or
// .reload() - this covers location.hash / .href / .search, String(location), `${location}` and
// destructuring such as `const { hash } = window.location` - and document.URL / documentURI, baseURI, the
// Navigation API, performance entries (a navigation entry's name is the URL) and the hashchange event.
const PAGE_ADDRESS =
  /\blocation\b(?!\s*\.\s*(?:pathname|origin|reload)\b)|\bdocument\s*\.\s*(?:URL|documentURI)\b|\bbaseURI\b|\bnavigation\s*\.|\bperformance\s*\.\s*getEntries|\bhashchange\b/

const RULES: Rule[] = [
  { name: 'localStorage (tokens and state never go there)', pattern: /\blocalStorage\b/, catches: ["localStorage.setItem('k', value)"] },
  {
    name: 'sessionStorage (only for the OIDC redirect transaction)',
    pattern: /\bsessionStorage\b/,
    allowedIn: ['src/auth/oidc.ts'],
    catches: ["window.sessionStorage.getItem('k')"],
  },
  {
    // The library's own defaults keep the transaction in localStorage and the tokens in sessionStorage; only the one
    // reviewed client in src/auth/oidc.ts (memory-only tokens, no silent renewal, no iframes) may use it.
    name: 'oidc-client-ts (only the configured client in src/auth/oidc.ts)',
    pattern: /\bfrom\s*['"]oidc-client-ts['"]|\bimport\s*\(\s*['"]oidc-client-ts['"]\s*\)/,
    allowedIn: ['src/auth/oidc.ts'],
    catches: ["import { UserManager } from 'oidc-client-ts'", "import type { User } from 'oidc-client-ts'", "const lib = await import('oidc-client-ts')"],
  },
  {
    // A completed sign-in is not yet trusted: only src/auth/callback.ts may complete one, because it always verifies
    // the ID token (verifySignIn) right after and discards the sign-in if that fails.
    name: 'completeSignIn() (only the callback flow, which always verifies the ID token)',
    pattern: /\bcompleteSignIn\s*\(/,
    allowedIn: ['src/auth/oidc.ts', 'src/auth/callback.ts'],
    catches: ['const done = await completeSignIn()', 'completeSignIn (manager)'],
  },
  {
    // Step 4: a session starts ONLY from the verified callback result, and only src/auth/session.ts turns that result
    // into a session (binding the held tokens to the verified subject). No page may take the result directly.
    name: 'processCallbackOnce (only the session takes the verified callback result)',
    pattern: /\bprocessCallbackOnce\b/,
    allowedIn: ['src/auth/callback.ts', 'src/auth/session.ts'],
    catches: ['const outcome = await processCallbackOnce()', "import { processCallbackOnce } from '../auth/callback.ts'"],
  },
  {
    name: 'signInFromCallback (a session starts only on the callback page)',
    pattern: /\bsignInFromCallback\b/,
    allowedIn: ['src/auth/session.ts', 'src/pages/CallbackPage.tsx'],
    catches: ['void signInFromCallback().then(show)', "import { signInFromCallback } from '../auth/session.ts'"],
  },
  {
    // Tokens stay inside the auth modules: oidc.ts (the library's in-memory store), idToken.ts (verifies the ID token)
    // and session.ts (hands the access token to an API call). No page or component ever reads a token.
    name: 'token fields (access_token / refresh_token / id_token) outside the auth modules that hold or verify them',
    pattern: /\b(?:access_token|refresh_token|id_token)\b/,
    allowedIn: ['src/auth/oidc.ts', 'src/auth/idToken.ts', 'src/auth/session.ts'],
    catches: ['user.access_token', 'const { refresh_token } = user', "user['id_token']"],
  },
  {
    // Every sign-in, renewal and sign-out goes through src/auth/session.ts: its single-flight guards (one redirect, one
    // refresh at a time, local sign-out first) cannot be bypassed by calling the OIDC layer directly.
    name: 'the OIDC client and its token operations (only src/auth/session.ts)',
    pattern: /\b(?:userManager|currentUser|renewSignIn|forgetTokens|startSignIn|startSignOut)\b/,
    allowedIn: ['src/auth/oidc.ts', 'src/auth/session.ts'],
    catches: ["await startSignIn('/account')", 'userManager().getUser()', 'void startSignOut()', 'const user = await currentUser()', 'renewSignIn ()', 'forgetTokens()'],
  },
  {
    // withAccessToken() hands an access token to a callback. Only the session itself uses it today; a later API module
    // may be added here after review - never a page or a component.
    name: 'withAccessToken (the access token never reaches pages or components)',
    pattern: /\bwithAccessToken\b/,
    allowedIn: [
      'src/auth/session.ts',
      'src/account/passkeys.ts', // 3.7: the passkey module (reviewed)
      'src/admin/employees.ts', // Phase 5: the admin console's API module (reviewed)
      'src/access/privileged.ts', // Phase 6: the privileged-access API module (reviewed)
    ],
    catches: ['await withAccessToken((token) => getMe(token))', "import { withAccessToken } from '../auth/session.ts'"],
  },
  {
    name: 'reading the full page address (it may hold the invitation token: only the invitation capture)',
    pattern: PAGE_ADDRESS,
    allowedIn: ['src/invitation/capture.ts'],
    catches: [
      'const { pathname, hash } = window.location', // exactly how capture.ts reads it
      'const { hash } = location',
      'const where = window.location',
      'window.location.hash',
      'window.location?.hash',
      'document.location.href',
      'new URL(window.location.href)',
      "window.location['hash']",
      'String(window.location)',
      'const text = `${location}`',
      'document.URL',
      'document.documentURI',
      'element.baseURI',
      'navigation.currentEntry.url',
      "performance.getEntriesByType('navigation')",
      "window.addEventListener('hashchange', onChange)",
      "const url = 'http://example.invalid/'; const { hash } = window.location", // "//" in a string is not a comment
    ],
  },
  {
    name: 'raw HTML (XSS)',
    pattern: /dangerouslySetInnerHTML|\.innerHTML\b|\.outerHTML\b|insertAdjacentHTML|document\.write/,
    catches: ['element.innerHTML = html', 'const el = <div dangerouslySetInnerHTML={{ __html: html }} />'],
  },
  {
    name: 'dynamic code (eval / new Function / string timers)',
    pattern: /\beval\s*\(|\bnew\s+Function\b|set(?:Timeout|Interval)\s*\(\s*['"`]/,
    catches: ['eval(code)', "const f = new Function('return 1')", "setTimeout('run()', 10)"],
  },
  { name: 'console output (could leak tokens into logs)', pattern: /\bconsole\./, catches: ['console.log(value)'] },
  {
    name: 'import.meta.env beyond DEV/PROD/MODE (Vite would inline every VITE_ variable)',
    pattern: /import\.meta\.env(?!\.(?:DEV|PROD|MODE)\b)/,
    catches: ['const secret = import.meta.env.VITE_SECRET', 'const all = import.meta.env'],
  },
  { name: 'cookies (the portal uses none)', pattern: /document\.cookie/, catches: ["document.cookie = 'a=b'"] },
  { name: 'window.open (opener and URL leaks)', pattern: /window\.open\s*\(/, catches: ['window.open(url)'] },
  {
    name: 'IndexedDB (nothing is stored in the browser)',
    pattern: /\bindexedDB\b|\bIDBFactory\b/,
    catches: ["indexedDB.open('accesshub')", "window.indexedDB.deleteDatabase('accesshub')"],
  },
  {
    name: 'the Cache API (nothing is stored in the browser)',
    pattern: /\bcaches\b|\bCacheStorage\b/,
    catches: ["caches.open('v1')", 'window.caches.keys()'],
  },
  {
    name: 'navigator.sendBeacon (a request that bypasses src/api/client.ts)',
    pattern: /\bsendBeacon\b/,
    catches: ['navigator.sendBeacon(url, body)'],
  },
  {
    name: 'BroadcastChannel (messages to other tabs)',
    pattern: /\bBroadcastChannel\b/,
    catches: ["const channel = new BroadcastChannel('accesshub')"],
  },
  {
    name: 'postMessage (messages to other windows, frames or workers)',
    pattern: /\bpostMessage\b/,
    catches: ["window.parent.postMessage(value, '*')", 'port.postMessage(value)'],
  },
]

describe('removing comments before the rules run', () => {
  it('removes comments only: "//" and "/*" inside strings, regexes, templates and JSX text stay code', () => {
    const text = [
      "const url = 'http://example.invalid/x' // comment A",
      String.raw`const re = /a\/*b/ /* comment B */`,
      'const t = `${url} // still code`',
      `const el = <p title="can't">Don't // JSX text</p>`,
      '/** comment C */ const after = 1',
    ].join('\n')
    const code = withoutComments('sample.tsx', text)

    for (const comment of ['comment A', 'comment B', 'comment C']) expect(code).not.toContain(comment)
    for (const kept of ["'http://example.invalid/x'", String.raw`/a\/*b/`, '// still code`', '// JSX text', 'const after = 1']) {
      expect(code).toContain(kept)
    }
    expect(code).toHaveLength(text.length)
    expect(code.split('\n')).toHaveLength(text.split('\n').length)
  })

  it('refuses a file it cannot parse, instead of reporting that nothing was found', () => {
    expect(() => withoutComments('broken.ts', 'const = ;')).toThrow(/does not parse/)
  })
})

describe('portal source code', () => {
  it('has files to check', () => {
    expect(SOURCES.length).toBeGreaterThan(10)
  })

  it.each(RULES)('the "$name" rule catches its own examples', ({ pattern, catches }) => {
    const missed = catches.filter((example) => !pattern.test(withoutComments('example.tsx', example)))
    expect(missed).toEqual([])
  })

  it.each(RULES)('uses no $name outside the approved files', ({ pattern, allowedIn = [] }) => {
    const offenders = SOURCES.filter(({ file, code }) => pattern.test(code) && !allowedIn.includes(file)).map((s) => s.file)
    expect(offenders).toEqual([])
  })

  it('the page-address rule allows the path, the origin and reload(), and ignores comments', () => {
    const allowed = [
      'window.location.pathname',
      'window.location.origin',
      'window.location.reload()',
      'const allocation = 1',
      'navigate(path)',
      '// a comment may mention window.location.hash and document.URL',
      '/* or this: const { hash } = window.location */',
    ]
    expect(allowed.filter((example) => PAGE_ADDRESS.test(withoutComments('example.tsx', example)))).toEqual([])
  })

  it('the page-address rule finds the REAL token read in capture.ts (its code, not a comment), and only that', () => {
    const code = codeOf('src/invitation/capture.ts')
    const lines = [...code.matchAll(new RegExp(PAGE_ADDRESS, 'g'))].map(({ index }) =>
      code.slice(code.lastIndexOf('\n', index) + 1, code.indexOf('\n', index)).trim(),
    )
    expect(lines).toEqual(['const { pathname, hash } = window.location'])
  })

  it('sends API requests only through src/api/client.ts', () => {
    const offenders = SOURCES.filter(({ file, code }) => /\bfetch\s*\(/.test(code) && file !== 'src/api/client.ts')
    expect(offenders.map((s) => s.file)).toEqual([])
  })
})

/**
 * Problems with main.tsx's start-up order. The first statement after the imports must be the bare call
 * `captureInvitationFromUrl()`, so it runs before anything else in main.tsx, React included. Judged on the
 * parsed program: a comment or string that mentions the call, or a call inside a function or behind an
 * `if`, does not count.
 */
function startupOrderProblems(text: string): string[] {
  const statements = parse('main.tsx', text).program.body.filter((node) => node.type !== 'ImportDeclaration')
  const code = statements.map((node) => text.slice(node.start, node.end).trim())
  const problems: string[] = []
  if (!/^captureInvitationFromUrl\(\);?$/.test(code[0] ?? '')) {
    problems.push('the first statement after the imports is not captureInvitationFromUrl()')
  }
  if (!code.slice(1).some((statement) => statement.startsWith('createRoot('))) {
    problems.push('React is not started after the capture')
  }
  return problems
}

describe('src/main.tsx', () => {
  const CALL = 'captureInvitationFromUrl()'
  const IMPORTS = "import App from './App.tsx'\nimport { captureInvitationFromUrl } from './invitation/capture.ts'\n"
  const RENDER = "createRoot(document.getElementById('root')!).render(<App />)"

  it('captures the invitation token (and cleans the address) before React renders anything', () => {
    expect(startupOrderProblems(readFileSync(path.join(ROOT, 'src', 'main.tsx'), 'utf8'))).toEqual([])
  })

  it('accepts the right order (the check is not simply always failing)', () => {
    expect(startupOrderProblems(`${IMPORTS}// start-up\n${CALL}\n\n${RENDER}\n`)).toEqual([])
  })

  it.each([
    ['the call only in a comment', `${IMPORTS}// ${CALL}\n${RENDER}\n`],
    ['a comment with the call before React, the real call after it', `${IMPORTS}/* ${CALL} */\n${RENDER}\n${CALL}\n`],
    ['the call after React starts', `${IMPORTS}${RENDER}\n${CALL}\n`],
    ['the call only in a string', `${IMPORTS}const note = '${CALL}'\n${RENDER}\n`],
    ['the call inside a function that is never called', `${IMPORTS}function later() {\n  ${CALL}\n}\n${RENDER}\n`],
    ['the call behind a condition', `${IMPORTS}if (window.name === 'x') ${CALL}\n${RENDER}\n`],
    ['no React start at all', `${IMPORTS}${CALL}\n`],
  ])('refuses %s', (_label, text) => {
    expect(startupOrderProblems(text)).not.toEqual([])
  })
})

describe('src/invitation/capture.ts', () => {
  it('uses the token variable only in the reviewed ways: never exported, returned, logged or copied', () => {
    const code = codeOf('src/invitation/capture.ts')
    const uses = code.match(/\btoken\b/g) ?? []
    const reviewed = [
      /^let token: string \| null = null$/gm, // the declaration, at the start of its line: no `export`
      /\btoken = (?:candidate|null)\b/g, // set when captured, cleared when forgotten
      /\btoken [!=]== null\b/g, // null checks
      /\bredeem\(token\)/g, // the ONLY way out: the body of the redeem request
    ].reduce((count, pattern) => count + (code.match(pattern)?.length ?? 0), 0)

    expect(uses.length).toBeGreaterThan(0)
    expect(uses).toHaveLength(reviewed)
  })
})

describe('package.json', () => {
  const pkg = JSON.parse(readFileSync(path.join(ROOT, 'package.json'), 'utf8')) as Record<string, Record<string, string>>

  it('pins every dependency to an exact version', () => {
    const loose = Object.entries({ ...pkg.dependencies, ...pkg.devDependencies }).filter(
      ([, version]) => !/^\d+\.\d+\.\d+$/.test(version),
    )
    expect(loose).toEqual([])
  })

  it('has no install-time scripts', () => {
    const scripts = Object.keys(pkg.scripts ?? {})
    expect(scripts.filter((name) => /^(pre|post)?install$|^prepare$/.test(name))).toEqual([])
  })
})

describe('index.html', () => {
  const html = readFileSync(path.join(ROOT, 'index.html'), 'utf8')

  it('contains no inline code', () => {
    expect(inlineCodeProblems(html)).toEqual([])
  })

  it('tells the browser never to send a Referer', () => {
    expect(html).toContain('<meta name="referrer" content="no-referrer" />')
  })

  it('has no hard-coded CSP <meta> (the dev server sends a per-request header; the build adds the meta)', () => {
    expect(html).not.toMatch(/http-equiv=["']Content-Security-Policy/i)
  })
})

describe('.npmrc', () => {
  it('keeps install scripts disabled and versions exact', () => {
    const npmrc = readFileSync(path.join(ROOT, '.npmrc'), 'utf8')
    expect(npmrc).toMatch(/^ignore-scripts=true$/m)
    expect(npmrc).toMatch(/^save-exact=true$/m)
  })
})
