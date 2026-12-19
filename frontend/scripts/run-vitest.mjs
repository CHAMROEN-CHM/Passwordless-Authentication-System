// Runs Vitest with a normalised working directory.
//
// Why: on Windows, VS Code opens folders with a lowercase drive letter ("d:\project"), while
// Node/Vite resolve files to "D:\project". Vitest 5 then loads its internals twice under two
// spellings of the same path and crashes before running any test ("Cannot read properties of
// undefined (reading 'config')"). Starting Vitest from an upper-case drive path avoids that.
// On macOS/Linux the path has no drive letter, so nothing changes.
import { spawnSync } from 'node:child_process'
import path from 'node:path'

const cwd = process.cwd().replace(/^[a-z]:/, (drive) => drive.toUpperCase())
const vitestCli = path.join(cwd, 'node_modules', 'vitest', 'vitest.mjs')

const result = spawnSync(process.execPath, [vitestCli, ...process.argv.slice(2)], {
  cwd,
  stdio: 'inherit',
})

process.exit(result.status ?? 1)
