// Phase 7: the fixed texts for permission grants (src/access/labels.ts).
import { describe, expect, it } from 'vitest'
import { ELEVATABLE_PERMISSIONS } from '../api/types.ts'
import { grantLabel, permissionLabel } from './labels.ts'

describe('permission labels', () => {
  it('every permission a request may name has a plain label', () => {
    for (const name of ELEVATABLE_PERMISSIONS) expect(permissionLabel(name)).not.toBe(name)
  })

  it('an unknown name is shown as it is - never hidden, never guessed', () => {
    expect(permissionLabel('employee:fly')).toBe('employee:fly')
    expect(permissionLabel('toString')).toBe('toString')
  })
})

describe('grant labels', () => {
  it('a role grant is named by its role, a permission grant by its size', () => {
    expect(grantLabel({ role: 'hr_manager', permissions: null })).toBe('HR manager')
    expect(grantLabel({ role: null, permissions: ['credential:reset'] })).toBe('1 specific permission')
    expect(grantLabel({ role: null, permissions: ['employee:create', 'employee:invite', 'employee:read'] })).toBe(
      '3 specific permissions',
    )
  })
})
