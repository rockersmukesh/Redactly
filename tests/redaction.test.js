import assert from 'node:assert/strict'
import test from 'node:test'
import { applyRedactions } from '../src/redaction.js'

test('redacts only selected matches and preserves all other text', () => {
  const source = 'Hi alex@example.com; phone 9876543210.'
  const matches = [
    { id: 'email-1', start: 3, end: 19, text: 'alex@example.com' },
    { id: 'phone-1', start: 27, end: 37, text: '9876543210' },
  ]

  assert.equal(applyRedactions(source, matches, ['phone-1'], '[PHONE]'),
    'Hi alex@example.com; phone [PHONE].')
})

test('redacts one of two identical values by exact occurrence offset', () => {
  const source = 'same@test.com and same@test.com'
  const matches = [
    { id: 'first', start: 0, end: 13, text: 'same@test.com' },
    { id: 'second', start: 18, end: 31, text: 'same@test.com' },
  ]

  assert.equal(applyRedactions(source, matches, ['second'], '[REDACTED]'),
    'same@test.com and [REDACTED]')
})

test('rejects stale match positions instead of redacting different content', () => {
  assert.throws(() => applyRedactions('changed', [
    { id: 'stale', start: 0, end: 5, text: 'other' },
  ], ['stale'], '[REDACTED]'), /document changed after analysis/i)
})
