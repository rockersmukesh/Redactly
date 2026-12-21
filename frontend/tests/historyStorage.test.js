import assert from 'node:assert/strict'
import test from 'node:test'
import {
  getHistoryOwner,
  getHistoryStorageKey,
  isMetadataHistoryEntry,
  isProcessingHistoryEntry,
  loadHistory,
  saveHistory,
} from '../src/lib/historyStorage.js'

function createStorage(initial = {}) {
  const values = new Map(Object.entries(initial))
  return {
    getItem(key) {
      return values.has(key) ? values.get(key) : null
    },
    setItem(key, value) {
      values.set(key, value)
    },
  }
}

const processingEntry = {
  name: 'Document · 10:30 AM',
  date: '2026-12-21T10:30:00.000Z',
  detected: 3,
  redacted: 2,
  emails: 1,
  phones: 2,
  ids: 0,
  status: 'Complete',
}

const metadataEntry = {
  id: 'clean-1',
  fileName: 'report.docx',
  fileType: 'DOCX',
  date: '2026-12-21T10:30:00.000Z',
  foundCount: 6,
  removedCount: 6,
  verifiedClean: true,
}

test('loads saved histories after recreating browser state', () => {
  const storage = createStorage()
  const owner = 'google:account-1'
  const processingKey = getHistoryStorageKey('processing', owner)
  const metadataKey = getHistoryStorageKey('metadata', owner)

  assert.equal(saveHistory(storage, processingKey, [processingEntry]), '')
  assert.equal(saveHistory(storage, metadataKey, [metadataEntry]), '')

  assert.deepEqual(loadHistory(storage, processingKey, isProcessingHistoryEntry), {
    entries: [processingEntry],
    warning: '',
  })
  assert.deepEqual(loadHistory(storage, metadataKey, isMetadataHistoryEntry), {
    entries: [metadataEntry],
    warning: '',
  })
})

test('keeps histories separated between local mode and Google accounts', () => {
  const storage = createStorage({
    'redactly-session': 'google',
    'redactly-account-id': 'account-1',
  })

  assert.equal(getHistoryOwner(storage), 'google:account-1')
  assert.notEqual(
    getHistoryStorageKey('processing', getHistoryOwner(storage)),
    getHistoryStorageKey('processing', 'google:account-2'),
  )

  storage.setItem('redactly-session', 'account')
  storage.setItem('redactly-account-id', 'acct-9')
  assert.equal(getHistoryOwner(storage), 'account:acct-9')

  storage.setItem('redactly-session', 'local')
  assert.equal(getHistoryOwner(storage), 'local')
})

test('skips invalid saved entries and reports invalid serialized history', () => {
  const storage = createStorage({
    entries: JSON.stringify([processingEntry, { documentText: 'must not be treated as history' }]),
    malformed: '{',
  })

  assert.deepEqual(loadHistory(storage, 'entries', isProcessingHistoryEntry), {
    entries: [processingEntry],
    warning: 'Some invalid saved history entries were skipped.',
  })
  assert.deepEqual(loadHistory(storage, 'malformed', isProcessingHistoryEntry), {
    entries: [],
    warning: 'Saved history could not be read because its data is invalid.',
  })
})
