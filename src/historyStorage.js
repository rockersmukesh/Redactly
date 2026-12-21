function isRecord(value) {
  return value !== null && typeof value === 'object' && !Array.isArray(value)
}

export function getHistoryOwner(storage) {
  const session = storage.getItem('redactly-session')
  if (session === 'local') return 'local'
  if (session === 'google' || session === 'account') {
    const accountId = storage.getItem('redactly-account-id')
    return accountId ? `${session}:${accountId}` : null
  }
  return null
}

export function getHistoryStorageKey(kind, owner) {
  return `redactly-${kind}-history:${encodeURIComponent(owner)}`
}

export function isProcessingHistoryEntry(entry) {
  return isRecord(entry)
    && typeof entry.name === 'string'
    && typeof entry.date === 'string'
    && Number.isFinite(entry.detected)
    && Number.isFinite(entry.redacted)
    && Number.isFinite(entry.emails)
    && Number.isFinite(entry.phones)
    && Number.isFinite(entry.ids)
    && entry.status === 'Complete'
}

export function isMetadataHistoryEntry(entry) {
  return isRecord(entry)
    && typeof entry.id === 'string'
    && typeof entry.fileName === 'string'
    && typeof entry.fileType === 'string'
    && typeof entry.date === 'string'
    && Number.isFinite(entry.foundCount)
    && Number.isFinite(entry.removedCount)
    && typeof entry.verifiedClean === 'boolean'
}

export function loadHistory(storage, key, isValidEntry) {
  let serialized
  try {
    serialized = storage.getItem(key)
  } catch (error) {
    if (error instanceof DOMException) {
      return { entries: [], warning: 'Browser storage is unavailable; history could not be restored.' }
    }
    throw error
  }

  if (serialized === null) return { entries: [], warning: '' }

  let parsed
  try {
    parsed = JSON.parse(serialized)
  } catch (error) {
    if (error instanceof SyntaxError) {
      return { entries: [], warning: 'Saved history could not be read because its data is invalid.' }
    }
    throw error
  }

  if (!Array.isArray(parsed)) {
    return { entries: [], warning: 'Saved history could not be read because its data is invalid.' }
  }

  const entries = parsed.filter(isValidEntry)
  return {
    entries,
    warning: entries.length === parsed.length
      ? ''
      : 'Some invalid saved history entries were skipped.',
  }
}

export function saveHistory(storage, key, entries) {
  try {
    storage.setItem(key, JSON.stringify(entries))
    return ''
  } catch (error) {
    if (error instanceof DOMException) {
      return 'Browser storage is unavailable or full; the latest history could not be saved.'
    }
    throw error
  }
}
