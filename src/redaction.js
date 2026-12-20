export function applyRedactions(source, matches, selectedIds, replacement) {
  const selected = new Set(selectedIds)
  const occurrences = matches
    .filter((match) => selected.has(match.id))
    .sort((left, right) => right.start - left.start)

  let output = source
  for (const match of occurrences) {
    if (!Number.isInteger(match.start) || !Number.isInteger(match.end)
      || match.start < 0 || match.end > source.length || match.start >= match.end
      || source.slice(match.start, match.end) !== match.text) {
      throw new Error('The document changed after analysis. Analyze it again before redacting.')
    }
    output = `${output.slice(0, match.start)}${replacement}${output.slice(match.end)}`
  }
  return output
}
