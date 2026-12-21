export function getPageRedactionSegments(pageLayout, matches, selectedIds) {
  if (!pageLayout || !Number.isInteger(pageLayout.start)) return []

  const selected = new Set(selectedIds)
  const segments = []
  for (const match of matches) {
    if (!selected.has(match.id)) continue
    for (const item of pageLayout.items) {
      const itemStart = pageLayout.start + item.start
      const itemEnd = pageLayout.start + item.end
      const start = Math.max(match.start, itemStart)
      const end = Math.min(match.end, itemEnd)
      if (start >= end) continue
      segments.push({
        item,
        matchId: match.id,
        from: item.charStart + start - itemStart,
        to: item.charStart + end - itemStart,
      })
    }
  }
  return segments
}

export function drawPdfRedactions(context, pdfjs, viewport, styles, segments) {
  const redactedIds = new Set()
  for (const segment of segments) {
    const { item } = segment
    if (!Array.isArray(item.transform) || item.transform.length !== 6
      || !Number.isFinite(item.width) || !item.sourceLength) continue

    const transform = pdfjs.Util.transform(viewport.transform, item.transform)
    const fontHeight = Math.hypot(transform[2], transform[3])
    if (!Number.isFinite(fontHeight) || fontHeight <= 0) continue

    const style = styles[item.fontName]
    const ascent = Number.isFinite(style?.ascent) ? style.ascent : 0.8
    const descent = Number.isFinite(style?.descent) ? style.descent : -0.2
    const lineWidth = Math.max(item.width * viewport.scale, fontHeight * 0.2)
    const pad = Math.max(1.5, fontHeight * 0.08)
    const sourceText = item.sourceText || item.text
    let start
    let end

    if (typeof context.measureText === 'function' && sourceText?.length === item.sourceLength) {
      context.save()
      try {
        if (style?.fontFamily) context.font = `${fontHeight}px ${style.fontFamily}`
        const measuredWidth = context.measureText(sourceText).width
        if (measuredWidth > 0) {
          const scale = lineWidth / measuredWidth
          start = context.measureText(sourceText.slice(0, segment.from)).width * scale
          end = context.measureText(sourceText.slice(0, segment.to)).width * scale
        }
      } finally {
        context.restore()
      }
    }

    if (!Number.isFinite(start) || !Number.isFinite(end)) {
      start = (segment.from / item.sourceLength) * lineWidth
      end = (segment.to / item.sourceLength) * lineWidth
    }

    context.save()
    context.translate(transform[4], transform[5])
    context.rotate(Math.atan2(transform[1], transform[0]))
    context.fillStyle = '#000'
    context.fillRect(
      start - pad,
      -fontHeight * ascent - pad,
      Math.max(end - start, fontHeight * 0.12) + pad * 2,
      fontHeight * Math.max(ascent - descent, 1) + pad * 2,
    )
    context.restore()
    redactedIds.add(segment.matchId)
  }
  return redactedIds
}
