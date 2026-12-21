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
        category: match.category,
        from: item.charStart + start - itemStart,
        to: item.charStart + end - itemStart,
      })
    }
  }
  return segments
}

function measureFitFontSize(context, label, baseSize, maxWidth, fontFamily) {
  if (!label || typeof context.measureText !== 'function' || maxWidth <= 0) return baseSize
  let size = baseSize
  const minSize = Math.max(5, baseSize * 0.45)
  context.font = `${size}px ${fontFamily}`
  let width = context.measureText(label).width
  if (width > maxWidth && width > 0) {
    size = Math.max(minSize, size * (maxWidth / width))
    context.font = `${size}px ${fontFamily}`
  }
  return size
}

function resolveSegmentLabel(segment, mode, replacement) {
  if (mode === 'asterisks') {
    const len = Math.max(1, segment.to - segment.from)
    return '*'.repeat(len)
  }
  if (typeof replacement === 'function') {
    return String(replacement({ id: segment.matchId, category: segment.category }) || '[REDACTED]')
  }
  return String(replacement || '[REDACTED]')
}

export function drawPdfRedactions(context, pdfjs, viewport, styles, segments, options = {}) {
  const mode = options.mode || 'blackbox'
  const replacement = options.replacement ?? '[REDACTED]'
  const redactedIds = new Set()
  const computed = []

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

    const rectX = start - pad
    const rectY = -fontHeight * ascent - pad
    const rectW = Math.max(end - start, fontHeight * 0.12) + pad * 2
    const rectH = fontHeight * Math.max(ascent - descent, 1) + pad * 2

    computed.push({ segment, transform, fontHeight, style, rectX, rectY, rectW, rectH, start, end })
    redactedIds.add(segment.matchId)
  }

  // Pass 1: permanently mask every covered text segment (black bar or clean white wipe)
  for (const box of computed) {
    context.save()
    context.translate(box.transform[4], box.transform[5])
    context.rotate(Math.atan2(box.transform[1], box.transform[0]))
    context.fillStyle = mode === 'blackbox' ? '#000' : '#fff'
    context.fillRect(box.rectX, box.rectY, box.rectW, box.rectH)
    context.restore()
  }

  // Pass 2: draw asterisks or custom replacement text on top of wiped white regions
  if (mode === 'asterisks' || mode === 'custom') {
    const drawnCustomMatches = new Set()
    for (const box of computed) {
      if (mode === 'custom' && drawnCustomMatches.has(box.segment.matchId)) continue
      drawnCustomMatches.add(box.segment.matchId)

      const label = resolveSegmentLabel(box.segment, mode, replacement)
      if (!label) continue
      const fontFamily = mode === 'asterisks'
        ? 'ui-monospace, SFMono-Regular, Menlo, Consolas, monospace'
        : (box.style?.fontFamily || 'sans-serif')

      context.save()
      context.translate(box.transform[4], box.transform[5])
      context.rotate(Math.atan2(box.transform[1], box.transform[0]))
      if (typeof context.beginPath === 'function' && typeof context.rect === 'function' && typeof context.clip === 'function') {
        context.beginPath()
        context.rect(box.rectX, box.rectY, box.rectW, box.rectH)
        context.clip()
      }
      context.fillStyle = '#111827'
      context.textBaseline = 'alphabetic'
      const baseSize = mode === 'asterisks' ? box.fontHeight * 1.05 : box.fontHeight * 0.92
      const availWidth = Math.max(box.rectW - 2, box.fontHeight * 0.4)
      const drawSize = measureFitFontSize(context, label, baseSize, availWidth, fontFamily)
      context.font = `${drawSize}px ${fontFamily}`
      context.fillText(label, box.start, mode === 'asterisks' ? box.fontHeight * 0.14 : 0)
      context.restore()
    }
  }

  return redactedIds
}
