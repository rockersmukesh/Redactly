import pdfWorkerUrl from 'pdfjs-dist/build/pdf.worker.min.mjs?url'
import { drawPdfRedactions, getPageRedactionSegments } from './pdfGeometry.js'

async function openPdf(data) {
  const pdfjs = await import('pdfjs-dist')
  pdfjs.GlobalWorkerOptions.workerSrc = pdfWorkerUrl
  const document = await pdfjs.getDocument({ data: new Uint8Array(data) }).promise
  return { document, pdfjs }
}

function createPageCanvas(viewport) {
  const canvas = window.document.createElement('canvas')
  canvas.width = Math.ceil(viewport.width)
  canvas.height = Math.ceil(viewport.height)
  const context = canvas.getContext('2d', { alpha: false })
  if (!context) throw new Error('This browser could not create a PDF preview canvas.')
  context.fillStyle = '#fff'
  context.fillRect(0, 0, canvas.width, canvas.height)
  return { canvas, context }
}

function paintRedactions(context, pdfjs, viewport, textContent, pageLayout, matches, selectedIds, maskOptions) {
  const segments = getPageRedactionSegments(pageLayout, matches, selectedIds)
  const redactedIds = drawPdfRedactions(context, pdfjs, viewport, textContent.styles, segments, maskOptions)
  const pageEnd = pageLayout.start + pageLayout.text.length
  const expectedMatches = matches.filter((match) => selectedIds.includes(match.id)
    && match.start < pageEnd && match.end > pageLayout.start)
  const coveredCharacters = new Map()
  for (const segment of segments) {
    const textStart = segment.from - segment.item.charStart
    const textEnd = segment.to - segment.item.charStart
    const covered = segment.item.text.slice(textStart, textEnd).replace(/\s/g, '').length
    coveredCharacters.set(segment.matchId, (coveredCharacters.get(segment.matchId) || 0) + covered)
  }
  const missingIds = expectedMatches
    .filter((match) => {
      const start = Math.max(match.start, pageLayout.start) - pageLayout.start
      const end = Math.min(match.end, pageEnd) - pageLayout.start
      const expected = pageLayout.text.slice(start, end).replace(/\s/g, '').length
      return !redactedIds.has(match.id) || (coveredCharacters.get(match.id) || 0) < expected
    })
    .map((match) => match.id)
  if (missingIds.length) {
    throw new Error('Could not safely position every selected redaction on this PDF page. No redacted PDF was created.')
  }
  return redactedIds
}

export async function renderPdfPage(data, pageNumber, pageLayouts, matches, selectedIds, scale = 1.4, maskOptions = {}) {
  const { document, pdfjs } = await openPdf(data)
  try {
    const page = await document.getPage(pageNumber)
    const viewport = page.getViewport({ scale })
    const { canvas, context } = createPageCanvas(viewport)
    const textContent = await page.getTextContent()
    await page.render({ canvasContext: context, viewport }).promise
    const original = canvas.toDataURL('image/png')
    const pageLayout = pageLayouts.find((layout) => layout.pageNumber === pageNumber)
    if (selectedIds.length) {
      if (!pageLayout || !Number.isInteger(pageLayout.start)) {
        throw new Error('Could not match the selected redactions to this PDF page.')
      }
      paintRedactions(context, pdfjs, viewport, textContent, pageLayout, matches, selectedIds, maskOptions)
    }
    return { original, redacted: canvas.toDataURL('image/png') }
  } finally {
    await document.destroy()
  }
}

export async function createRedactedPdf(data, pageLayouts, matches, selectedIds, maskOptions = {}) {
  if (!selectedIds.length) throw new Error('Select at least one match before downloading a redacted PDF.')

  const { PDFDocument } = await import('pdf-lib')
  const output = await PDFDocument.create()
  const { document, pdfjs } = await openPdf(data)
  const redactedIds = new Set()
  try {
    for (let pageNumber = 1; pageNumber <= document.numPages; pageNumber += 1) {
      const page = await document.getPage(pageNumber)
      const scale = 2
      const viewport = page.getViewport({ scale })
      const { canvas, context } = createPageCanvas(viewport)
      const textContent = await page.getTextContent()
      await page.render({ canvasContext: context, viewport }).promise

      const pageLayout = pageLayouts.find((layout) => layout.pageNumber === pageNumber)
      if (pageLayout && Number.isInteger(pageLayout.start)) {
        for (const id of paintRedactions(
          context,
          pdfjs,
          viewport,
          textContent,
          pageLayout,
          matches,
          selectedIds,
          maskOptions,
        )) redactedIds.add(id)
      }

      const png = await new Promise((resolve, reject) => {
        canvas.toBlob((blob) => {
          if (blob) resolve(blob)
          else reject(new Error('Could not encode the redacted PDF page.'))
        }, 'image/png')
      })
      const image = await output.embedPng(await png.arrayBuffer())
      const pageViewport = page.getViewport({ scale: 1 })
      const outputPage = output.addPage([pageViewport.width, pageViewport.height])
      outputPage.drawImage(image, {
        x: 0,
        y: 0,
        width: pageViewport.width,
        height: pageViewport.height,
      })
      canvas.width = 0
      canvas.height = 0
    }

    const missingIds = selectedIds.filter((id) => !redactedIds.has(id))
    if (missingIds.length) {
      throw new Error('Could not safely position every selected redaction. No redacted PDF was created.')
    }
    return await output.save()
  } finally {
    await document.destroy()
  }
}
