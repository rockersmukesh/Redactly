import pdfWorkerUrl from 'pdfjs-dist/build/pdf.worker.min.mjs?url'

export async function extractPdfText(data) {
  const pdfjs = await import('pdfjs-dist')
  pdfjs.GlobalWorkerOptions.workerSrc = pdfWorkerUrl
  const task = pdfjs.getDocument({ data: new Uint8Array(data) })
  const document = await task.promise

  try {
    const pageLayouts = []
    for (let pageNumber = 1; pageNumber <= document.numPages; pageNumber += 1) {
      const page = await document.getPage(pageNumber)
      const content = await page.getTextContent()
      let rawText = ''
      const items = []
      for (const item of content.items) {
        if (typeof item.str !== 'string') continue
        const start = rawText.length
        rawText += `${item.str}${item.hasEOL ? '\n' : ' '}`
        if (!item.str) continue
        items.push({
          start,
          end: start + item.str.length,
          charStart: 0,
          sourceLength: item.str.length,
          sourceText: item.str,
          text: item.str,
          transform: item.transform,
          width: item.width,
          height: item.height,
          fontName: item.fontName,
        })
      }

      const leadingWhitespace = rawText.length - rawText.trimStart().length
      const text = rawText.trim()
      const textEnd = leadingWhitespace + text.length
      pageLayouts.push({
        pageNumber,
        start: null,
        text,
        items: items
          .filter((item) => item.start < textEnd && item.end > leadingWhitespace)
          .map((item) => {
            const start = Math.max(0, item.start - leadingWhitespace)
            const end = Math.min(text.length, item.end - leadingWhitespace)
            const charStart = Math.max(0, leadingWhitespace - item.start)
            return { ...item, start, end, charStart, text: item.text.slice(charStart, charStart + end - start) }
          }),
      })
    }

    let text = ''
    for (const pageLayout of pageLayouts) {
      if (!pageLayout.text) continue
      if (text) text += '\n\n'
      pageLayout.start = text.length
      text += pageLayout.text
    }
    if (!text) {
      throw new Error('No selectable text was found. This may be a scanned PDF; image-only PDFs are not supported.')
    }
    return { text, pages: document.numPages, pageLayouts }
  } finally {
    await document.destroy()
  }
}
