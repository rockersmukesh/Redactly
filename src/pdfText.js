import pdfWorkerUrl from 'pdfjs-dist/build/pdf.worker.min.mjs?url'

export async function extractPdfText(data) {
  const pdfjs = await import('pdfjs-dist')
  pdfjs.GlobalWorkerOptions.workerSrc = pdfWorkerUrl
  const task = pdfjs.getDocument({ data: new Uint8Array(data) })
  const document = await task.promise

  try {
    const pages = []
    for (let pageNumber = 1; pageNumber <= document.numPages; pageNumber += 1) {
      const page = await document.getPage(pageNumber)
      const content = await page.getTextContent()
      pages.push(content.items
        .filter((item) => typeof item.str === 'string')
        .map((item) => `${item.str}${item.hasEOL ? '\n' : ' '}`)
        .join('')
        .trim())
    }

    const text = pages.filter(Boolean).join('\n\n')
    if (!text) {
      throw new Error('No selectable text was found. This may be a scanned PDF; image-only PDFs are not supported.')
    }
    return { text, pages: document.numPages }
  } finally {
    await document.destroy()
  }
}
