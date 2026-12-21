import { useEffect, useState } from 'react'
import { ChevronLeft, ChevronRight, FileText, Minus, Plus, ShieldCheck } from 'lucide-react'
import { renderPdfPage } from '../lib/pdfRedaction.js'

export default function PdfPagePreview({
  pdfFile,
  matches,
  selected,
  showComparison = false,
  mobileCompare = 'redacted',
  setMobileCompare,
  pdfMaskMode = 'blackbox',
  pdfReplacement = '[REDACTED]',
}) {
  const [pageNumber, setPageNumber] = useState(1)
  const [zoom, setZoom] = useState(1)
  const [rendered, setRendered] = useState(null)
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState('')

  useEffect(() => {
    setPageNumber(1)
    setZoom(1)
  }, [pdfFile])

  useEffect(() => {
    let active = true
    setRendered(null)
    setError('')
    setLoading(true)
    renderPdfPage(
      pdfFile.bytes,
      pageNumber,
      pdfFile.pageLayouts,
      showComparison ? matches : [],
      showComparison ? selected : [],
      1.4 * zoom,
      { mode: pdfMaskMode, replacement: pdfReplacement },
    )
      .then((result) => {
        if (active) setRendered(result)
      })
      .catch((renderError) => {
        if (active) setError(renderError.message || 'Could not render this PDF page.')
      })
      .finally(() => {
        if (active) setLoading(false)
      })
    return () => { active = false }
  }, [pdfFile, pageNumber, zoom, matches, selected, showComparison, pdfMaskMode, pdfReplacement])

  function changePage(value) {
    if (!Number.isInteger(value)) return
    setPageNumber(Math.min(pdfFile.pages, Math.max(1, value)))
  }

  const originalPane = (
    <div className={`comparison-pane pdf-page-pane ${showComparison && mobileCompare !== 'original' ? '' : 'mobile-visible'}`}>
      <div className="pane-title">
        <span><FileText size={15} /> {showComparison ? 'Original document' : 'Uploaded PDF'}</span>
        <small>{showComparison ? 'Unchanged source' : `Page ${pageNumber}`}</small>
      </div>
      <div className="pdf-page-stage">
        {rendered
          ? <img src={rendered.original} alt={`Original PDF page ${pageNumber}`} style={{ width: `${zoom * 100}%` }} />
          : <p role={error ? 'alert' : 'status'}>{error || (loading ? 'Rendering PDF page…' : '')}</p>}
      </div>
    </div>
  )

  const redactedPane = (
    <div className={`comparison-pane pdf-page-pane redacted-pane ${mobileCompare === 'redacted' ? 'mobile-visible' : ''}`}>
      <div className="pane-title">
        <span><ShieldCheck size={15} /> Redacted document</span>
        <small>{selected.length} item{selected.length === 1 ? '' : 's'} removed</small>
      </div>
      <div className="pdf-page-stage">
        {rendered
          ? <img src={rendered.redacted} alt={`Redacted PDF page ${pageNumber}`} style={{ width: `${zoom * 100}%` }} />
          : <p role={error ? 'alert' : 'status'}>{error || (loading ? 'Rendering redacted page…' : '')}</p>}
      </div>
    </div>
  )

  return (
    <section className={`pdf-preview-card ${showComparison ? 'pdf-comparison-card' : ''}`} aria-label={showComparison ? 'PDF redaction comparison' : 'Uploaded PDF preview'}>
      <div className="pdf-preview-controls">
        <label className="pdf-page-control">
          <span>Page</span>
          <input
            aria-label="PDF page number"
            type="number"
            min="1"
            max={pdfFile.pages}
            value={pageNumber}
            onChange={(event) => changePage(Number(event.target.value))}
          />
          <span>of {pdfFile.pages}</span>
        </label>
        <div className="pdf-preview-buttons">
          <button type="button" className="icon-button" aria-label="Previous PDF page" disabled={pageNumber <= 1} onClick={() => changePage(pageNumber - 1)}><ChevronLeft size={16} /></button>
          <button type="button" className="icon-button" aria-label="Next PDF page" disabled={pageNumber >= pdfFile.pages} onClick={() => changePage(pageNumber + 1)}><ChevronRight size={16} /></button>
          <span className="pdf-control-divider" />
          <button type="button" className="icon-button" aria-label="Zoom out" disabled={zoom <= 0.7} onClick={() => setZoom((value) => Math.max(0.7, value - 0.15))}><Minus size={15} /></button>
          <span className="pdf-zoom-value">{Math.round(zoom * 100)}%</span>
          <button type="button" className="icon-button" aria-label="Zoom in" disabled={zoom >= 1.8} onClick={() => setZoom((value) => Math.min(1.8, value + 0.15))}><Plus size={15} /></button>
        </div>
      </div>
      {showComparison && (
        <div className="comparison-toggle">
          <button className={mobileCompare === 'original' ? 'selected' : ''} onClick={() => setMobileCompare('original')}>Original</button>
          <button className={mobileCompare === 'redacted' ? 'selected' : ''} onClick={() => setMobileCompare('redacted')}>Redacted</button>
        </div>
      )}
      <div className={`comparison-grid pdf-preview-grid ${showComparison ? 'pdf-two-page-grid' : 'pdf-one-page-grid'}`}>
        {originalPane}
        {showComparison && redactedPane}
      </div>
    </section>
  )
}
