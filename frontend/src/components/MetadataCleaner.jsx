import { useEffect, useMemo, useRef, useState } from 'react'
import {
  AlertTriangle, ArrowDownToLine, ArrowRight, CheckCircle2, ChevronDown, ExternalLink, FileCode2, FileSpreadsheet,
  FileText, Globe2, History, Image as ImageIcon, Info, LockKeyhole, MapPin,
  RefreshCw, RotateCcw, ShieldCheck, Sparkles, Trash2, Upload, X,
} from 'lucide-react'
import {
  SUPPORTED_ACCEPT,
  classifyFile,
  cleanFileBytes,
  makeCleanedFilename,
  scanFileBytes,
  verifyCleanResult,
} from '../lib/metadataCleaner.js'
import { formatSourceSummary } from '../lib/sourceFingerprints.js'

const RISK_ORDER = { high: 0, medium: 1, low: 2 }

function formatBytes(bytes) {
  if (bytes < 1024) return `${bytes} B`
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`
}

function fileIcon(kind) {
  if (kind === 'image') return ImageIcon
  if (kind === 'text') return FileCode2
  if (kind === 'office') return FileSpreadsheet
  return FileText
}

function triggerDownload(blob, filename) {
  const url = URL.createObjectURL(blob)
  const anchor = document.createElement('a')
  anchor.href = url
  anchor.download = filename
  document.body.appendChild(anchor)
  anchor.click()
  anchor.remove()
  window.setTimeout(() => URL.revokeObjectURL(url), 1000)
}

export default function MetadataCleaner({ history = [], onRecordClean, onNavigate }) {
  const [dragging, setDragging] = useState(false)
  const [fileMeta, setFileMeta] = useState(null)
  const [fileBytes, setFileBytes] = useState(null)
  const [scanResult, setScanResult] = useState(null)
  const [selectedIds, setSelectedIds] = useState([])
  const [removeRevisions, setRemoveRevisions] = useState(true)
  const [busy, setBusy] = useState(false)
  const [stage, setStage] = useState('')
  const [error, setError] = useState('')
  const [verification, setVerification] = useState(null)
  const [beforePreviewUrl, setBeforePreviewUrl] = useState('')
  const [afterPreviewUrl, setAfterPreviewUrl] = useState('')
  const [cleanedDownload, setCleanedDownload] = useState(null)
  const fileInputRef = useRef(null)

  useEffect(() => () => {
    if (beforePreviewUrl) URL.revokeObjectURL(beforePreviewUrl)
    if (afterPreviewUrl) URL.revokeObjectURL(afterPreviewUrl)
  }, [beforePreviewUrl, afterPreviewUrl])

  function resetState() {
    if (beforePreviewUrl) URL.revokeObjectURL(beforePreviewUrl)
    if (afterPreviewUrl) URL.revokeObjectURL(afterPreviewUrl)
    setBeforePreviewUrl('')
    setAfterPreviewUrl('')
    setFileMeta(null)
    setFileBytes(null)
    setScanResult(null)
    setSelectedIds([])
    setVerification(null)
    setCleanedDownload(null)
    setError('')
    setStage('')
    if (fileInputRef.current) fileInputRef.current.value = ''
  }

  async function processUploadedFile(file) {
    if (!file) return
    resetState()
    const info = classifyFile(file.name)
    if (!info) {
      setError('Unsupported file type. Upload a DOCX, PPTX, XLSX, PDF, JPG, PNG, WebP, TXT, or MD file.')
      return
    }
    if (file.size > 50 * 1024 * 1024) {
      setError('This file is larger than 50 MB. Please choose a smaller file for local browser processing.')
      return
    }

    setBusy(true)
    setStage('Scanning metadata locally…')
    try {
      const bytes = new Uint8Array(await file.arrayBuffer())
      const result = await scanFileBytes(file.name, bytes)
      setFileMeta({ name: file.name, size: file.size, ext: info.ext, kind: info.kind, mimeType: info.mimeType })
      setFileBytes(bytes)
      setScanResult(result)
      setSelectedIds(result.findings.map((item) => item.id))
      setRemoveRevisions(true)

      if (info.kind === 'image') {
        setBeforePreviewUrl(URL.createObjectURL(new Blob([bytes], { type: info.mimeType })))
      }
    } catch (scanError) {
      setError(scanError?.message || 'Could not inspect this file. Make sure it is not corrupted.')
    } finally {
      setBusy(false)
      setStage('')
    }
  }

  function handleFileChange(event) {
    const file = event.target.files?.[0]
    if (file) void processUploadedFile(file)
  }

  function handleDrop(event) {
    event.preventDefault()
    setDragging(false)
    const file = event.dataTransfer?.files?.[0]
    if (file) void processUploadedFile(file)
  }

  function handleDragOver(event) {
    event.preventDefault()
    if (!dragging) setDragging(true)
  }

  function handleDragLeave(event) {
    if (event.currentTarget.contains(event.relatedTarget)) return
    setDragging(false)
  }

  const orderedFindings = useMemo(() => {
    if (!scanResult?.findings) return []
    return [...scanResult.findings].sort((a, b) => (RISK_ORDER[a.risk] ?? 3) - (RISK_ORDER[b.risk] ?? 3))
  }, [scanResult])

  const riskCounts = useMemo(() => orderedFindings.reduce((acc, item) => {
    acc[item.risk] = (acc[item.risk] || 0) + 1
    return acc
  }, { high: 0, medium: 0, low: 0 }), [orderedFindings])

  const allSelected = orderedFindings.length > 0 && selectedIds.length === orderedFindings.length
  const someSelected = selectedIds.length > 0 && selectedIds.length < orderedFindings.length
  const isImage = scanResult?.kind === 'image'
  const isOfficeWithRevisions = scanResult?.kind === 'office' && scanResult?.hasRevisionFindings

  function toggleSelectAll() {
    if (allSelected) {
      setSelectedIds([])
    } else {
      setSelectedIds(orderedFindings.map((item) => item.id))
    }
    setVerification(null)
  }

  function toggleRow(id) {
    setSelectedIds((prev) => (prev.includes(id) ? prev.filter((item) => item !== id) : [...prev, id]))
    setVerification(null)
  }

  function toggleRevisionsOption(checked) {
    setRemoveRevisions(checked)
    const revisionIds = orderedFindings.filter((item) => item.category === 'revision').map((item) => item.id)
    setSelectedIds((prev) => {
      if (checked) return [...new Set([...prev, ...revisionIds])]
      return prev.filter((id) => !revisionIds.includes(id))
    })
    setVerification(null)
  }

  async function handleCleanAndDownload() {
    if (!fileMeta || !fileBytes || !scanResult || !selectedIds.length) return
    setBusy(true)
    setError('')
    setStage('Cleaning file locally…')

    try {
      const cleaned = await cleanFileBytes(fileMeta.name, fileBytes, scanResult, selectedIds)
      setStage('Re-scanning cleaned output bytes to verify…')
      const cleanedName = makeCleanedFilename(fileMeta.name)
      const rescan = await scanFileBytes(cleanedName, cleaned.bytes)
      const report = verifyCleanResult(
        orderedFindings,
        selectedIds,
        rescan.findings,
        scanResult.kind,
      )

      if (isImage) {
        if (afterPreviewUrl) URL.revokeObjectURL(afterPreviewUrl)
        setAfterPreviewUrl(URL.createObjectURL(new Blob([cleaned.bytes], { type: cleaned.mimeType })))
      }

      const blob = new Blob([cleaned.bytes], { type: cleaned.mimeType })
      setCleanedDownload({ blob, filename: cleanedName, size: cleaned.bytes.byteLength })
      triggerDownload(blob, cleanedName)

      setVerification({
        ...report,
        beforeSource: scanResult.sourceDetection || null,
        afterSource: rescan.sourceDetection || null,
        filename: cleanedName,
        originalSize: fileMeta.size,
        cleanedSize: cleaned.bytes.byteLength,
        unitLabel: scanResult.kind === 'text' ? 'hidden character' : 'field',
      })

      onRecordClean?.({
        id: `clean-${Date.now()}`,
        fileName: fileMeta.name,
        fileType: fileMeta.ext.toUpperCase(),
        date: new Date().toISOString(),
        foundCount: scanResult.findings.length,
        removedCount: report.removedCount,
        verifiedClean: report.verifiedClean,
      })
    } catch (cleanError) {
      setError(cleanError?.message || 'Failed to clean this file. Please try again.')
    } finally {
      setBusy(false)
      setStage('')
    }
  }

  const ActiveIcon = fileMeta ? fileIcon(fileMeta.kind) : Upload

  return (
    <section className="page-section cleaner-page" aria-labelledby="cleaner-heading">
      <div className="page-heading heading-row">
        <div>
          <div className="eyebrow"><span className="eyebrow-line" /> 100% CLIENT-SIDE SANITIZATION</div>
          <h1 id="cleaner-heading">Metadata &amp; Hidden Data Cleaner</h1>
          <p>Inspect and strip author names, GPS coordinates, software tags, revision history, and invisible Unicode before sharing.</p>
        </div>
        <div className="local-badge" aria-label="Local processing guarantee">
          <LockKeyhole size={15} /> Your file never leaves this device
        </div>
      </div>

      {/* Upload Dropzone */}
      <section className="cleaner-card cleaner-upload-card">
        <div
          className={`cleaner-dropzone ${dragging ? 'is-dragging' : ''} ${fileMeta ? 'has-file' : ''}`}
          role="button"
          tabIndex={0}
          aria-label="Upload a file to scan for hidden metadata. Click or drag and drop."
          onClick={() => fileInputRef.current?.click()}
          onKeyDown={(event) => {
            if (event.key === 'Enter' || event.key === ' ') {
              event.preventDefault()
              fileInputRef.current?.click()
            }
          }}
          onDrop={handleDrop}
          onDragOver={handleDragOver}
          onDragLeave={handleDragLeave}
        >
          <input
            ref={fileInputRef}
            className="visually-hidden"
            type="file"
            accept={SUPPORTED_ACCEPT}
            onChange={handleFileChange}
            aria-label="Select file to scan for metadata"
          />
          <div className="cleaner-drop-icon" aria-hidden="true">
            <ActiveIcon size={24} />
          </div>
          {fileMeta ? (
            <div className="cleaner-drop-copy">
              <strong>{fileMeta.name}</strong>
              <span>{fileMeta.ext.toUpperCase()} · {formatBytes(fileMeta.size)} · Click or drop another file to replace</span>
            </div>
          ) : (
            <div className="cleaner-drop-copy">
              <strong>Drop your file here, or click to browse</strong>
              <span>Supports DOCX, PPTX, XLSX, PDF, JPG, PNG, WebP, TXT &amp; MD · Max 50 MB</span>
            </div>
          )}
          <div className="cleaner-format-pills" aria-hidden="true">
            <span>Office</span>
            <span>PDF</span>
            <span>Images</span>
            <span>Text / MD</span>
          </div>
        </div>

        <div className="cleaner-trust-strip">
          <span><ShieldCheck size={14} /> Libraries load on demand</span>
          <span><LockKeyhole size={14} /> Zero uploads · runs in browser memory</span>
          {fileMeta && (
            <button type="button" className="text-button" onClick={resetState}>
              <Trash2 size={13} /> Clear file
            </button>
          )}
        </div>

        {busy && (
          <div className="cleaner-busy" role="status" aria-live="polite">
            <RefreshCw size={15} className="cleaner-spin" />
            <span>{stage || 'Processing locally…'}</span>
          </div>
        )}

        {error && (
          <div className="cleaner-error-banner" role="alert">
            <AlertTriangle size={16} />
            <span>{error}</span>
            <button type="button" className="icon-button" aria-label="Dismiss error" onClick={() => setError('')}>
              <X size={14} />
            </button>
          </div>
        )}
      </section>

      {/* GPS Warning Banner for images */}
      {scanResult?.gpsInfo && !verification && (
        <div className="cleaner-gps-banner" role="alert">
          <div className="cleaner-gps-icon" aria-hidden="true"><MapPin size={19} /></div>
          <div className="cleaner-gps-copy">
            <strong>GPS location detected in this image</strong>
            <p>
              Embedded coordinates: <code>{scanResult.gpsInfo.label}</code>
              {scanResult.gpsInfo.altitude !== null ? ` · Altitude ${scanResult.gpsInfo.altitude.toFixed(1)} m` : ''}.
              Cleaning drops this location completely.
            </p>
          </div>
          <span className="cleaner-risk-pill risk-high">High risk</span>
        </div>
      )}

      {/* Warnings (e.g., C2PA notice for images) */}
      {scanResult?.warnings?.length > 0 && !verification && (
        <div className="cleaner-info-banner" role="note">
          <Info size={16} />
          <div>
            {scanResult.warnings.map((warning) => (
              <p key={warning}>{warning}</p>
            ))}
          </div>
        </div>
      )}

      {/* Image Before / After Preview */}
      {isImage && beforePreviewUrl && (
        <section className="cleaner-card cleaner-preview-card" aria-label="Image before and after preview">
          <div className="cleaner-card-head">
            <div>
              <h2>Image preview</h2>
              <p>Canvas re-encoding strips embedded EXIF, GPS, XMP, and C2PA tags while preserving visual content.</p>
            </div>
            {scanResult?.hasC2pa && <span className="cleaner-risk-pill risk-high">C2PA detected</span>}
          </div>
          <div className="cleaner-image-grid">
            <figure className="cleaner-image-pane">
              <figcaption>
                <span>Original</span>
                <small>{formatBytes(fileMeta.size)} · {scanResult.findings.length} tag{scanResult.findings.length === 1 ? '' : 's'}</small>
              </figcaption>
              <div className="cleaner-image-stage">
                <img src={beforePreviewUrl} alt={`Original preview of ${fileMeta.name}`} />
              </div>
            </figure>
            <figure className="cleaner-image-pane">
              <figcaption>
                <span>{afterPreviewUrl ? 'Cleaned output' : 'After cleaning'}</span>
                <small>
                  {verification
                    ? `${formatBytes(verification.cleanedSize)} · ${verification.verifiedClean ? 'Verified clean' : `${verification.remainingCount} remaining`}`
                    : 'Run Clean & Download to generate'}
                </small>
              </figcaption>
              <div className="cleaner-image-stage">
                {afterPreviewUrl
                  ? <img src={afterPreviewUrl} alt={`Cleaned preview of ${fileMeta.name}`} />
                  : <div className="cleaner-image-placeholder"><Sparkles size={20} /><span>Cleaned preview appears after sanitization</span></div>}
              </div>
            </figure>
          </div>
        </section>
      )}

      {/* Post-Clean Verification Banner & Before / After View */}
      {verification && (
        <>
          <section
            className={`cleaner-verify-card ${verification.verifiedClean ? 'is-clean' : 'is-partial'}`}
            role="status"
            aria-live="polite"
          >
            <div className="cleaner-verify-icon" aria-hidden="true">
              {verification.verifiedClean ? <CheckCircle2 size={24} /> : <AlertTriangle size={24} />}
            </div>
            <div className="cleaner-verify-copy">
              <h3>
                {verification.verifiedClean
                  ? 'Verified clean'
                  : `Warning: ${verification.remainingCount} selected field${verification.remainingCount === 1 ? '' : 's'} still present`}
              </h3>
              <p>
                <strong>
                  {verification.removedCount} {verification.unitLabel}{verification.removedCount === 1 ? '' : 's'} removed - {verification.remainingCount} selected field{verification.remainingCount === 1 ? '' : 's'} remaining
                </strong>
                {' '}after re-scanning <code>{verification.filename}</code>.
                {' '}Size: {formatBytes(verification.originalSize)} → {formatBytes(verification.cleanedSize)}.
                {verification.unselectedRemainingCount > 0 && (
                  <> {verification.unselectedRemainingCount} unchecked field{verification.unselectedRemainingCount === 1 ? '' : 's'} intentionally kept.</>
                )}
              </p>

              {verification.beforeSource && (
                <div className="source-transition" role="status" aria-label="Source trace before and after cleaning">
                  <span className="source-transition-item is-before">
                    <small>Before</small>
                    <strong>{formatSourceSummary(verification.beforeSource)}</strong>
                  </span>
                  <ArrowRight size={14} aria-hidden="true" />
                  <span className={`source-transition-item ${verification.afterSource?.primary ? 'is-remaining' : 'is-after'}`}>
                    <small>After</small>
                    <strong>{formatSourceSummary(verification.afterSource)}</strong>
                  </span>
                </div>
              )}

              {!verification.verifiedClean && verification.remainingFields.length > 0 && (
                <ul className="cleaner-remaining-list" aria-label="Selected fields still present after cleaning">
                  {verification.remainingFields.map((item) => (
                    <li key={item.id}>
                      <strong>{item.field}</strong>: <code>{item.value}</code>
                    </li>
                  ))}
                </ul>
              )}

              {verification.pdfLibWarnings?.length > 0 && (
                <div className="cleaner-pdflib-note" role="note">
                  <Info size={14} />
                  <div>
                    {verification.pdfLibWarnings.map((note) => <p key={note}>{note}</p>)}
                  </div>
                </div>
              )}
            </div>
          </section>

          <section className="cleaner-card cleaner-findings-card" aria-labelledby="diff-heading">
            <div className="cleaner-card-head">
              <div>
                <h2 id="diff-heading">Before / After</h2>
                <p>Re-scan comparison between the original file and the cleaned bytes written for download.</p>
              </div>
              <span className={`cleaner-risk-pill ${verification.verifiedClean ? 'risk-clean' : 'risk-medium'}`}>
                {verification.verifiedClean ? '0 remaining' : `${verification.remainingCount} remaining`}
              </span>
            </div>

            <div className="table-scroll">
              <table className="cleaner-table cleaner-diff-table">
                <thead>
                  <tr>
                    <th>Field</th>
                    <th>Before</th>
                    <th>After</th>
                  </tr>
                </thead>
                <tbody>
                  {verification.diffRows.map((row) => (
                    <tr key={row.id} className={`diff-row diff-${row.status}`}>
                      <td>
                        <div className="cleaner-field-cell">
                          <strong>{row.field}</strong>
                          <small>{row.source}</small>
                        </div>
                      </td>
                      <td>
                        <code className="cleaner-value cleaner-value-before">{row.beforeValue}</code>
                      </td>
                      <td>
                        {row.status === 'removed' ? (
                          <span className="cleaner-diff-pill is-removed">
                            <CheckCircle2 size={13} /> {row.afterValue}
                          </span>
                        ) : row.status === 'kept' ? (
                          <span className="cleaner-diff-pill is-kept">
                            Kept: {row.afterValue}
                          </span>
                        ) : (
                          <span className="cleaner-diff-pill is-remaining">
                            <AlertTriangle size={13} /> {row.afterValue}
                          </span>
                        )}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>

            <div className="cleaner-actions-bar cleaner-result-actions">
              <button
                type="button"
                className="button button-quiet"
                onClick={resetState}
              >
                <RotateCcw size={15} /> Clean another file
              </button>
              <div className="cleaner-result-buttons">
                {!verification.verifiedClean && (
                  <button
                    type="button"
                    className="button button-secondary"
                    disabled={busy}
                    onClick={handleCleanAndDownload}
                  >
                    <RefreshCw size={15} /> Try again
                  </button>
                )}
                {cleanedDownload && (
                  <button
                    type="button"
                    className="button button-primary"
                    onClick={() => triggerDownload(cleanedDownload.blob, cleanedDownload.filename)}
                  >
                    <ArrowDownToLine size={15} /> Download cleaned file
                  </button>
                )}
              </div>
            </div>
          </section>
        </>
      )}

      {/* Source Detector Card (above Findings table) */}
      {scanResult && !verification && (() => {
        const src = scanResult.sourceDetection
        const primary = src?.primary || null
        const ambiguous = Boolean(src?.ambiguous)
        const others = src?.others || []
        const evidence = src?.evidence || []
        const typeSlug = primary?.type ? primary.type.toLowerCase().replace(/\s+/g, '-') : 'unknown'
        const confSlug = primary?.confidence ? primary.confidence.toLowerCase() : 'unknown'
        return (
          <section className="cleaner-card source-card" aria-labelledby="source-detector-heading">
            <div className="source-card-top">
              <div className={`source-card-icon type-${typeSlug}`} aria-hidden="true">
                {primary?.type === 'AI tool' ? <Sparkles size={20} /> : <Globe2 size={20} />}
              </div>
              <div className="source-card-main">
                <span className="source-card-kicker" id="source-detector-heading">
                  {ambiguous ? 'Possible sources' : 'Likely made with'}
                </span>
                {primary ? (
                  <div className="source-card-title-row">
                    <h3>{primary.name}</h3>
                    {primary.website && (
                      <a
                        className="source-website-link"
                        href={primary.website}
                        target="_blank"
                        rel="noopener noreferrer"
                      >
                        {primary.website.replace(/^https?:\/\/(?:www\.)?/, '').replace(/\/$/, '')}
                        <ExternalLink size={12} aria-hidden="true" />
                      </a>
                    )}
                  </div>
                ) : (
                  <h3 className="source-unknown">Unknown - metadata may already be removed</h3>
                )}
              </div>
              {primary && (
                <div className="source-badges">
                  <span className={`source-type-badge type-${typeSlug}`}>{primary.type}</span>
                  <span className={`source-confidence-badge conf-${confSlug}`}>
                    {primary.confidence} confidence
                  </span>
                </div>
              )}
            </div>

            {others.length > 0 && (
              <div className="source-others">
                <span className="source-others-label">
                  {ambiguous ? 'Also possible:' : 'Other possibilities:'}
                </span>
                <div className="source-others-chips">
                  {others.map((item) => (
                    <span key={item.name} className="source-other-chip">
                      {item.name}
                      <small>{item.confidence}</small>
                    </span>
                  ))}
                </div>
              </div>
            )}

            {evidence.length > 0 && (
              <details className="source-evidence-details">
                <summary>
                  <span>Why we think so ({evidence.length} clue{evidence.length === 1 ? '' : 's'})</span>
                  <ChevronDown size={15} className="source-evidence-chevron" />
                </summary>
                <ul className="source-evidence-list">
                  {evidence.map((item, index) => (
                    <li key={`${item.field}-${index}`}>
                      <strong>{item.field}</strong>
                      <code>{item.value}</code>
                    </li>
                  ))}
                </ul>
              </details>
            )}

            <p className="source-disclaimer">
              <Info size={13} aria-hidden="true" />
              Based only on metadata in the file. Cannot prove who wrote the content or whether text was AI-written.
            </p>
          </section>
        )
      })()}

      {/* Findings Table (Pre-Clean Selection Screen) */}
      {scanResult && !verification && (
        <section className="cleaner-card cleaner-findings-card" aria-labelledby="findings-heading">
          <div className="cleaner-card-head">
            <div>
              <h2 id="findings-heading">Findings</h2>
              <p>
                {orderedFindings.length
                  ? 'Select the metadata and hidden data you want to remove before downloading.'
                  : 'No removable metadata or hidden characters were found in this file.'}
              </p>
            </div>
            <div className="cleaner-risk-summary" aria-label="Findings risk breakdown">
              <span className="cleaner-risk-pill risk-high">High {riskCounts.high}</span>
              <span className="cleaner-risk-pill risk-medium">Medium {riskCounts.medium}</span>
              <span className="cleaner-risk-pill risk-low">Low {riskCounts.low}</span>
            </div>
          </div>

          {isOfficeWithRevisions && (
            <label className="cleaner-revision-toggle">
              <input
                type="checkbox"
                checked={removeRevisions}
                onChange={(event) => toggleRevisionsOption(event.target.checked)}
              />
              <span>
                <strong>Remove comments, tracked changes &amp; revision info</strong>
                <small>Unwraps inserted text, drops deleted runs, removes comments XML, and strips RSID revision markers.</small>
              </span>
            </label>
          )}

          {orderedFindings.length > 0 ? (
            <>
              <div className="cleaner-table-toolbar">
                <label className="cleaner-select-all">
                  <input
                    type="checkbox"
                    checked={allSelected}
                    ref={(el) => { if (el) el.indeterminate = someSelected }}
                    onChange={toggleSelectAll}
                    aria-label="Select all findings"
                  />
                  <span>Select all ({selectedIds.length}/{orderedFindings.length})</span>
                </label>
                {isImage && (
                  <span className="cleaner-toolbar-note">Canvas re-encoding strips all image tags together.</span>
                )}
              </div>

              <div className="table-scroll">
                <table className="cleaner-table">
                  <thead>
                    <tr>
                      <th className="checkbox-col"><span className="visually-hidden">Select</span></th>
                      <th>Field</th>
                      <th>Current value</th>
                      <th>Risk</th>
                    </tr>
                  </thead>
                  <tbody>
                    {orderedFindings.map((item) => {
                      const checked = selectedIds.includes(item.id)
                      return (
                        <tr key={item.id} className={checked ? 'is-selected' : ''}>
                          <td>
                            <input
                              type="checkbox"
                              checked={checked}
                              onChange={() => toggleRow(item.id)}
                              aria-label={`Remove ${item.field} (${item.risk} risk)`}
                            />
                          </td>
                          <td>
                            <div className="cleaner-field-cell">
                              <strong>{item.field}</strong>
                              <small>{item.source}</small>
                            </div>
                          </td>
                          <td>
                            <code className="cleaner-value">{item.value}</code>
                          </td>
                          <td>
                            <span className={`cleaner-risk-pill risk-${item.risk}`}>{item.risk}</span>
                          </td>
                        </tr>
                      )
                    })}
                  </tbody>
                </table>
              </div>

              <div className="cleaner-actions-bar">
                <span className="cleaner-actions-note">
                  <LockKeyhole size={14} /> Output saves as <code>{makeCleanedFilename(fileMeta.name)}</code>
                </span>
                <button
                  type="button"
                  className="button button-primary"
                  disabled={busy || !selectedIds.length}
                  onClick={handleCleanAndDownload}
                >
                  {busy
                    ? <><span className="spinner" /> Cleaning…</>
                    : <><ShieldCheck size={16} /> Clean &amp; Download</>}
                </button>
              </div>
            </>
          ) : (
            <div className="cleaner-empty-findings">
              <CheckCircle2 size={28} />
              <h3>This file is already clean</h3>
              <p>No removable metadata, GPS coordinates, revision history, or invisible Unicode characters were detected.</p>
            </div>
          )}
        </section>
      )}

      {/* Recent Local Cleaning Summary */}
      {history.length > 0 && !scanResult && (
        <section className="cleaner-card cleaner-recent-card" aria-label="Recent cleaning summaries">
          <div className="cleaner-card-head">
            <div>
              <h2>Recent cleaned files</h2>
              <p>Browser-local counts only — original file names and values never leave this device.</p>
            </div>
            {onNavigate && (
              <button type="button" className="text-button" onClick={() => onNavigate('history')}>
                <History size={13} /> View history
              </button>
            )}
          </div>
          <div className="cleaner-recent-list">
            {history.slice(0, 4).map((entry) => (
              <div key={entry.id} className="cleaner-recent-row">
                <span className="cleaner-recent-type">{entry.fileType}</span>
                <div className="cleaner-recent-info">
                  <strong>{entry.fileName}</strong>
                  <small>{new Date(entry.date).toLocaleString()} · {entry.removedCount} removed</small>
                </div>
                <span className={`cleaner-risk-pill ${entry.verifiedClean ? 'risk-clean' : 'risk-medium'}`}>
                  {entry.verifiedClean ? 'Verified clean' : 'Partial'}
                </span>
              </div>
            ))}
          </div>
        </section>
      )}
    </section>
  )
}
