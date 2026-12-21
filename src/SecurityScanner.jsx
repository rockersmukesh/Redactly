import { useEffect, useMemo, useState } from 'react'
import { apiUrl } from './api'
import {
  AlertTriangle, ArrowDownToLine, ArrowLeft, ArrowRight, CheckCircle2,
  ChevronDown, CircleHelp, Clock3, FileJson2, Globe2, History,
  LockKeyhole, RefreshCw, Shield, ShieldAlert, ShieldCheck, XCircle,
} from 'lucide-react'

const CATEGORIES = [
  { id: 'headers', label: 'Security headers', detail: 'Browser security response headers' },
  { id: 'tls', label: 'SSL/TLS configuration', detail: 'Certificate verification and expiry' },
  { id: 'cookies', label: 'Cookie security', detail: 'Flags only; cookie values are never shown' },
  { id: 'https', label: 'HTTPS configuration', detail: 'HTTPS availability and HTTP redirect' },
  { id: 'disclosure', label: 'Information disclosure', detail: 'Response headers and public metadata' },
  { id: 'mixed_content', label: 'Mixed content', detail: 'HTTP resource references in inspected HTML' },
  { id: 'public_endpoints', label: 'Public metadata endpoints', detail: 'robots.txt and sitemap.xml only' },
]
const ALL_CATEGORIES = CATEGORIES.map((category) => category.id)
const SEVERITIES = ['critical', 'high', 'medium', 'low', 'info']
const PROGRESS_LABELS = {
  authorization: 'Authorization and allowlist',
  connection: 'Homepage connection',
  headers: 'Security headers',
  cookies: 'Cookie attributes',
  mixed_content: 'Mixed content',
  tls: 'TLS certificate',
  https: 'HTTPS redirect',
  disclosure: 'Public metadata',
  firecrawl: 'Optional page mapping',
  summary: 'Assessment summary',
}

async function readApiJson(response, action) {
  const contentType = response.headers.get('content-type') || ''
  if (!contentType.toLowerCase().includes('application/json')) {
    if (response.status === 404) {
      throw new Error('The scanner API is missing. Restart the Flask server running on port 5000, then try again.')
    }
    throw new Error(`The local scanner returned an unexpected response while ${action}. Check that Flask is running on port 5000.`)
  }
  try {
    return await response.json()
  } catch {
    throw new Error(`The scanner returned invalid JSON while ${action}. Restart Flask and try again.`)
  }
}

function isValidOrigin(value) {
  try {
    const url = new URL(value)
    if (!['http:', 'https:'].includes(url.protocol)) return null
    if (url.username || url.password || url.search || url.hash) return null
    if (!['', '/'].includes(url.pathname)) return null
    if (url.port && url.port !== (url.protocol === 'https:' ? '443' : '80')) return null
    if (!url.hostname.includes('.')) return null
    return { origin: url.origin, hostname: url.hostname }
  } catch {
    return null
  }
}

function safeFilename(value) {
  return value.toLowerCase().replace(/[^a-z0-9.-]+/g, '-').replace(/^-|-$/g, '') || 'website'
}

function downloadBlob(blob, filename) {
  const url = URL.createObjectURL(blob)
  const anchor = document.createElement('a')
  anchor.href = url
  anchor.download = filename
  document.body.appendChild(anchor)
  anchor.click()
  anchor.remove()
  window.setTimeout(() => URL.revokeObjectURL(url), 1000)
}

function pdfSafe(value) {
  return String(value ?? '').replace(/[^\x20-\x7E]/g, '?')
}

async function createPdfReport(result) {
  const { PDFDocument, StandardFonts, rgb } = await import('pdf-lib')
  const pdf = await PDFDocument.create()
  pdf.setTitle(`Redactly Website Security Assessment - ${result.target_domain}`)
  pdf.setSubject('Authorized passive website security assessment')
  const regular = await pdf.embedFont(StandardFonts.Helvetica)
  const bold = await pdf.embedFont(StandardFonts.HelveticaBold)
  const pageSize = [595.28, 841.89]
  const colors = {
    navy: rgb(0.06, 0.1, 0.18),
    blue: rgb(0.14, 0.42, 0.84),
    text: rgb(0.14, 0.18, 0.24),
    muted: rgb(0.39, 0.44, 0.5),
    line: rgb(0.85, 0.88, 0.92),
  }
  let page
  let y
  let pageNumber = 0
  const addPage = () => {
    page = pdf.addPage(pageSize)
    pageNumber += 1
    y = 790
    page.drawRectangle({ x: 0, y: 834, width: pageSize[0], height: 8, color: colors.blue })
    page.drawText('REDACTLY  /  WEBSITE SECURITY ASSESSMENT', {
      x: 48, y: 812, size: 8, font: bold, color: colors.blue,
    })
    page.drawLine({ start: { x: 48, y: 38 }, end: { x: 547, y: 38 }, thickness: 0.7, color: colors.line })
    page.drawText(`Page ${pageNumber}`, { x: 500, y: 22, size: 8, font: regular, color: colors.muted })
  }
  const wrap = (text, font, size, width) => {
    const words = pdfSafe(text).split(/\s+/)
    const lines = []
    let line = ''
    for (const word of words) {
      const candidate = line ? `${line} ${word}` : word
      if (line && font.widthOfTextAtSize(candidate, size) > width) {
        lines.push(line)
        line = word
      } else {
        line = candidate
      }
    }
    if (line) lines.push(line)
    return lines
  }
  const write = (text, options = {}) => {
    const font = options.bold ? bold : regular
    const size = options.size || 9
    const leading = options.leading || size * 1.4
    const color = options.color || colors.text
    const indent = options.indent || 0
    const width = 499 - indent
    const lines = wrap(text, font, size, width)
    for (const line of lines) {
      if (y < 62) addPage()
      page.drawText(line, { x: 48 + indent, y, size, font, color })
      y -= leading
    }
    y -= options.after || 3
  }
  const section = (title) => {
    if (y < 92) addPage()
    y -= 5
    page.drawText(pdfSafe(title), { x: 48, y, size: 13, font: bold, color: colors.navy })
    y -= 20
  }

  addPage()
  page.drawText('Website Security Assessment', { x: 48, y: y - 25, size: 23, font: bold, color: colors.navy })
  y -= 49
  write(`Authorized target: ${result.target_domain}`, { bold: true, size: 11 })
  write(`Scan date: ${new Date(result.scan_date).toLocaleString()}`)
  write(`Authorization confirmed: ${result.authorization_confirmed ? 'Yes' : 'No'}`)
  write(`Assessment status: ${result.status}`)
  write(`Indicative score: ${result.summary.score} / 100`, { bold: true, size: 14, color: colors.blue })
  write(result.summary.score_method, { size: 8.5, color: colors.muted })

  section('Scan summary')
  write(`Checks: ${result.summary.total_checks} total, ${result.summary.passed_checks} passed, ${result.summary.failed_checks} flagged.`)
  write(`Severity totals: ${SEVERITIES.map((severity) => `${severity}: ${result.summary.severity_counts[severity]}`).join(' | ')}`)
  write(`Categories: ${result.categories.join(', ')}`)
  if (result.firecrawl_enrichment?.requested) {
    const enrichment = result.firecrawl_enrichment
    section('Optional Firecrawl page review')
    write(`Status: ${enrichment.status}; pages checked: ${enrichment.pages_checked} of ${enrichment.max_pages} maximum.`)
    if (enrichment.additional_pages_failed) {
      write(`Additional pages that could not be checked safely: ${enrichment.additional_pages_failed}.`)
    }
    if (enrichment.error) write(`Enrichment message: ${enrichment.error}`)
  }

  section('Checks performed')
  for (const check of result.checks) {
    write(`${check.status.toUpperCase()} - ${check.title}: ${check.evidence}`, { size: 8.5 })
  }

  section('Security findings')
  if (!result.findings.length) write('No findings were identified by the selected passive checks. This is not a guarantee of security.')
  for (const finding of result.findings) {
    write(`${finding.severity.toUpperCase()} - ${finding.title}`, { bold: true, size: 10 })
    write(`Status: ${finding.status} | Confidence: ${finding.confidence} | Category: ${finding.category}`, { size: 8.5 })
    write(`Description: ${finding.description}`)
    write(`Evidence: ${finding.evidence}`)
    write(`Potential impact: ${finding.impact}`)
    write(`Recommended fix: ${finding.recommended_fix}`)
    write(`Example: ${finding.technical_example}`, { size: 8.5 })
    write(`Verification: ${finding.verification}`, { size: 8.5 })
    write(`References: ${finding.owasp}; ${finding.cwe}`, { size: 8.5, color: colors.muted })
    y -= 5
  }

  section('Assessment limitations and checklist')
  for (const limitation of result.limitations) write(`- ${limitation}`, { size: 8.5 })
  write('Review each recommended fix with the website owner, test changes safely, and rerun checks after deployment.')
  return pdf.save()
}

function dateLabel(value) {
  return new Date(value).toLocaleString()
}

export default function SecurityScanner({
  view,
  currentResult,
  history,
  onComplete,
  onOpenResult,
  onClearResult,
  onNavigate,
}) {
  const [url, setUrl] = useState('')
  const [authorized, setAuthorized] = useState(false)
  const [useFirecrawl, setUseFirecrawl] = useState(false)
  const [categories, setCategories] = useState(ALL_CATEGORIES)
  const [busy, setBusy] = useState(false)
  const [job, setJob] = useState(null)
  const [error, setError] = useState('')
  const [selectedFinding, setSelectedFinding] = useState(null)
  const [completedRecommendations, setCompletedRecommendations] = useState([])
  const parsedUrl = useMemo(() => isValidOrigin(url.trim()), [url])

  useEffect(() => {
    setSelectedFinding(currentResult?.findings[0]?.id || null)
    setCompletedRecommendations([])
  }, [currentResult?.scan_id])

  function toggleCategory(id) {
    setCategories((selected) => selected.includes(id)
      ? selected.filter((item) => item !== id)
      : [...selected, id])
  }

  async function startScan(event) {
    event.preventDefault()
    setError('')
    if (!parsedUrl) {
      setError('Enter a valid HTTP or HTTPS website origin, such as https://example.com.')
      return
    }
    if (!authorized) {
      setError('Confirm ownership or explicit authorization before scanning.')
      return
    }
    if (!categories.length) {
      setError('Select at least one assessment category.')
      return
    }

    setBusy(true)
    setJob({ status: 'running', progress: 5, stage: 'Submitting authorized scan request', completed_steps: [] })
    try {
      const startResponse = await fetch(apiUrl('/api/security/scan'), {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ url: parsedUrl.origin, authorized, categories, use_firecrawl: useFirecrawl }),
        credentials: 'include',
      })
      const startPayload = await readApiJson(startResponse, 'starting the scan')
      if (!startResponse.ok) throw new Error(startPayload.error || 'The scan could not be started.')
      setJob({ status: 'running', progress: 8, stage: 'Waiting for safe checks', completed_steps: [] })

      for (let attempt = 0; attempt < 100; attempt += 1) {
        await new Promise((resolve) => window.setTimeout(resolve, 600))
        const statusResponse = await fetch(apiUrl(startPayload.status_url), { cache: 'no-store', credentials: 'include' })
        const statusPayload = await readApiJson(statusResponse, 'checking scan progress')
        if (!statusResponse.ok) throw new Error(statusPayload.error || 'The scan status is unavailable.')
        setJob(statusPayload)
        if (statusPayload.status === 'failed') {
          throw new Error(statusPayload.error?.message || 'The scan could not be completed.')
        }
        if (statusPayload.status === 'complete' || statusPayload.status === 'partial') {
          onComplete(statusPayload.result)
          setSelectedFinding(statusPayload.result.findings[0]?.id || null)
          setCompletedRecommendations([])
          return
        }
      }
      throw new Error('The scan is taking longer than expected. Check the local server and try again.')
    } catch (scanError) {
      setError(scanError.message || 'The scan could not be completed.')
    } finally {
      setBusy(false)
      setUseFirecrawl(false)
    }
  }

  function downloadJson() {
    if (!currentResult) return
    const report = {
      report: 'Redactly Website Security Assessment',
      report_version: 1,
      target_domain: currentResult.target_domain,
      scan_date: currentResult.scan_date,
      authorization_confirmed: currentResult.authorization_confirmed,
      status: currentResult.status,
      summary: currentResult.summary,
      categories: currentResult.categories,
      checks: currentResult.checks,
      findings: currentResult.findings,
      recommendations: currentResult.recommendations,
      limitations: currentResult.limitations,
      firecrawl_enrichment: currentResult.firecrawl_enrichment,
    }
    downloadBlob(
      new Blob([JSON.stringify(report, null, 2)], { type: 'application/json' }),
      `redactly-security-${safeFilename(currentResult.target_domain)}.json`,
    )
  }

  async function downloadPdf() {
    if (!currentResult) return
    try {
      const bytes = await createPdfReport(currentResult)
      downloadBlob(new Blob([bytes], { type: 'application/pdf' }),
        `redactly-security-${safeFilename(currentResult.target_domain)}.pdf`)
    } catch {
      setError('The PDF report could not be created. You can still download the JSON report.')
    }
  }

  function toggleRecommendation(id) {
    setCompletedRecommendations((items) => items.includes(id)
      ? items.filter((item) => item !== id)
      : [...items, id])
  }

  if (view === 'history') {
    return (
      <section className="page-section scanner-page">
        <div className="page-heading scanner-heading">
          <div className="eyebrow"><span className="eyebrow-line" /> SESSION ACTIVITY</div>
          <h1>Scan History</h1>
          <p>Assessment summaries are saved in this browser and remain available after refresh.</p>
        </div>
        <div className="scanner-card scanner-history-card">
          {history.length ? (
            <div className="table-scroll">
              <table className="scanner-history-table">
                <thead><tr><th>Website</th><th>Scan date</th><th>Score</th><th>Findings</th><th>Highest severity</th><th /></tr></thead>
                <tbody>{history.map((item) => {
                  const highest = SEVERITIES.find((severity) => item.summary.severity_counts[severity] > 0) || 'none'
                  return (
                    <tr key={item.scan_id}>
                      <td><Globe2 size={15} />{item.target_domain}</td>
                      <td>{dateLabel(item.scan_date)}</td>
                      <td><strong>{item.summary.score}/100</strong></td>
                      <td>{item.findings.length}</td>
                      <td><span className={`severity-pill severity-${highest}`}>{highest}</span></td>
                      <td><button className="button button-quiet" onClick={() => onOpenResult(item)}>View</button></td>
                    </tr>
                  )
                })}</tbody>
              </table>
            </div>
          ) : (
            <div className="scanner-empty">
              <div className="scanner-icon"><History size={22} /></div>
              <h2>No security scans yet</h2>
              <p>Completed assessment summaries will appear here and remain available after refresh.</p>
              <button className="button button-primary" onClick={() => onNavigate('security')}>Open Website Security Scanner</button>
            </div>
          )}
        </div>
        <div className="scanner-privacy-note"><LockKeyhole size={15} /> Scan summaries are stored in this browser only. The local service keeps job results for up to 15 minutes; response bodies and cookie values are not retained.</div>
      </section>
    )
  }

  const result = currentResult
  const activeFinding = result?.findings.find((finding) => finding.id === selectedFinding) || result?.findings[0]

  return (
    <section className="page-section scanner-page">
      <div className="page-heading scanner-heading">
        <div className="eyebrow"><span className="eyebrow-line" /> AUTHORIZED, LOW-IMPACT ASSESSMENT</div>
        <h1>Website Security Scanner</h1>
        <p>Discover security weaknesses. Understand the risks. Strengthen your website.</p>
      </div>

      <form className="scanner-card scanner-form" onSubmit={startScan}>
        <div className="scanner-card-heading">
          <div className="scanner-icon"><Globe2 size={19} /></div>
          <div><h2>Assess an authorized website</h2><p>{useFirecrawl
            ? 'At most ten sequential requests, including up to four additional same-host pages, plus one Firecrawl map request; 512 KiB response limit.'
            : 'At most six sequential requests to the homepage and standard metadata endpoints; 512 KiB response limit.'}</p></div>
        </div>
        <label className="scanner-label" htmlFor="security-url">Website origin</label>
        <div className="scanner-url-row">
          <div className="scanner-url-input">
            <Globe2 size={16} />
            <input id="security-url" type="url" inputMode="url" autoComplete="url"
              placeholder="https://example.com" value={url} onChange={(event) => setUrl(event.target.value)} />
            {parsedUrl && <span className={`https-indicator ${url.trim().toLowerCase().startsWith('https:') ? 'is-secure' : 'is-insecure'}`}>
              {url.trim().toLowerCase().startsWith('https:') ? <LockKeyhole size={13} /> : <AlertTriangle size={13} />}
              {url.trim().toLowerCase().startsWith('https:') ? 'HTTPS' : 'HTTP'}
            </span>}
          </div>
          <button type="button" className="button button-quiet" onClick={() => { setUrl(''); setError('') }}>Clear URL</button>
        </div>
        {parsedUrl && <div className="scanner-domain-preview"><Globe2 size={13} /> Target hostname: <strong>{parsedUrl.hostname}</strong></div>}

        <label className="authorization-check">
          <input type="checkbox" checked={authorized} onChange={(event) => setAuthorized(event.target.checked)} />
          <span>I own this website or have explicit authorization to perform security testing on it.</span>
        </label>

        <div className="scanner-section-title">
          <div><strong>Safe assessment categories</strong><small>Passive checks only; optional same-host page mapping; no exploit attempts.</small></div>
          <button type="button" className="text-button" onClick={() => setCategories(ALL_CATEGORIES)}>Full safe scan</button>
        </div>
        <div className="scanner-category-grid">
          {CATEGORIES.map((category) => (
            <label key={category.id} className={`scanner-category ${categories.includes(category.id) ? 'selected' : ''}`}>
              <input type="checkbox" checked={categories.includes(category.id)} onChange={() => toggleCategory(category.id)} />
              <span><strong>{category.label}</strong><small>{category.detail}</small></span>
            </label>
          ))}
        </div>

        <label className="authorization-check">
          <input type="checkbox" checked={useFirecrawl} disabled={busy} onChange={(event) => setUseFirecrawl(event.target.checked)} />
          <span><strong>Optional Firecrawl page mapping</strong><br />
            Firecrawl receives the authorized site origin to find up to five public URLs. Redactly then checks the homepage and at most four additional pages itself; only the exact hostname is allowed.
            Firecrawl processes public site data, uses credits, and its retention terms apply. This requires a server-side FIRECRAWL_API_KEY and is off unless selected for this scan.
          </span>
        </label>

        <div className="scanner-safety-banner"><ShieldCheck size={16} />
          <span>Only exact allowlisted public domains are scanned. Redirects are revalidated; private, loopback, link-local and reserved addresses are blocked. Firecrawl mapping is restricted to the same hostname.</span>
        </div>
        {error && <div className="inline-error" role="alert"><AlertTriangle size={15} />{error}</div>}
        <div className="scanner-form-footer">
          {parsedUrl && <span><Shield size={14} /> {parsedUrl.hostname}</span>}
          <button className="button button-primary" type="submit" disabled={busy || !authorized || !parsedUrl || !categories.length}>
            {busy ? <><span className="spinner" /> Scanning safely…</> : <><ShieldCheck size={16} /> Start Security Scan <ArrowRight size={15} /></>}
          </button>
        </div>
      </form>

      {busy && (
        <section className="scanner-card scanner-progress" aria-live="polite">
          <div className="scanner-progress-heading"><RefreshCw size={17} className="scanner-spinning" /><div>
            <strong>{job?.stage || 'Preparing safe checks'}</strong>
            <span>Progress is reported by the local scanner as checks complete.</span>
          </div><b>{job?.progress || 0}%</b></div>
          <div className="scanner-progress-track"><span style={{ width: `${job?.progress || 4}%` }} /></div>
          <div className="scanner-progress-steps">{(job?.completed_steps || []).map((step) => (
            <span key={step}><CheckCircle2 size={13} />{PROGRESS_LABELS[step] || step}</span>
          ))}</div>
        </section>
      )}

      {result && (
        <div className="scanner-results">
          <div className="scanner-results-heading">
            <div><div className="eyebrow"><span className="eyebrow-line" /> ASSESSMENT RESULTS</div>
              <h2>Your Website Security Assessment</h2>
              <p>{result.target_domain} · {dateLabel(result.scan_date)} · {result.status === 'partial' ? 'Partial assessment' : 'Completed assessment'}</p>
            </div>
            <div className="scanner-report-actions">
              <button className="button button-quiet" onClick={downloadJson}><FileJson2 size={15} /> JSON</button>
              <button className="button button-primary" onClick={downloadPdf}><ArrowDownToLine size={15} /> PDF report</button>
              <button className="button button-quiet" onClick={onClearResult}><XCircle size={15} /> Clear</button>
            </div>
          </div>

          <div className="scanner-overview-grid">
            <article className="scanner-card scanner-score-card">
              <div className="score-gauge" style={{ '--score-angle': `${result.summary.score * 3.6}deg` }}>
                <div><strong>{result.summary.score}</strong><span>/100</span></div>
              </div>
              <div><strong>Indicative security score</strong><p>Based only on the checks performed. It is not a guarantee of security.</p></div>
            </article>
            <article className="scanner-card scanner-count-card">
              <span>CHECKS PERFORMED</span><strong>{result.summary.total_checks}</strong>
              <small>{result.summary.passed_checks} passed · {result.summary.failed_checks} flagged</small>
            </article>
            {SEVERITIES.map((severity) => (
              <article className={`scanner-card scanner-severity-card severity-border-${severity}`} key={severity}>
                <span>{severity}</span><strong>{result.summary.severity_counts[severity]}</strong>
              </article>
            ))}
          </div>

          <div className="scanner-assessment-note"><CircleHelp size={15} />{result.summary.score_method} Findings are limited to observable misconfigurations and informational signals.</div>

          {result.status === 'partial' && <div className="scanner-warning"><AlertTriangle size={16} /> HTTPS certificate verification prevented a normal homepage response. The scanner did not disable TLS verification or fall back to an insecure connection; other checks may be marked not tested.</div>}

          {result.firecrawl_enrichment?.requested && (
            <div className={result.firecrawl_enrichment.status === 'complete' ? 'scanner-privacy-note' : 'scanner-warning'}>
              {result.firecrawl_enrichment.status === 'complete' ? <ShieldCheck size={15} /> : <AlertTriangle size={15} />}
              <span><strong>Firecrawl page review: {result.firecrawl_enrichment.status}</strong>
                <br />Pages checked: {result.firecrawl_enrichment.pages_checked} of {result.firecrawl_enrichment.max_pages} maximum, including the homepage.
                {result.firecrawl_enrichment.additional_pages_failed > 0 && ` ${result.firecrawl_enrichment.additional_pages_failed} additional page(s) could not be checked safely.`}
                {result.firecrawl_enrichment.error && ` ${result.firecrawl_enrichment.error}`}
              </span>
            </div>
          )}

          <section className="scanner-card scanner-findings-card">
            <div className="scanner-card-title-row">
              <div><h3>Security findings</h3><p>Choose an item to review evidence and remediation guidance.</p></div>
              <span className="scanner-count-badge">{result.findings.length} findings</span>
            </div>
            {result.findings.length ? (
              <div className="scanner-findings-layout">
                <div className="scanner-finding-list">
                  {result.findings.map((finding) => (
                    <button key={finding.id} className={`scanner-finding-row ${activeFinding?.id === finding.id ? 'active' : ''}`} onClick={() => setSelectedFinding(finding.id)}>
                      <span className={`severity-dot severity-${finding.severity}`} />
                      <span><strong>{finding.title}</strong><small>{finding.category.replaceAll('_', ' ')}</small></span>
                      <span className={`severity-pill severity-${finding.severity}`}>{finding.severity}</span>
                    </button>
                  ))}
                </div>
                {activeFinding && (
                  <article className="scanner-finding-detail">
                    <div className="finding-detail-head"><span className={`severity-pill severity-${activeFinding.severity}`}>{activeFinding.severity}</span><span>{activeFinding.status.replaceAll('_', ' ')}</span></div>
                    <h3>{activeFinding.title}</h3>
                    <p>{activeFinding.description}</p>
                    <div className="finding-detail-block"><strong>Evidence</strong><p>{activeFinding.evidence}</p></div>
                    <div className="finding-detail-block"><strong>Potential impact</strong><p>{activeFinding.impact}</p></div>
                    <div className="finding-detail-block"><strong>Recommended fix</strong><p>{activeFinding.recommended_fix}</p></div>
                    <pre className="finding-example"><code>{activeFinding.technical_example}</code></pre>
                    <div className="finding-detail-block"><strong>Verify the fix</strong><p>{activeFinding.verification}</p></div>
                    <div className="finding-references"><span>{activeFinding.owasp}</span><span>{activeFinding.cwe}</span><span>Confidence: {activeFinding.confidence}</span></div>
                  </article>
                )}
              </div>
            ) : (
              <div className="scanner-no-findings"><CheckCircle2 size={20} /><strong>No findings in selected checks</strong><span>This limited assessment cannot guarantee that the website is secure.</span></div>
            )}
          </section>

          <section className="scanner-card scanner-checks-card">
            <details>
              <summary><span><CheckCircle2 size={16} />Checks performed and status</span><ChevronDown size={16} /></summary>
              <div className="scanner-check-list">{result.checks.map((check) => (
                <div className="scanner-check-row" key={check.id}>
                  {check.status === 'pass' ? <CheckCircle2 size={15} /> : check.status === 'finding' ? <ShieldAlert size={15} /> : <Clock3 size={15} />}
                  <strong>{check.title}</strong><span className={`check-status status-${check.status}`}>{check.status.replaceAll('_', ' ')}</span><small>{check.evidence}</small>
                </div>
              ))}</div>
            </details>
          </section>

          <section className="scanner-card scanner-recommendations">
            <div className="scanner-card-title-row"><div><h3>How to Fix These Issues</h3><p>Security Improvement Recommendations · mark items complete for this session.</p></div><span className="scanner-count-badge">{completedRecommendations.length}/{result.recommendations.length} complete</span></div>
            {result.recommendations.length ? result.recommendations.map((item, index) => (
              <label className={`recommendation-row ${completedRecommendations.includes(item.id) ? 'completed' : ''}`} key={item.id}>
                <input type="checkbox" checked={completedRecommendations.includes(item.id)} onChange={() => toggleRecommendation(item.id)} />
                <span className="recommendation-number">{index + 1}</span>
                <span><strong>{item.title}</strong><small>{item.recommended_fix}</small></span>
                <span className={`severity-pill severity-${item.severity}`}>{item.severity}</span>
              </label>
            )) : <p className="recommendations-empty">No remediation actions were generated by the selected checks.</p>}
          </section>

          <div className="scanner-limitations"><LockKeyhole size={15} /><div><strong>Scope and limitations</strong>{result.limitations.map((item) => <p key={item}>{item}</p>)}</div></div>
          <button className="button button-quiet scanner-new-scan" onClick={() => { onClearResult(); window.scrollTo({ top: 0, behavior: 'smooth' }) }}><ArrowLeft size={14} /> Prepare another assessment</button>
        </div>
      )}
      {!result && !busy && <div className="scanner-privacy-note"><ShieldCheck size={15} /> Your scan requires explicit confirmation and a server-side exact-domain allowlist. No target is scanned by the browser directly.</div>}
    </section>
  )
}
