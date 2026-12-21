import { useEffect, useMemo, useRef, useState } from 'react'
import { apiUrl } from './api'
import {
  Activity, ArrowDownToLine, ArrowRight, Check, CheckCheck,
  ChevronDown, CircleHelp, Clipboard, ClipboardCheck, Cloud, FileCheck2, FileText,
  Fingerprint, History, Info, LockKeyhole, LogOut, Mail, Menu, Moon, Phone, Plus, ScanSearch,
  Shield, ShieldCheck, Sparkles, Sun, Trash2, Upload, X,
} from 'lucide-react'
import { applyRedactions } from './redaction.js'
import { extractPdfText } from './pdfText.js'
import { createRedactedPdf } from './pdfRedaction.js'
import PdfPagePreview from './PdfPagePreview.jsx'
import SecurityScanner from './SecurityScanner.jsx'
import {
  getHistoryOwner,
  getHistoryStorageKey,
  isProcessingHistoryEntry,
  isSecurityHistoryEntry,
  loadHistory,
  saveHistory,
} from './historyStorage.js'

const DISCLAIMER = 'Redactly helps identify common sensitive information patterns but does not guarantee complete anonymization or legal compliance. Always review the redacted document before sharing.'
const DEFAULT_REPLACEMENT = '[REDACTED]'
const navigation = [
  { id: 'dashboard', label: 'Dashboard', icon: Activity },
  { id: 'redact', label: 'Redact document', icon: ScanSearch },
  { id: 'security', label: 'Website Security Scanner', icon: ShieldCheck },
  { id: 'history', label: 'History', icon: History },
  { id: 'security-history', label: 'Scan History', icon: ClipboardCheck },
]

function formatBytes(bytes) {
  if (bytes < 1024) return `${bytes} B`
  return `${(bytes / 1024).toFixed(1)} KB`
}

function makeDocumentName() {
  return `Document · ${new Date().toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' })}`
}

function highlightText(text, matches) {
  if (!text || !matches.length) return text
  const parts = []
  let cursor = 0
  matches.forEach((match) => {
    if (match.start < cursor) return
    parts.push(text.slice(cursor, match.start))
    parts.push(
      <mark className={`highlight highlight-${match.category}`} key={match.id} title={match.label}>
        {text.slice(match.start, match.end)}
      </mark>,
    )
    cursor = match.end
  })
  parts.push(text.slice(cursor))
  return parts
}

function StatCard({ icon: Icon, label, value, note, tone }) {
  return (
    <article className="stat-card">
      <div className={`stat-icon ${tone}`}><Icon size={19} /></div>
      <div className="stat-copy">
        <span className="stat-label">{label}</span>
        <strong>{value}</strong>
        <span className="stat-note">{note}</span>
      </div>
    </article>
  )
}

function App() {
  const [page, setPage] = useState('dashboard')
  const [text, setText] = useState('')
  const [matches, setMatches] = useState([])
  const [selected, setSelected] = useState([])
  const [customInput, setCustomInput] = useState('')
  const [keywords, setKeywords] = useState([])
  const [replacementType, setReplacementType] = useState(DEFAULT_REPLACEMENT)
  const [customReplacement, setCustomReplacement] = useState('')
  const [redactedText, setRedactedText] = useState('')
  const [pdfFile, setPdfFile] = useState(null)
  const [historyOwner, setHistoryOwner] = useState(() => getHistoryOwner(localStorage))
  const [loadedHistoryOwner, setLoadedHistoryOwner] = useState(null)
  const [history, setHistory] = useState([])
  const [securityHistory, setSecurityHistory] = useState([])
  const [securityResult, setSecurityResult] = useState(null)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')
  const [notice, setNotice] = useState('')
  const [darkMode, setDarkMode] = useState(() => localStorage.getItem('redactly-theme') === 'dark')
  const [mobileMenu, setMobileMenu] = useState(false)
  const [mobileCompare, setMobileCompare] = useState('redacted')
  const [documentSource, setDocumentSource] = useState('Plain text document')
  const [signedIn, setSignedIn] = useState(() => localStorage.getItem('redactly-session') === 'local')
  const [authChecking, setAuthChecking] = useState(() => localStorage.getItem('redactly-session') !== 'local')
  const [googleReady, setGoogleReady] = useState(false)
  const [loginError, setLoginError] = useState('')
  const [accountName, setAccountName] = useState(() => localStorage.getItem('redactly-account-name') || 'Redactly user')
  const googleInitializedClient = useRef('')

  useEffect(() => {
    if (!historyOwner) {
      setHistory([])
      setSecurityHistory([])
      setLoadedHistoryOwner(null)
      return
    }

    const processing = loadHistory(
      localStorage,
      getHistoryStorageKey('processing', historyOwner),
      isProcessingHistoryEntry,
    )
    const security = loadHistory(
      localStorage,
      getHistoryStorageKey('security', historyOwner),
      isSecurityHistoryEntry,
    )
    setHistory(processing.entries)
    setSecurityHistory(security.entries)
    setLoadedHistoryOwner(historyOwner)

    const warnings = [processing.warning, security.warning].filter(Boolean)
    if (warnings.length) showNotice(warnings.join(' '))
  }, [historyOwner])

  useEffect(() => {
    if (!historyOwner || loadedHistoryOwner !== historyOwner) return

    const warnings = [
      saveHistory(localStorage, getHistoryStorageKey('processing', historyOwner), history),
      saveHistory(localStorage, getHistoryStorageKey('security', historyOwner), securityHistory),
    ].filter(Boolean)
    if (warnings.length) showNotice(warnings.join(' '))
  }, [history, historyOwner, loadedHistoryOwner, securityHistory])

  useEffect(() => {
    localStorage.setItem('redactly-theme', darkMode ? 'dark' : 'light')
  }, [darkMode])

  useEffect(() => {
    if (localStorage.getItem('redactly-session') === 'local') return

    let active = true
    fetch(apiUrl('/api/auth/session'), { credentials: 'include' })
      .then(async (response) => {
        if (!response.ok) throw new Error('Could not verify the saved sign-in session.')
        return response.json()
      })
      .then((result) => {
        if (!active) return
        if (result.authenticated) {
          localStorage.setItem('redactly-session', 'google')
          localStorage.setItem('redactly-account-name', result.user.name)
          localStorage.setItem('redactly-account-id', result.user.id)
          setHistoryOwner(`google:${result.user.id}`)
          setAccountName(result.user.name)
          setSignedIn(true)
        } else {
          localStorage.removeItem('redactly-session')
          localStorage.removeItem('redactly-account-name')
          localStorage.removeItem('redactly-account-id')
          setHistoryOwner(null)
        }
      })
      .catch(() => {
        if (active) {
          setLoginError('Could not verify your saved sign-in. Please try signing in again.')
          localStorage.removeItem('redactly-session')
          localStorage.removeItem('redactly-account-name')
          localStorage.removeItem('redactly-account-id')
          setHistoryOwner(null)
        }
      })
      .finally(() => {
        if (active) setAuthChecking(false)
      })

    return () => { active = false }
  }, [])

  useEffect(() => {
    const clientId = import.meta.env.VITE_GOOGLE_CLIENT_ID
    if (!clientId) return

    if (window.google?.accounts?.id) {
      setGoogleReady(true)
      return
    }

    const existing = document.getElementById('google-identity-script')
    if (existing) {
      const handleLoad = () => setGoogleReady(true)
      existing.addEventListener('load', handleLoad, { once: true })
      return () => existing.removeEventListener('load', handleLoad)
    }

    const script = document.createElement('script')
    script.id = 'google-identity-script'
    script.src = 'https://accounts.google.com/gsi/client'
    script.async = true
    script.defer = true
    script.onload = () => setGoogleReady(true)
    script.onerror = () => setLoginError('Could not load Google Sign-In. Check your internet connection and try again.')
    document.head.appendChild(script)
  }, [])

  useEffect(() => {
    const clientId = import.meta.env.VITE_GOOGLE_CLIENT_ID
    if (!googleReady || !clientId || !window.google?.accounts?.id || googleInitializedClient.current === clientId) return

    window.google.accounts.id.initialize({
      client_id: clientId,
      callback: ({ credential }) => {
        if (credential) void completeGoogleSignIn(credential)
        else setLoginError('Google did not return a sign-in credential. Please try again.')
      },
    })
    googleInitializedClient.current = clientId
  }, [googleReady])

  useEffect(() => {
    const container = document.getElementById('google-signin-button')
    if (!googleReady || authChecking || signedIn || !container || !window.google?.accounts?.id) return

    window.google.accounts.id.renderButton(container, {
      theme: 'outline',
      size: 'large',
      text: 'continue_with',
      shape: 'rectangular',
      width: Math.min(Math.max(container.clientWidth, 120), 400),
    })
  }, [googleReady, authChecking, signedIn])

  const fileInput = useRef(null)
  const textarea = useRef(null)

  const counts = useMemo(() => matches.reduce((result, item) => {
    result[item.category] = (result[item.category] || 0) + 1
    return result
  }, {}), [matches])
  const wordCount = text.trim() ? text.trim().split(/\s+/).length : 0
  const totalDetected = history.reduce((sum, item) => sum + item.detected, 0)
  const totalRedacted = history.reduce((sum, item) => sum + item.redacted, 0)
  const replacement = replacementType === 'custom' ? (customReplacement || '[REDACTED]') : replacementType

  function showNotice(message) {
    setNotice(message)
    window.setTimeout(() => setNotice(''), 3200)
  }

  function updateText(value) {
    setText(value)
    setMatches([])
    setSelected([])
    setRedactedText('')
    setPdfFile(null)
    setError('')
    setDocumentSource('Plain text document')
  }

  async function completeGoogleSignIn(credential) {
    setLoginError('')
    try {
      const response = await fetch(apiUrl('/api/auth/google'), {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ credential }),
        credentials: 'include',
      })
      const result = await response.json()
      if (!response.ok) throw new Error(result.error || 'Google sign-in failed. Please try again.')
      localStorage.setItem('redactly-session', 'google')
      localStorage.setItem('redactly-account-name', result.user.name)
      localStorage.setItem('redactly-account-id', result.user.id)
      setHistoryOwner(`google:${result.user.id}`)
      setAccountName(result.user.name)
      setSignedIn(true)
    } catch (signInError) {
      setLoginError(signInError.message || 'Google sign-in failed. Please try again.')
    }
  }

  async function analyzeDocument() {
    if (!text.trim()) {
      setError('Add some document text before analyzing.')
      textarea.current?.focus()
      return
    }
    setBusy(true)
    setError('')
    setRedactedText('')
    try {
      const response = await fetch(apiUrl('/api/analyze'), {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ text, customKeywords: keywords }),
        credentials: 'include',
      })
      const result = await response.json()
      if (!response.ok) throw new Error(result.error || 'Analysis failed. Please try again.')
      setMatches(result.matches)
      setSelected(result.matches.map((item) => item.id))
      if (!result.matches.length) showNotice('No sensitive information found. Your document looks clear.')
      else showNotice(`${result.total} sensitive ${result.total === 1 ? 'item' : 'items'} found.`)
    } catch (requestError) {
      setError(requestError.message.includes('Failed to fetch')
        ? 'Could not reach the local analyzer. Start the Flask server, then try again.'
        : requestError.message)
    } finally {
      setBusy(false)
    }
  }

  function setCategorySelection(category) {
    const categoryIds = matches.filter((item) => item.category === category).map((item) => item.id)
    setSelected((previous) => [...new Set([...previous, ...categoryIds])])
    setRedactedText('')
  }

  function selectAll() {
    setSelected(matches.map((item) => item.id))
    setRedactedText('')
  }

  function deselectAll() {
    setSelected([])
    setRedactedText('')
  }

  function toggleSelected(id) {
    setSelected((previous) => previous.includes(id) ? previous.filter((item) => item !== id) : [...previous, id])
    setRedactedText('')
  }

  function redactSelected() {
    if (!selected.length) {
      showNotice('Select at least one item to redact.')
      return
    }
    const chosen = matches.filter((item) => selected.includes(item.id))
    try {
      setRedactedText(applyRedactions(text, matches, selected, replacement))
    } catch (redactionError) {
      setError(redactionError.message)
      setMatches([])
      setSelected([])
      return
    }
    setHistory((previous) => [{
      name: makeDocumentName(),
      date: new Date().toISOString(),
      detected: matches.length,
      redacted: chosen.length,
      emails: counts.email || 0,
      phones: counts.phone || 0,
      ids: counts.id || 0,
      status: 'Complete',
    }, ...previous])
    showNotice(`${chosen.length} ${chosen.length === 1 ? 'item' : 'items'} safely redacted.`)
    setMobileCompare('redacted')
  }

  function clearDocument() {
    setText('')
    setMatches([])
    setSelected([])
    setRedactedText('')
    setPdfFile(null)
    setError('')
    setDocumentSource('Plain text document')
    if (fileInput.current) fileInput.current.value = ''
    showNotice('Document cleared from this session.')
  }

  function addKeyword(event) {
    event.preventDefault()
    const value = customInput.trim()
    if (value && !keywords.some((keyword) => keyword.toLowerCase() === value.toLowerCase())) {
      setKeywords((previous) => [...previous, value])
      setCustomInput('')
    }
  }

  async function copyRedacted() {
    try {
      await navigator.clipboard.writeText(redactedText)
      showNotice('Redacted text copied to clipboard.')
    } catch {
      setError('Clipboard access is unavailable. Select and copy the preview manually.')
    }
  }

  function downloadText() {
    const blob = new Blob([redactedText], { type: 'text/plain;charset=utf-8' })
    const url = URL.createObjectURL(blob)
    const anchor = document.createElement('a')
    anchor.href = url
    anchor.download = 'redactly-redacted.txt'
    anchor.click()
    URL.revokeObjectURL(url)
    showNotice('Your redacted document has been downloaded.')
  }

  async function downloadRedactedPdf() {
    if (!pdfFile) return
    setBusy(true)
    setError('')
    try {
      const bytes = await createRedactedPdf(pdfFile.bytes, pdfFile.pageLayouts, matches, selected)
      const url = URL.createObjectURL(new Blob([bytes], { type: 'application/pdf' }))
      const anchor = document.createElement('a')
      anchor.href = url
      anchor.download = `${pdfFile.name.replace(/\.pdf$/i, '')}-redacted.pdf`
      anchor.click()
      URL.revokeObjectURL(url)
      showNotice('Your redacted PDF has been downloaded.')
    } catch (downloadError) {
      setError(downloadError.message || 'The redacted PDF could not be created.')
    } finally {
      setBusy(false)
    }
  }

  async function uploadFile(event) {
    const file = event.target.files?.[0]
    if (!file) return
    const extension = file.name.split('.').pop()?.toLowerCase()
    if (extension !== 'txt' && extension !== 'pdf') {
      setError('Choose a plain text (.txt) or PDF (.pdf) document.')
      event.target.value = ''
      return
    }
    if (file.size > 5 * 1024 * 1024) {
      setError('This file is larger than 5 MB. Choose a smaller document.')
      event.target.value = ''
      return
    }
    setBusy(true)
    setError('')
    try {
      let contents
      let source
      let uploadedPdf = null
      if (extension === 'pdf') {
        const bytes = new Uint8Array(await file.arrayBuffer())
        const extracted = await extractPdfText(bytes)
        contents = extracted.text
        source = `PDF text · ${extracted.pages} page${extracted.pages === 1 ? '' : 's'}`
        uploadedPdf = {
          name: file.name,
          bytes,
          pages: extracted.pages,
          pageLayouts: extracted.pageLayouts,
        }
      } else {
        contents = await file.text()
        source = 'Plain text file'
      }
      updateText(contents)
      setPdfFile(uploadedPdf)
      setDocumentSource(source)
      showNotice(`${file.name} loaded · ${formatBytes(file.size)}`)
    } catch (fileError) {
      setError(fileError.message || 'The selected file could not be read.')
    } finally {
      setBusy(false)
      event.target.value = ''
    }
  }

  function continueLocally() {
    localStorage.setItem('redactly-session', 'local')
    localStorage.setItem('redactly-account-name', 'Local session')
    setHistoryOwner('local')
    setAccountName('Local session')
    setSignedIn(true)
  }

  async function signOut() {
    if (localStorage.getItem('redactly-session') === 'google') {
      try {
        const response = await fetch(apiUrl('/api/auth/logout'), { method: 'POST', credentials: 'include' })
        if (!response.ok) throw new Error('Sign out failed.')
      } catch {
        showNotice('Could not securely sign out. Please try again.')
        return
      }
    }
    localStorage.removeItem('redactly-session')
    localStorage.removeItem('redactly-account-name')
    localStorage.removeItem('redactly-account-id')
    setHistoryOwner(null)
    setAccountName('Redactly user')
    setHistory([])
    setSecurityHistory([])
    setSecurityResult(null)
    setSignedIn(false)
    setPage('dashboard')
  }

  function recordSecurityResult(result) {
    setSecurityResult(result)
    setSecurityHistory((previous) => [
      result,
      ...previous.filter((item) => item.scan_id !== result.scan_id),
    ].slice(0, 20))
  }

  function openSecurityResult(result) {
    setSecurityResult(result)
    navigate('security')
  }

  function navigate(id) {
    setPage(id)
    setMobileMenu(false)
  }

  if (authChecking) {
    return <div className={`login-shell ${darkMode ? 'theme-dark' : 'theme-light'}`} role="status">Checking your sign-in session…</div>
  }

  if (!signedIn) {
    return (
      <div className={`login-shell ${darkMode ? 'theme-dark' : 'theme-light'}`}>
        <section className="login-brand-panel" aria-label="Redactly">
          <div className="login-brand">
            <img
              className="login-logo"
              src={darkMode ? '/images/redactly-logo-dark.png' : '/images/redactly-logo-light.png'}
              alt="Redactly"
            />
          </div>
          <div className="login-brand-copy">
            <div className="eyebrow"><span className="eyebrow-line" /> SECURE DOCUMENT WORKFLOW</div>
            <h1>Review sensitive data.<br /><span>Share with confidence.</span></h1>
            <p>Redactly finds personal and confidential information locally, before a document leaves your hands.</p>
          </div>
          <div className="login-trust-row"><span><LockKeyhole size={14} /> Local processing</span><span><ShieldCheck size={14} /> Selective redaction</span></div>
        </section>
        <main className="login-main">
          <button className="icon-button login-theme" aria-label={darkMode ? 'Switch to light mode' : 'Switch to dark mode'} onClick={() => setDarkMode((value) => !value)}>{darkMode ? <Sun size={16} /> : <Moon size={16} />}</button>
          <section className="login-card" aria-labelledby="login-title">
            <div className="login-heading">
              <span className="login-kicker">Welcome</span>
              <h2 id="login-title">Sign in to Redactly</h2>
              <p>Use your Google account or continue in local mode.</p>
            </div>
            {import.meta.env.VITE_GOOGLE_CLIENT_ID
              ? <div id="google-signin-button" className="google-signin-container" />
              : (
                <button
                  className="google-button"
                  type="button"
                  onClick={() => setLoginError('Google sign-in is not configured. Add VITE_GOOGLE_CLIENT_ID to your environment.')}
                >
                  <span className="google-mark" aria-hidden="true">G</span>
                  Continue with Google
                </button>
              )}
            {loginError && <div className="login-error" role="alert"><Info size={14} />{loginError}</div>}
            <div className="login-divider"><span>or</span></div>
            <button className="button button-secondary local-login-button" type="button" onClick={continueLocally}><LockKeyhole size={15} /> Continue locally</button>
            <p className="login-privacy">Local mode keeps documents on this device and requires no account.</p>
          </section>
          <p className="login-footer">© {new Date().getFullYear()} Redactly <span>·</span> Private by design</p>
        </main>
      </div>
    )
  }

  return (
    <div className={`app-shell ${darkMode ? 'theme-dark' : 'theme-light'}`}>
      <aside className={`sidebar ${mobileMenu ? 'sidebar-open' : ''}`}>
        <div className="brand">
          <img
            className="sidebar-logo"
            src={darkMode ? '/images/redactly-logo-dark.png' : '/images/redactly-logo-light.png'}
            alt="Redactly"
          />
          <button className="icon-button close-menu" aria-label="Close navigation" onClick={() => setMobileMenu(false)}><X size={18} /></button>
        </div>
        <div className="workspace-label">WORKSPACE</div>
        <nav className="side-nav" aria-label="Main navigation">
          {navigation.map(({ id, label, icon: Icon }) => (
            <button key={id} className={`nav-item ${page === id ? 'active' : ''}`} onClick={() => navigate(id)}>
              <Icon size={18} /><span>{label}</span>{id === 'redact' && <span className="nav-shortcut">NEW</span>}
            </button>
          ))}
          <div className="nav-separator" />
          <button className={`nav-item ${page === 'about' ? 'active' : ''}`} onClick={() => navigate('about')}>
            <Info size={18} /><span>About Redactly</span>
          </button>
          <button className={`nav-item ${page === 'privacy' ? 'active' : ''}`} onClick={() => navigate('privacy')}>
            <LockKeyhole size={18} /><span>Privacy policy</span>
          </button>
        </nav>
        <div className="sidebar-bottom">
          <div className="privacy-card">
            <div className="privacy-card-icon"><LockKeyhole size={16} /></div>
            <strong>Your files stay yours.</strong>
            <p>Documents are processed on this device and never saved to a server.</p>
            <div className="privacy-status"><span className="status-dot" /> Local processing active</div>
          </div>
          <button className="profile-button" onClick={() => setDarkMode((value) => !value)}>
            <div className="avatar">R</div>
            <div className="profile-copy"><strong>{accountName}</strong><small>{darkMode ? 'Dark mode' : 'Light mode'}</small></div>
            {darkMode ? <Sun size={17} /> : <Moon size={17} />}
          </button>
        </div>
      </aside>

      {mobileMenu && <button className="mobile-backdrop" aria-label="Close navigation" onClick={() => setMobileMenu(false)} />}
      <main className="main-area">
        <header className="topbar">
          <button className="icon-button mobile-menu-button" aria-label="Open navigation" onClick={() => setMobileMenu(true)}><Menu size={20} /></button>
          <div className="breadcrumb"><span>Workspace</span><span className="crumb-slash">/</span><strong>{
            page === 'redact' ? 'Redact document'
              : page === 'security' ? 'Website Security Scanner'
                : page === 'security-history' ? 'Scan History'
                  : page.charAt(0).toUpperCase() + page.slice(1)
          }</strong></div>
          <div className="topbar-right">
            <div className="secure-pill"><span className="status-dot" /> <span>Secure session</span></div>
            <button className="icon-button theme-button" aria-label={darkMode ? 'Switch to light mode' : 'Switch to dark mode'} onClick={() => setDarkMode((value) => !value)}>{darkMode ? <Sun size={16} /> : <Moon size={16} />}</button>
            <button className="icon-button help-button" aria-label="About Redactly" onClick={() => navigate('about')}><CircleHelp size={18} /></button>
            <button className="icon-button" aria-label="Sign out" onClick={signOut}><LogOut size={16} /></button>
          </div>
        </header>

        <div className="content-area">
          {page === 'redact' && (
            <section className="page-section">
              <div className="page-heading heading-row">
                <div>
                  <div className="eyebrow"><span className="eyebrow-line" /> DOCUMENT WORKSPACE</div>
                  <h1>Redact a document</h1>
                  <p>Find sensitive information, review every match, and redact only what you choose.</p>
                </div>
                <div className="local-badge"><LockKeyhole size={15} /> Processed locally</div>
              </div>

              <section className="workspace-card">
                <div className="workspace-card-head">
                  <div className="step-title"><span className="step-number">01</span><div><h2>Your document</h2><p>Paste text or upload a .txt or text-based PDF. PDF extraction stays in your browser.</p></div></div>
                  <button className="button button-quiet upload-button" onClick={() => fileInput.current?.click()}><Upload size={15} /> Upload file</button>
                  <input ref={fileInput} className="visually-hidden" type="file" accept=".txt,.pdf,text/plain,application/pdf" onChange={uploadFile} />
                </div>
                <div className="editor-wrap">
                  <textarea
                    ref={textarea}
                    className="document-editor"
                    value={text}
                    onChange={(event) => updateText(event.target.value)}
                    placeholder="Paste your document content here..."
                    aria-label="Document content"
                    maxLength={500000}
                    spellCheck="false"
                  />
                  <div className="editor-footer">
                    <span><FileText size={14} /> {documentSource}</span>
                    <span>{text.length.toLocaleString()} characters <i /> {wordCount.toLocaleString()} words</span>
                  </div>
                </div>
                {error && <div className="inline-error" role="alert"><Info size={15} />{error}</div>}
                <div className="editor-actions">
                  <button className="button button-quiet" onClick={clearDocument}><Trash2 size={15} /> Clear</button>
                  <button className="button button-primary" disabled={busy} onClick={analyzeDocument}>
                    {busy ? <><span className="spinner" /> Analyzing securely…</> : <><ScanSearch size={16} /> Analyze document <ArrowRight size={15} /></>}
                  </button>
                </div>
              </section>

              {pdfFile && redactedText === '' && (
                <PdfPagePreview pdfFile={pdfFile} matches={matches} selected={selected} />
              )}

              <details className="settings-card">
                <summary><div className="settings-summary"><span className="settings-icon"><Fingerprint size={17} /></span><span><strong>Advanced detection settings</strong><small>Custom keywords and redaction format</small></span></div><ChevronDown size={17} className="details-chevron" /></summary>
                <div className="settings-body">
                  <div className="settings-column">
                    <label className="field-label" htmlFor="keyword-input">Custom keywords</label>
                    <p className="field-description">Add names, project codes, or terms to find. Matching ignores letter case.</p>
                    <form className="keyword-form" onSubmit={addKeyword}>
                      <input id="keyword-input" value={customInput} onChange={(event) => setCustomInput(event.target.value)} placeholder="e.g. Project Northstar" />
                      <button className="button button-secondary" type="submit" disabled={!customInput.trim()}><Plus size={15} /> Add</button>
                    </form>
                    {keywords.length > 0 && <div className="keyword-list">{keywords.map((keyword) => <span className="keyword-chip" key={keyword}>{keyword}<button aria-label={`Remove ${keyword}`} onClick={() => setKeywords((items) => items.filter((item) => item !== keyword))}><X size={13} /></button></span>)}</div>}
                  </div>
                  <div className="settings-column">
                    <label className="field-label" htmlFor="replacement-select">Replacement text</label>
                    <p className="field-description">Choose what appears in place of each selected match.</p>
                    <select id="replacement-select" value={replacementType} onChange={(event) => setReplacementType(event.target.value)}>
                      <option>[REDACTED]</option><option>[EMAIL]</option><option>[PHONE]</option><option>[ID NUMBER]</option><option value="custom">Custom replacement…</option>
                    </select>
                    {replacementType === 'custom' && <input className="custom-replacement" value={customReplacement} onChange={(event) => setCustomReplacement(event.target.value)} placeholder="Enter replacement text" maxLength={80} />}
                  </div>
                </div>
              </details>

              {matches.length > 0 && (
                <section className="results-card">
                  <div className="results-head">
                    <div className="step-title"><span className="step-number">02</span><div><h2>Review detections</h2><p>Choose exactly which occurrences should be redacted.</p></div></div>
                    <div className="detection-count"><strong>{matches.length}</strong><span>found</span></div>
                  </div>
                  <div className="summary-chips">
                    <span><i className="legend-dot email-dot" /> Emails <b>{counts.email || 0}</b></span>
                    <span><i className="legend-dot phone-dot" /> Phones <b>{counts.phone || 0}</b></span>
                    <span><i className="legend-dot id-dot" /> IDs <b>{counts.id || 0}</b></span>
                    <span><i className="legend-dot keyword-dot" /> Keywords <b>{counts.keyword || 0}</b></span>
                  </div>
                  <div className="selection-toolbar">
                    <div className="selection-actions">
                      <button onClick={selectAll}><CheckCheck size={14} /> Select all</button>
                      <button onClick={deselectAll}>Deselect</button>
                      <span className="toolbar-divider" />
                      <button onClick={() => setCategorySelection('email')}><Mail size={14} /> Emails</button>
                      <button onClick={() => setCategorySelection('phone')}><Phone size={14} /> Phones</button>
                      <button onClick={() => setCategorySelection('id')}><Fingerprint size={14} /> IDs</button>
                    </div>
                    <span>{selected.length} selected</span>
                  </div>
                  <div className="table-scroll">
                    <table>
                      <thead><tr><th className="checkbox-col"><span className="visually-hidden">Select</span></th><th>Sensitive information</th><th>Category</th><th>Occurrence</th><th>Status</th></tr></thead>
                      <tbody>
                        {matches.map((item) => {
                          const isRedacted = redactedText && selected.includes(item.id)
                          return <tr key={item.id}>
                            <td><input aria-label={`Select ${item.label} occurrence ${item.occurrence}`} type="checkbox" checked={selected.includes(item.id)} onChange={() => toggleSelected(item.id)} /></td>
                            <td><code className={`match-value value-${item.category}`}>{item.text}</code></td>
                            <td><span className={`category-pill category-${item.category}`}>{item.label}</span></td>
                            <td className="occurrence-cell">#{item.occurrence}</td>
                            <td><span className={`row-status ${isRedacted ? 'status-redacted' : ''}`}><i />{isRedacted ? 'Redacted' : 'Pending'}</span></td>
                          </tr>
                        })}
                      </tbody>
                    </table>
                  </div>
                  <div className="results-footer">
                    <div className="results-privacy"><ShieldCheck size={15} /> Original document remains unchanged until you redact.</div>
                    <button className="button button-primary" disabled={!selected.length} onClick={redactSelected}><Shield size={15} /> Redact selected <span className="button-count">{selected.length}</span></button>
                  </div>
                </section>
              )}

              {matches.length === 0 && text.trim() && !busy && redactedText === '' && (
                <div className="preview-hint"><Sparkles size={16} /> Analyze your document to see highlighted detections here.</div>
              )}

              {redactedText !== '' && (
                <section className="preview-section">
                  <div className="page-heading preview-heading">
                    <div><div className="eyebrow"><span className="eyebrow-line" /> READY TO SHARE</div><h2>Redacted preview</h2><p>Review the output before copying or downloading it.</p></div>
                    <span className="complete-badge"><Check size={14} /> Redaction complete</span>
                  </div>
                  <div className="preview-card">
                    {pdfFile ? (
                      <>
                        <PdfPagePreview
                          pdfFile={pdfFile}
                          matches={matches}
                          selected={selected}
                          showComparison
                          mobileCompare={mobileCompare}
                          setMobileCompare={setMobileCompare}
                        />
                        <div className="preview-actions">
                          <span><LockKeyhole size={14} /> Output pages are flattened so removed text cannot be extracted.</span>
                          <div>
                            <button className="button button-quiet" onClick={clearDocument}><Trash2 size={15} /> Reset</button>
                            <button className="button button-primary" disabled={busy} onClick={downloadRedactedPdf}>
                              {busy ? <><span className="spinner" /> Creating PDF…</> : <><ArrowDownToLine size={15} /> Download redacted PDF</>}
                            </button>
                          </div>
                        </div>
                      </>
                    ) : (
                      <>
                        <div className="comparison-toggle">
                          <button className={mobileCompare === 'original' ? 'selected' : ''} onClick={() => setMobileCompare('original')}>Original</button>
                          <button className={mobileCompare === 'redacted' ? 'selected' : ''} onClick={() => setMobileCompare('redacted')}>Redacted</button>
                        </div>
                        <div className="comparison-grid">
                          <div className={`comparison-pane ${mobileCompare === 'original' ? 'mobile-visible' : ''}`}>
                            <div className="pane-title"><span><FileText size={15} /> Original document</span><small>Unchanged source</small></div>
                            <pre>{highlightText(text, matches)}</pre>
                          </div>
                          <div className={`comparison-pane redacted-pane ${mobileCompare === 'redacted' ? 'mobile-visible' : ''}`}>
                            <div className="pane-title"><span><ShieldCheck size={15} /> Redacted document</span><small>{selected.length} item{selected.length === 1 ? '' : 's'} removed</small></div>
                            <pre>{redactedText}</pre>
                          </div>
                        </div>
                        <div className="preview-actions">
                          <span><LockKeyhole size={14} /> This preview is only held in this browser session.</span>
                          <div><button className="button button-quiet" onClick={clearDocument}><Trash2 size={15} /> Reset</button><button className="button button-secondary" onClick={copyRedacted}><Clipboard size={15} /> Copy text</button><button className="button button-primary" onClick={downloadText}><ArrowDownToLine size={15} /> Download .txt</button></div>
                        </div>
                      </>
                    )}
                  </div>
                  <div className="preview-redact-again"><button className="text-button" onClick={() => setRedactedText('')}>Adjust selection and redact again <ArrowRight size={14} /></button></div>
                  <div className="report-card">
                    <div className="report-icon"><FileCheck2 size={18} /></div>
                    <div className="report-content"><strong>Processing summary</strong><span>{matches.length} detected · {counts.email || 0} emails · {counts.phone || 0} phones · {counts.id || 0} IDs · {selected.length} selected and redacted</span></div>
                    <span className="report-status"><i /> Complete</span>
                  </div>
                </section>
              )}
              <div className="disclaimer"><Info size={15} /><p>{DISCLAIMER}</p></div>
            </section>
          )}

          {(page === 'security' || page === 'security-history') && (
            <SecurityScanner
              view={page === 'security-history' ? 'history' : 'scanner'}
              currentResult={securityResult}
              history={securityHistory}
              onComplete={recordSecurityResult}
              onOpenResult={openSecurityResult}
              onClearResult={() => setSecurityResult(null)}
              onNavigate={navigate}
            />
          )}

          {page === 'dashboard' && (
            <section className="page-section">
              <div className="dashboard-hero">
                <div className="hero-glow" />
                <div className="hero-copy">
                  <div className="eyebrow"><span className="eyebrow-line" /> YOUR PRIVATE WORKSPACE</div>
                  <h1>Your documents.<br /><span>Your privacy. Your control.</span></h1>
                  <p>Find and remove sensitive information before your documents leave your hands.</p>
                  <button className="button button-primary hero-button" onClick={() => navigate('redact')}><ScanSearch size={16} /> Redact a document <ArrowRight size={15} /></button>
                </div>
                <div className="hero-illustration" aria-hidden="true">
                  <div className="orbit orbit-one" /><div className="orbit orbit-two" />
                  <div className="doc-graphic"><div className="doc-top"><span /><i /><i /><i /></div><div className="doc-line long" /><div className="doc-line" /><div className="doc-redaction" /><div className="doc-line short" /><div className="doc-line long" /><div className="doc-redaction second" /><div className="doc-seal"><ShieldCheck size={26} /></div></div>
                  <span className="float-icon float-lock"><LockKeyhole size={16} /></span><span className="float-icon float-scan"><ScanSearch size={17} /></span>
                </div>
                <div className="hero-footnote"><span><LockKeyhole size={13} /> 100% local processing</span><i /><span>No accounts. No uploads. No tracking.</span></div>
              </div>

              <div className="section-title-row"><div><h2>Workspace overview</h2><p>Your privacy activity, for this session.</p></div><span className="session-tag"><span className="status-dot" /> Session only</span></div>
              <div className="stats-grid">
                <StatCard icon={FileText} label="Documents processed" value={history.length} note="Saved in this browser" tone="blue" />
                <StatCard icon={ScanSearch} label="Sensitive items found" value={totalDetected} note="Across all documents" tone="violet" />
                <StatCard icon={ShieldCheck} label="Items redacted" value={totalRedacted} note="Reviewed by you" tone="green" />
                <StatCard icon={Activity} label="Current status" value={redactedText ? 'Protected' : text ? 'In progress' : 'Ready'} note="Workspace status" tone="amber" />
              </div>

              <div className="dashboard-lower">
                <section className="recent-card">
                  <div className="card-heading"><div><h3>Recent activity</h3><p>Privacy-safe summaries are saved in this browser.</p></div><button className="text-button" onClick={() => navigate('history')}>View history <ArrowRight size={14} /></button></div>
                  {history.length ? <div className="recent-list">{history.slice(0, 3).map((item, index) => <div className="recent-row" key={`${item.date}-${index}`}><div className="recent-doc-icon"><FileText size={16} /></div><div className="recent-info"><strong>{item.name}</strong><small>{new Date(item.date).toLocaleString()} · {item.detected} found</small></div><span className="complete-badge"><Check size={13} /> Complete</span></div>)}</div> : <div className="empty-activity"><div className="empty-activity-icon"><ClipboardCheck size={21} /></div><strong>Nothing processed yet</strong><p>Your summaries will appear here after your first redaction.</p><button className="text-button" onClick={() => navigate('redact')}>Get started <ArrowRight size={14} /></button></div>}
                </section>
                <section className="quick-card">
                  <div className="quick-top"><div className="quick-icon"><Sparkles size={18} /></div><span>SMART DETECTION</span></div>
                  <h3>One careful scan.<br />More peace of mind.</h3>
                  <p>Redactly looks for common patterns without sending your document to the cloud.</p>
                  <div className="quick-detect"><span><Mail size={14} /> Emails</span><span><Phone size={14} /> Phone numbers</span><span><Fingerprint size={14} /> ID numbers</span></div>
                  <button className="button button-quiet quick-link" onClick={() => navigate('about')}>Explore how it works <ArrowRight size={14} /></button>
                </section>
              </div>
              <div className="disclaimer"><Info size={15} /><p>{DISCLAIMER}</p></div>
            </section>
          )}

          {page === 'history' && (
            <section className="page-section">
              <div className="page-heading">
                <div className="eyebrow"><span className="eyebrow-line" /> SESSION ACTIVITY</div>
                <h1>Processing history</h1><p>Review summaries saved in this browser. Original document contents are never stored.</p>
              </div>
              <div className="history-card">
                <div className="history-head"><div><h2>Recent documents</h2><p>Browser-local summaries · Removed if you clear this browser’s site data</p></div><span className="session-tag"><span className="status-dot" /> Private to this browser</span></div>
                {history.length ? <div className="table-scroll"><table className="history-table"><thead><tr><th>Document</th><th>Date processed</th><th>Detected</th><th>Redacted</th><th>Status</th></tr></thead><tbody>{history.map((item, index) => <tr key={`${item.date}-${index}`}><td><span className="history-document"><FileText size={16} />{item.name}</span></td><td>{new Date(item.date).toLocaleString()}</td><td>{item.detected}</td><td>{item.redacted}</td><td><span className="row-status status-redacted"><i /> Complete</span></td></tr>)}</tbody></table></div> : <div className="history-empty"><div className="empty-activity-icon"><History size={22} /></div><h3>No activity yet</h3><p>Once you redact a document, its privacy-safe summary will show up here.</p><button className="button button-primary" onClick={() => navigate('redact')}><ScanSearch size={15} /> Redact a document</button></div>}
              </div>
              <div className="history-note"><LockKeyhole size={16} /><span><strong>Privacy by design</strong> History contains counts and timestamps only — never document text or sensitive values.</span></div>
            </section>
          )}

          {page === 'about' && (
            <section className="page-section">
              <div className="page-heading"><div className="eyebrow"><span className="eyebrow-line" /> BUILT FOR YOUR PRIVACY</div><h1>Meet Redactly</h1><p>A practical, private-first tool to help you share documents with confidence.</p></div>
              <section className="about-hero"><div className="about-mark"><ShieldCheck size={32} /></div><h2>Your documents.<br /><span>Your privacy. Your control.</span></h2><p>Redactly finds common sensitive information patterns and lets you choose exactly what to remove. Your content is processed by a local service on your own computer, never uploaded to a third party.</p></section>
              <div className="section-title-row"><div><h2>How it works</h2><p>Simple, transparent, and always in your hands.</p></div></div>
              <div className="feature-grid">
                <article className="feature-card"><div className="feature-icon tone-blue"><ScanSearch size={19} /></div><h3>Detect patterns</h3><p>Find email addresses, Indian and international phone formats, PAN, Aadhaar-like IDs, and your own custom keywords. Extract selectable PDF text locally in your browser.</p></article>
                <article className="feature-card"><div className="feature-icon tone-violet"><CheckCheck size={19} /></div><h3>Review every match</h3><p>Inspect highlighted results, see where each one appears, and select individual occurrences — even repeated values.</p></article>
                <article className="feature-card"><div className="feature-icon tone-green"><Shield size={19} /></div><h3>Redact selectively</h3><p>Replace selected matches at their exact character positions. Everything you leave unselected remains unchanged.</p></article>
                <article className="feature-card"><div className="feature-icon tone-amber"><Cloud size={19} /></div><h3>Keep it local</h3><p>The local Flask service analyzes text in memory. Documents are not saved, logged, or sent to external AI services.</p></article>
              </div>
              <div className="tech-card"><h2>Made with</h2><div className="tech-tags"><span>React</span><span>JavaScript</span><span>Tailwind CSS</span><span>Lucide</span><span>Python</span><span>Flask</span><span>Regular expressions</span></div></div>
              <div className="disclaimer"><Info size={15} /><p>{DISCLAIMER}</p></div>
            </section>
          )}

          {page === 'privacy' && (
            <section className="page-section">
              <div className="page-heading"><div className="eyebrow"><span className="eyebrow-line" /> YOUR DATA, YOUR DEVICE</div><h1>Privacy policy</h1><p>Redactly is designed to process sensitive documents privately and transparently.</p></div>
              <section className="privacy-banner"><div className="privacy-banner-icon"><LockKeyhole size={24} /></div><div><strong>Local-first by design</strong><p>Your document is sent only to the local Flask service running on your own computer for pattern analysis. It is not sent to a remote server or third-party AI.</p></div></section>
              <div className="policy-list">
                <article><span className="policy-number">01</span><div><h2>What happens to document content?</h2><p>When you analyze text, your browser sends it to the Flask API listening on <code>127.0.0.1</code> on this machine. The service processes it in memory and returns match locations. It does not write document text to files, a database, or application logs.</p></div></article>
                <article><span className="policy-number">02</span><div><h2>What stays in this browser?</h2><p>Document text, detected results, selections, and redacted output stay in the current page’s memory. Processing history keeps only timestamps and aggregate counts in browser storage, scoped to the current local session or signed-in account. Document contents are never saved there. Clearing this site’s browser data removes the saved history.</p></div></article>
                <article><span className="policy-number">03</span><div><h2>Files and downloads</h2><p>Text files are read by your browser. PDF text is extracted locally in your browser, then analyzed by the local service; image-only PDFs are not OCR processed. A download is created by your browser only when you choose to save redacted text, a flattened PDF, or a security assessment report. No document is uploaded to cloud storage.</p></div></article>
                <article><span className="policy-number">04</span><div><h2>Limits and your responsibility</h2><p>Pattern detection can miss sensitive information or flag something incorrectly. Redaction removes only the detected occurrences you select. Review the final document carefully before sharing, and do not rely on this tool as a legal compliance guarantee.</p></div></article>
                <article><span className="policy-number">05</span><div><h2>Website Security Scanner</h2><p>The scanner is disabled until exact authorized public hostnames are configured by the local operator. The standard assessment makes at most six passive GET requests, with a 512 KiB response limit, to the homepage and standard public metadata endpoints. An optional Firecrawl page map is off by default and requires your per-scan consent; it sends the verified site origin to Firecrawl, which processes public site data and may use credits. Redactly then checks at most four additional pages on the exact same hostname using its safety-checked local client. Firecrawl's privacy and retention terms apply. Neither mode authenticates, submits forms, follows cross-host or HTTPS-to-HTTP redirects, or probes sensitive file paths. Response bodies, page URLs, and cookie values are not retained in scan results or reports. Scan summaries are saved in this browser’s local storage; the local Flask process keeps job results for up to 15 minutes for progress polling. Clearing browser site data removes locally saved summaries.</p></div></article>
              </div>
              <div className="disclaimer"><Info size={15} /><p>{DISCLAIMER}</p></div>
            </section>
          )}

          <footer className="app-footer"><span>© {new Date().getFullYear()} Redactly</span><span><LockKeyhole size={13} /> Private by design</span><button onClick={() => navigate('privacy')}>Privacy policy</button></footer>
        </div>
      </main>
      {notice && <div className="toast" role="status"><span className="toast-icon"><Check size={15} /></span>{notice}<button aria-label="Dismiss notification" onClick={() => setNotice('')}><X size={15} /></button></div>}
    </div>
  )
}

export default App
