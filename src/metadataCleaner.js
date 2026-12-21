import { detectSource } from './lib/sourceFingerprints.js'

const OFFICE_MIME = {
  docx: 'application/vnd.openxmlformats-officedocument.wordprocessingml.document',
  pptx: 'application/vnd.openxmlformats-officedocument.presentationml.presentation',
  xlsx: 'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet',
}

const IMAGE_MIME = {
  jpg: 'image/jpeg',
  jpeg: 'image/jpeg',
  png: 'image/png',
  webp: 'image/webp',
}

const TEXT_EXTENSIONS = new Set(['txt', 'md', 'markdown', 'csv', 'log'])

export const SUPPORTED_ACCEPT =
  '.docx,.pptx,.xlsx,.pdf,.jpg,.jpeg,.png,.webp,.txt,.md'

export const ZERO_WIDTH_CHARS = [
  { code: 0x200b, label: 'Zero Width Space', risk: 'medium' },
  { code: 0x200c, label: 'Zero Width Non-Joiner', risk: 'medium' },
  { code: 0x200d, label: 'Zero Width Joiner', risk: 'medium' },
  { code: 0x2060, label: 'Word Joiner', risk: 'medium' },
  { code: 0xfeff, label: 'Byte Order Mark (BOM)', risk: 'medium' },
]

export const OTHER_INVISIBLE_CHARS = [
  { code: 0x00ad, label: 'Soft Hyphen', risk: 'low' },
  { code: 0x034f, label: 'Combining Grapheme Joiner', risk: 'low' },
  { code: 0x061c, label: 'Arabic Letter Mark', risk: 'medium' },
  { code: 0x180e, label: 'Mongolian Vowel Separator', risk: 'low' },
  { code: 0x200e, label: 'Left-to-Right Mark', risk: 'medium' },
  { code: 0x200f, label: 'Right-to-Left Mark', risk: 'medium' },
  { code: 0x202a, label: 'Left-to-Right Embedding', risk: 'high' },
  { code: 0x202b, label: 'Right-to-Left Embedding', risk: 'high' },
  { code: 0x202c, label: 'Pop Directional Formatting', risk: 'high' },
  { code: 0x202d, label: 'Left-to-Right Override', risk: 'high' },
  { code: 0x202e, label: 'Right-to-Left Override', risk: 'high' },
  { code: 0x2061, label: 'Function Application', risk: 'low' },
  { code: 0x2062, label: 'Invisible Times', risk: 'low' },
  { code: 0x2063, label: 'Invisible Separator', risk: 'low' },
  { code: 0x2064, label: 'Invisible Plus', risk: 'low' },
  { code: 0x2066, label: 'Left-to-Right Isolate', risk: 'high' },
  { code: 0x2067, label: 'Right-to-Left Isolate', risk: 'high' },
  { code: 0x2068, label: 'First Strong Isolate', risk: 'high' },
  { code: 0x2069, label: 'Pop Directional Isolate', risk: 'high' },
]

export const NBSP_CHARS = [
  { code: 0x00a0, label: 'Non-Breaking Space', risk: 'low' },
  { code: 0x2007, label: 'Figure Space', risk: 'low' },
  { code: 0x202f, label: 'Narrow No-Break Space', risk: 'low' },
]

const CORE_XML_FIELDS = [
  { tag: 'dc:creator', label: 'Author', risk: 'high' },
  { tag: 'cp:lastModifiedBy', label: 'Last modified by', risk: 'high' },
  { tag: 'dc:title', label: 'Title', risk: 'low' },
  { tag: 'dc:subject', label: 'Subject', risk: 'low' },
  { tag: 'cp:keywords', label: 'Keywords', risk: 'low' },
  { tag: 'dc:description', label: 'Description', risk: 'low' },
  { tag: 'cp:category', label: 'Category', risk: 'low' },
  { tag: 'cp:contentStatus', label: 'Content status', risk: 'low' },
  { tag: 'cp:revision', label: 'Revision number', risk: 'high', category: 'revision' },
  { tag: 'dcterms:created', label: 'Created date', risk: 'medium' },
  { tag: 'dcterms:modified', label: 'Modified date', risk: 'medium' },
  { tag: 'cp:lastPrinted', label: 'Last printed date', risk: 'medium' },
]

const APP_XML_FIELDS = [
  { tag: 'Company', label: 'Company', risk: 'high' },
  { tag: 'Manager', label: 'Manager', risk: 'high' },
  { tag: 'Application', label: 'Application', risk: 'medium' },
  { tag: 'AppVersion', label: 'Application version', risk: 'medium' },
  { tag: 'Template', label: 'Template', risk: 'medium' },
  { tag: 'HyperlinkBase', label: 'Hyperlink base', risk: 'medium' },
  { tag: 'TotalTime', label: 'Total editing time (min)', risk: 'low' },
]

const PDF_INFO_FIELDS = [
  { key: 'Title', label: 'Title', risk: 'low' },
  { key: 'Author', label: 'Author', risk: 'high' },
  { key: 'Subject', label: 'Subject', risk: 'low' },
  { key: 'Keywords', label: 'Keywords', risk: 'low' },
  { key: 'Creator', label: 'Creator (software)', risk: 'medium' },
  { key: 'Producer', label: 'Producer (software)', risk: 'medium' },
  { key: 'CreationDate', label: 'Creation date', risk: 'medium' },
  { key: 'ModDate', label: 'Modification date', risk: 'medium' },
]

export class CleanerError extends Error {
  constructor(message, code = 'CLEANER_ERROR') {
    super(message)
    this.name = 'CleanerError'
    this.code = code
  }
}

export function getFileExtension(filename = '') {
  const parts = String(filename).toLowerCase().split('.')
  return parts.length > 1 ? parts.pop() : ''
}

export function classifyFile(filename = '') {
  const ext = getFileExtension(filename)
  if (ext in OFFICE_MIME) return { kind: 'office', ext, mimeType: OFFICE_MIME[ext] }
  if (ext === 'pdf') return { kind: 'pdf', ext, mimeType: 'application/pdf' }
  if (ext in IMAGE_MIME) return { kind: 'image', ext, mimeType: IMAGE_MIME[ext] }
  if (TEXT_EXTENSIONS.has(ext)) {
    return {
      kind: 'text',
      ext,
      mimeType: ext === 'md' || ext === 'markdown' ? 'text/markdown;charset=utf-8' : 'text/plain;charset=utf-8',
    }
  }
  return null
}

export function makeCleanedFilename(filename = 'file') {
  const str = String(filename || 'file')
  const lastDot = str.lastIndexOf('.')
  if (lastDot <= 0) return `${str}-cleaned`
  const base = str.slice(0, lastDot)
  const ext = str.slice(lastDot + 1)
  return `${base}-cleaned.${ext}`
}

function escapeRegExp(value) {
  return value.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')
}

function decodeXmlEntities(value) {
  return String(value)
    .replace(/<!\[CDATA\[([\s\S]*?)\]\]>/g, '$1')
    .replace(/&#x([0-9a-fA-F]+);/g, (_m, hex) => String.fromCodePoint(parseInt(hex, 16)))
    .replace(/&#(\d+);/g, (_m, num) => String.fromCodePoint(parseInt(num, 10)))
    .replace(/&lt;/g, '<')
    .replace(/&gt;/g, '>')
    .replace(/&quot;/g, '"')
    .replace(/&apos;/g, "'")
    .replace(/&amp;/g, '&')
}

function truncateValue(value, max = 140) {
  const str = String(value ?? '').replace(/\s+/g, ' ').trim()
  if (str.length <= max) return str
  return `${str.slice(0, max - 1)}…`
}

function readXmlTagValue(xml, tag) {
  const re = new RegExp(`<${escapeRegExp(tag)}(?:\\s[^>]*)?>([\\s\\S]*?)<\\/${escapeRegExp(tag)}>`, 'i')
  const match = xml.match(re)
  if (!match) return ''
  return decodeXmlEntities(match[1]).trim()
}

function clearXmlTagValue(xml, tag) {
  const re = new RegExp(`(<${escapeRegExp(tag)}(?:\\s[^>]*)?>)([\\s\\S]*?)(<\\/${escapeRegExp(tag)}>)`, 'gi')
  return xml.replace(re, '$1$3')
}

function parseCustomXmlProperties(xml) {
  const props = []
  const re = /<property\b([^>]*)>([\s\S]*?)<\/property>/gi
  let match
  while ((match = re.exec(xml)) !== null) {
    const attrs = match[1]
    const inner = match[2]
    const nameMatch = attrs.match(/\bname="([^"]*)"/i)
    const propName = nameMatch ? decodeXmlEntities(nameMatch[1]) : 'Custom property'
    const textMatch = inner.match(/<vt:[^>]+>([\s\S]*?)<\/vt:[^>]+>/i)
    const rawValue = textMatch ? decodeXmlEntities(textMatch[1]).trim() : decodeXmlEntities(inner.replace(/<[^>]+>/g, '')).trim()
    props.push({ name: propName, value: rawValue })
  }
  return props
}

function removeCustomXmlProperty(xml, propName) {
  const re = /<property\b([^>]*)>[\s\S]*?<\/property>/gi
  return xml.replace(re, (full, attrs) => {
    const nameMatch = attrs.match(/\bname="([^"]*)"/i)
    const current = nameMatch ? decodeXmlEntities(nameMatch[1]) : 'Custom property'
    return current === propName ? '' : full
  })
}

function removeOfficePartReferences(xml, partPath) {
  const normalized = partPath.replace(/^\/+/, '')
  const basename = normalized.split('/').pop()
  let next = xml
  // Remove Content_Types Override referencing the deleted part
  const overrideRe = new RegExp(`<Override\\b[^>]*PartName="\\/?${escapeRegExp(normalized)}"[^>]*\\/?>`, 'gi')
  next = next.replace(overrideRe, '')
  // Remove Relationships referencing the part name or full path
  const relRe = new RegExp(
    `<Relationship\\b[^>]*Target="[^"]*${escapeRegExp(basename)}"[^>]*\\/?>`,
    'gi',
  )
  next = next.replace(relRe, '')
  return next
}

async function loadZip(bytes) {
  const { default: JSZip } = await import('jszip')
  try {
    return await JSZip.loadAsync(bytes)
  } catch {
    throw new CleanerError(
      'This Office file appears corrupted or is not a valid DOCX/PPTX/XLSX archive.',
      'CORRUPTED_OFFICE',
    )
  }
}

async function scanOffice(bytes, fileInfo) {
  const zip = await loadZip(bytes)
  const findings = []
  const fileNames = Object.keys(zip.files)

  // Ensure it actually looks like an OOXML package
  const hasContentTypes = fileNames.includes('[Content_Types].xml')
  const hasMainFolder = fileNames.some((n) => /^(word|ppt|xl)\//i.test(n))
  if (!hasContentTypes && !hasMainFolder) {
    throw new CleanerError(
      'This file does not appear to be a valid Office document (.docx, .pptx, or .xlsx).',
      'INVALID_OFFICE',
    )
  }

  // core.xml
  const coreEntry = zip.file('docProps/core.xml')
  if (coreEntry) {
    const xml = await coreEntry.async('string')
    for (const field of CORE_XML_FIELDS) {
      const value = readXmlTagValue(xml, field.tag)
      if (!value) continue
      findings.push({
        id: `core:${field.tag}`,
        field: field.label,
        source: 'docProps/core.xml',
        value: truncateValue(value),
        risk: field.risk,
        category: field.category || 'metadata',
        meta: { part: 'docProps/core.xml', tag: field.tag },
      })
    }
  }

  // app.xml
  const appEntry = zip.file('docProps/app.xml')
  if (appEntry) {
    const xml = await appEntry.async('string')
    for (const field of APP_XML_FIELDS) {
      const value = readXmlTagValue(xml, field.tag)
      if (!value) continue
      findings.push({
        id: `app:${field.tag}`,
        field: field.label,
        source: 'docProps/app.xml',
        value: truncateValue(value),
        risk: field.risk,
        category: 'metadata',
        meta: { part: 'docProps/app.xml', tag: field.tag },
      })
    }
  }

  // custom.xml
  const customEntry = zip.file('docProps/custom.xml')
  if (customEntry) {
    const xml = await customEntry.async('string')
    const props = parseCustomXmlProperties(xml)
    props.forEach((prop, index) => {
      findings.push({
        id: `custom:${prop.name}:${index}`,
        field: `Custom: ${prop.name}`,
        source: 'docProps/custom.xml',
        value: truncateValue(prop.value || '(empty property)'),
        risk: 'low',
        category: 'metadata',
        meta: { part: 'docProps/custom.xml', propName: prop.name },
      })
    })
  }

  // Comments
  const commentFiles = fileNames.filter((name) =>
    /^(word\/comments.*\.xml|ppt\/commentAuthors\.xml|ppt\/comments\/comment.*\.xml|xl\/comments.*\.xml|xl\/threadedComments\/.*\.xml|xl\/persons\/.*\.xml|word\/people\.xml)$/i.test(name),
  )
  let commentEntryCount = 0
  for (const name of commentFiles) {
    const xml = await zip.file(name).async('string')
    const matches = xml.match(/<(?:w:comment|p:cm|comment|threadedComment|person)\b/gi)
    commentEntryCount += matches ? matches.length : 1
  }
  if (commentFiles.length) {
    findings.push({
      id: 'office:comments',
      field: 'Comments & reviewer identities',
      source: commentFiles.join(', '),
      value: `${commentEntryCount} item${commentEntryCount === 1 ? '' : 's'} across ${commentFiles.length} XML part${commentFiles.length === 1 ? '' : 's'}`,
      risk: 'high',
      category: 'revision',
      meta: { kind: 'comments', files: commentFiles },
    })
  }

  // Tracked changes & revision IDs in Word documents
  const docXmlEntry = zip.file('word/document.xml')
  if (docXmlEntry) {
    const docXml = await docXmlEntry.async('string')
    const insMatches = docXml.match(/<w:ins\b[^>]*>/gi) || []
    const delMatches = docXml.match(/<w:del\b[^>]*>/gi) || []
    const rsidMatches = docXml.match(/\bw:rsid[A-Za-z]*="[0-9A-Fa-f]+"/g) || []
    if (insMatches.length || delMatches.length) {
      findings.push({
        id: 'office:tracked-changes',
        field: 'Tracked changes (insertions/deletions)',
        source: 'word/document.xml',
        value: `${insMatches.length} insertion${insMatches.length === 1 ? '' : 's'}, ${delMatches.length} deletion${delMatches.length === 1 ? '' : 's'}`,
        risk: 'high',
        category: 'revision',
        meta: { kind: 'tracked-changes' },
      })
    }
    if (rsidMatches.length) {
      findings.push({
        id: 'office:rsids',
        field: 'Revision session IDs (RSIDs)',
        source: 'word/document.xml',
        value: `${rsidMatches.length} revision marker${rsidMatches.length === 1 ? '' : 's'}`,
        risk: 'medium',
        category: 'revision',
        meta: { kind: 'rsids' },
      })
    }
  }

  const settingsEntry = zip.file('word/settings.xml')
  if (settingsEntry) {
    const settingsXml = await settingsEntry.async('string')
    if (/<w:trackRevisions\b/i.test(settingsXml)) {
      findings.push({
        id: 'office:track-revisions-flag',
        field: 'Track Changes setting enabled',
        source: 'word/settings.xml',
        value: 'Enabled',
        risk: 'medium',
        category: 'revision',
        meta: { kind: 'track-revisions-flag' },
      })
    }
  }

  return {
    kind: 'office',
    ext: fileInfo.ext,
    mimeType: fileInfo.mimeType,
    findings,
    hasRevisionFindings: findings.some((f) => f.category === 'revision'),
    warnings: [],
    gpsInfo: null,
    sourceDetection: detectSource(findings),
  }
}

async function cleanOffice(bytes, fileInfo, findings, selectedIds) {
  const zip = await loadZip(bytes)
  const selected = new Set(selectedIds)
  const chosen = findings.filter((item) => selected.has(item.id))

  // Update core.xml
  const coreEntry = zip.file('docProps/core.xml')
  if (coreEntry) {
    let xml = await coreEntry.async('string')
    for (const item of chosen) {
      if (item.meta?.part === 'docProps/core.xml') {
        xml = clearXmlTagValue(xml, item.meta.tag)
      }
    }
    zip.file('docProps/core.xml', xml)
  }

  // Update app.xml
  const appEntry = zip.file('docProps/app.xml')
  if (appEntry) {
    let xml = await appEntry.async('string')
    for (const item of chosen) {
      if (item.meta?.part === 'docProps/app.xml') {
        xml = clearXmlTagValue(xml, item.meta.tag)
      }
    }
    zip.file('docProps/app.xml', xml)
  }

  // Update custom.xml
  const customEntry = zip.file('docProps/custom.xml')
  if (customEntry) {
    let xml = await customEntry.async('string')
    for (const item of chosen) {
      if (item.meta?.part === 'docProps/custom.xml') {
        xml = removeCustomXmlProperty(xml, item.meta.propName)
      }
    }
    zip.file('docProps/custom.xml', xml)
  }

  // Remove comments XML parts & update [Content_Types].xml and .rels
  const commentFinding = chosen.find((item) => item.meta?.kind === 'comments')
  if (commentFinding) {
    const filesToDelete = commentFinding.meta.files
    for (const part of filesToDelete) {
      zip.remove(part)
    }
    // Strip references to deleted parts in [Content_Types].xml and *.rels
    for (const name of Object.keys(zip.files)) {
      if (name === '[Content_Types].xml' || name.endsWith('.rels')) {
        let relXml = await zip.file(name).async('string')
        const original = relXml
        for (const part of filesToDelete) {
          relXml = removeOfficePartReferences(relXml, part)
        }
        if (relXml !== original) zip.file(name, relXml)
      }
    }
    // Remove commentRangeStart, commentRangeEnd, commentReference from word/document.xml
    const docEntry = zip.file('word/document.xml')
    if (docEntry) {
      let docXml = await docEntry.async('string')
      docXml = docXml
        .replace(/<w:commentRangeStart\b[^>]*\/>/gi, '')
        .replace(/<w:commentRangeEnd\b[^>]*\/>/gi, '')
        .replace(/<w:r\b[^>]*>\s*<w:rPr>[\s\S]*?<w:rStyle w:val="CommentReference"\/>\s*<\/w:rPr>\s*<w:commentReference\b[^>]*\/>\s*<\/w:r>/gi, '')
        .replace(/<w:commentReference\b[^>]*\/>/gi, '')
      zip.file('word/document.xml', docXml)
    }
  }

  // Remove tracked changes (accept insertions, drop deletions)
  if (chosen.some((item) => item.meta?.kind === 'tracked-changes')) {
    const docEntry = zip.file('word/document.xml')
    if (docEntry) {
      let docXml = await docEntry.async('string')
      // Drop deleted runs completely
      docXml = docXml.replace(/<w:del\b[^>]*>[\s\S]*?<\/w:del>/gi, '')
      // Unwrap inserted runs so final document text stays intact
      docXml = docXml.replace(/<w:ins\b[^>]*>([\s\S]*?)<\/w:ins>/gi, '$1')
      // Strip property change history tags
      docXml = docXml.replace(/<w:(?:rPrChange|pPrChange|tblPrChange|sectPrChange)\b[^>]*>[\s\S]*?<\/w:(?:rPrChange|pPrChange|tblPrChange|sectPrChange)>/gi, '')
      zip.file('word/document.xml', docXml)
    }
  }

  // Remove RSID revision markers
  if (chosen.some((item) => item.meta?.kind === 'rsids')) {
    for (const name of Object.keys(zip.files)) {
      if (/^word\/(document|styles|settings|header\d*|footer\d*)\.xml$/i.test(name)) {
        let partXml = await zip.file(name).async('string')
        partXml = partXml
          .replace(/\s+w:rsid[A-Za-z]*="[0-9A-Fa-f]+"/g, '')
          .replace(/<w:rsids\b[^>]*>[\s\S]*?<\/w:rsids>/gi, '')
        zip.file(name, partXml)
      }
    }
  }

  // Disable trackRevisions flag
  if (chosen.some((item) => item.meta?.kind === 'track-revisions-flag')) {
    const settingsEntry = zip.file('word/settings.xml')
    if (settingsEntry) {
      let settingsXml = await settingsEntry.async('string')
      settingsXml = settingsXml.replace(/<w:trackRevisions\b[^>]*\/>/gi, '')
      zip.file('word/settings.xml', settingsXml)
    }
  }

  const outBytes = await zip.generateAsync({
    type: 'uint8array',
    compression: 'DEFLATE',
    compressionOptions: { level: 6 },
    mimeType: fileInfo.mimeType,
  })
  return {
    bytes: outBytes,
    mimeType: fileInfo.mimeType,
    removedCount: chosen.length,
  }
}

function decodePdfString(pdfObject) {
  if (!pdfObject) return ''
  if (typeof pdfObject.decodeText === 'function') {
    try {
      return pdfObject.decodeText()
    } catch {
      return ''
    }
  }
  if (typeof pdfObject.asString === 'function') {
    return pdfObject.asString()
  }
  return String(pdfObject.value ?? '')
}

function parsePdfDate(raw) {
  const str = String(raw || '').trim()
  const match = str.match(/^D:(\d{4})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})?/)
  if (!match) return str
  const [, y, m, d, hh, mm, ss = '00'] = match
  return `${y}-${m}-${d} ${hh}:${mm}:${ss}`
}

async function loadPdfDocument(bytes) {
  const pdfLib = await import('pdf-lib')
  try {
    const doc = await pdfLib.PDFDocument.load(bytes, { updateMetadata: false })
    return { doc, pdfLib }
  } catch (err) {
    const msg = String(err?.message || '').toLowerCase()
    if (err?.name === 'EncryptedPDFError' || msg.includes('encrypted') || msg.includes('password')) {
      throw new CleanerError(
        'This PDF is password-protected. Unlock or remove the password locally first, then upload it again.',
        'PASSWORD_PROTECTED_PDF',
      )
    }
    throw new CleanerError(
      'This PDF appears corrupted or could not be parsed. Try exporting a fresh copy and uploading again.',
      'CORRUPTED_PDF',
    )
  }
}

function extractXmpPreview(xmpText) {
  const tags = []
  const interesting = [
    ['dc:creator', 'author'],
    ['dc:title', 'title'],
    ['xmp:CreatorTool', 'tool'],
    ['pdf:Producer', 'producer'],
    ['xmp:CreateDate', 'created'],
  ]
  for (const [tag, label] of interesting) {
    const re = new RegExp(`<${escapeRegExp(tag)}(?:\\s[^>]*)?>([\\s\\S]*?)<\\/${escapeRegExp(tag)}>`, 'i')
    const match = xmpText.match(re)
    if (match) {
      const cleaned = decodeXmlEntities(match[1].replace(/<[^>]+>/g, ' ')).replace(/\s+/g, ' ').trim()
      if (cleaned) tags.push(`${label}: ${cleaned}`)
    }
  }
  return tags.length ? truncateValue(tags.join(' · ')) : `${xmpText.length.toLocaleString()} bytes embedded XML`
}

async function scanPdf(bytes, fileInfo) {
  const { doc, pdfLib } = await loadPdfDocument(bytes)
  const { PDFName } = pdfLib
  const findings = []

  const infoDict = doc.getInfoDict()
  if (infoDict) {
    for (const field of PDF_INFO_FIELDS) {
      const entry = infoDict.get(PDFName.of(field.key))
      if (!entry) continue
      const rawVal = decodePdfString(entry).trim()
      if (!rawVal) continue
      const displayVal = field.key.endsWith('Date') ? parsePdfDate(rawVal) : rawVal
      findings.push({
        id: `pdf:${field.key}`,
        field: field.label,
        source: 'PDF Info dictionary',
        value: truncateValue(displayVal),
        risk: field.risk,
        category: 'metadata',
        meta: { kind: 'info', key: field.key },
      })
    }
  }

  // XMP metadata stream on Catalog
  const metadataRef = doc.catalog.get(PDFName.of('Metadata'))
  if (metadataRef) {
    let preview = 'Embedded XMP metadata stream'
    try {
      const stream = doc.context.lookup(metadataRef)
      if (stream?.contents) {
        const xmpText = new TextDecoder('utf-8', { fatal: false }).decode(stream.contents)
        preview = extractXmpPreview(xmpText)
      }
    } catch {
      // Keep generic label
    }
    findings.push({
      id: 'pdf:xmp',
      field: 'XMP metadata stream',
      source: 'PDF Catalog /Metadata',
      value: preview,
      risk: 'high',
      category: 'xmp',
      meta: { kind: 'xmp' },
    })
  }

  return {
    kind: 'pdf',
    ext: fileInfo.ext,
    mimeType: fileInfo.mimeType,
    findings,
    hasRevisionFindings: false,
    warnings: [],
    gpsInfo: null,
    sourceDetection: detectSource(findings),
  }
}

async function cleanPdf(bytes, fileInfo, findings, selectedIds) {
  const { doc, pdfLib } = await loadPdfDocument(bytes)
  const { PDFName } = pdfLib
  const selected = new Set(selectedIds)
  const chosen = findings.filter((item) => selected.has(item.id))

  // 1. Structural edits first: remove XMP metadata stream if selected
  if (chosen.some((item) => item.meta?.kind === 'xmp')) {
    doc.catalog.delete(PDFName.of('Metadata'))
  }

  // 2. Right before save(), blank only the fields the user ticked and remove their Info dict entries
  const selectedInfoKeys = new Set(
    chosen.filter((item) => item.meta?.kind === 'info').map((item) => item.meta.key),
  )

  if (selectedInfoKeys.has('Title')) doc.setTitle('')
  if (selectedInfoKeys.has('Author')) doc.setAuthor('')
  if (selectedInfoKeys.has('Subject')) doc.setSubject('')
  if (selectedInfoKeys.has('Keywords')) doc.setKeywords([])
  if (selectedInfoKeys.has('Creator')) doc.setCreator('')
  if (selectedInfoKeys.has('Producer')) doc.setProducer('')

  const infoDict = doc.getInfoDict()
  if (infoDict) {
    for (const key of selectedInfoKeys) {
      infoDict.delete(PDFName.of(key))
    }
  }

  const outBytes = await doc.save({ updateFieldAppearances: false })
  return {
    bytes: outBytes,
    mimeType: fileInfo.mimeType,
    removedCount: chosen.length,
  }
}

function sanitizePrintable(value) {
  return String(value || '')
    .replace(/[\x00-\x1f\x7f]+/g, ' ')
    .replace(/\s+/g, ' ')
    .trim()
}

function readCborTextAfterKey(bytes, keyName) {
  // Finds CBOR text key inside C2PA JUMBF bytes and reads the immediately following CBOR text string
  const latin1 = new TextDecoder('latin1').decode(bytes)
  let offset = 0
  while ((offset = latin1.indexOf(keyName, offset)) !== -1) {
    const valPos = offset + keyName.length
    if (valPos < bytes.length) {
      const prefix = bytes[valPos]
      // CBOR major type 3 (text string): 0x60..0x77 (len 0..23), 0x78 (1-byte len), 0x79 (2-byte len)
      let strStart = -1
      let strLen = -1
      if (prefix >= 0x60 && prefix <= 0x77) {
        strStart = valPos + 1
        strLen = prefix - 0x60
      } else if (prefix === 0x78 && valPos + 1 < bytes.length) {
        strStart = valPos + 2
        strLen = bytes[valPos + 1]
      } else if (prefix === 0x79 && valPos + 2 < bytes.length) {
        strStart = valPos + 3
        strLen = (bytes[valPos + 1] << 8) | bytes[valPos + 2]
      }
      if (strStart !== -1 && strLen >= 2 && strLen <= 160 && strStart + strLen <= bytes.length) {
        const candidate = sanitizePrintable(
          new TextDecoder('utf-8', { fatal: false }).decode(bytes.subarray(strStart, strStart + strLen)),
        )
        if (candidate && /^[A-Za-z0-9]/.test(candidate)) {
          return candidate
        }
      }
    }
    offset += keyName.length
  }
  return ''
}

function extractC2paDetails(bytes, parsed) {
  const sample = bytes.length > 524288 ? bytes.subarray(0, 524288) : bytes
  const latin1 = new TextDecoder('latin1').decode(sample)
  const hasC2pa = /c2pa\.actions|urn:c2pa|c2pa\.manifest|jumb[\s\S]{0,64}c2pa|claim_generator/i.test(latin1)

  let digitalSourceType = ''
  if (parsed && typeof parsed === 'object') {
    for (const [key, value] of Object.entries(parsed)) {
      if (/digitalsourcetype/i.test(key) && value) {
        digitalSourceType = String(value).trim()
        break
      }
    }
  }
  if (!digitalSourceType) {
    const xmpAttrMatch = latin1.match(/DigitalSourceType\s*=\s*"([^"]+)"/i)
    const xmpTagMatch = latin1.match(/<[^>]*DigitalSourceType[^>]*>([^<]+)<\/[^>]*DigitalSourceType>/i)
    const jsonMatch = latin1.match(/"digitalSourceType"\s*:\s*"([^"]+)"/i)
    digitalSourceType = sanitizePrintable(
      xmpAttrMatch?.[1] || xmpTagMatch?.[1] || jsonMatch?.[1] || '',
    )
  }

  const isTrainedAlgorithmicMedia = /(?:^|\/)trainedAlgorithmicMedia$/i.test(digitalSourceType)
    || /trainedAlgorithmicMedia/i.test(digitalSourceType)

  if (!hasC2pa) {
    return {
      hasC2pa: false,
      claimGenerator: '',
      softwareAgent: '',
      digitalSourceType,
      isTrainedAlgorithmicMedia,
    }
  }

  // Try CBOR key-value extraction first, then JSON/text fallback
  let claimGenerator =
    readCborTextAfterKey(sample, 'claim_generator')
    || sanitizePrintable(latin1.match(/"claim_generator(?:_info)?"\s*:\s*"([^"]{2,120})"/i)?.[1])
    || sanitizePrintable(latin1.match(/claim_generator["']?\s*[:=]\s*["']?([A-Za-z0-9][^"'\x00-\x1f]{2,100})/i)?.[1])

  let softwareAgent =
    readCborTextAfterKey(sample, 'softwareAgent')
    || sanitizePrintable(latin1.match(/"softwareAgent"\s*:\s*"([^"]{2,120})"/i)?.[1])
    || sanitizePrintable(latin1.match(/softwareAgent["']?\s*[:=]\s*["']?([A-Za-z0-9][^"'\x00-\x1f]{2,100})/i)?.[1])

  // Clean trailing slash/version artifact like "OpenAI-DALL-E/1.0" -> keep readable
  claimGenerator = claimGenerator.replace(/^[:"'\s]+|[,"'\s]+$/g, '')
  softwareAgent = softwareAgent.replace(/^[:"'\s]+|[,"'\s]+$/g, '')

  return {
    hasC2pa: true,
    claimGenerator,
    softwareAgent,
    digitalSourceType,
    isTrainedAlgorithmicMedia,
  }
}

function formatGps(lat, lon) {
  const latDir = lat >= 0 ? 'N' : 'S'
  const lonDir = lon >= 0 ? 'E' : 'W'
  return `${Math.abs(lat).toFixed(5)}° ${latDir}, ${Math.abs(lon).toFixed(5)}° ${lonDir}`
}

function classifyImageFieldRisk(key) {
  const k = key.toLowerCase()
  if (
    k.includes('gps') ||
    k.includes('latitude') ||
    k.includes('longitude') ||
    k.includes('artist') ||
    k.includes('author') ||
    k.includes('creator') ||
    k.includes('copyright') ||
    k.includes('owner') ||
    k.includes('serial')
  ) {
    return 'high'
  }
  if (
    k.includes('date') ||
    k.includes('time') ||
    k.includes('software') ||
    k.includes('make') ||
    k.includes('model') ||
    k.includes('lens') ||
    k.includes('modify') ||
    k.includes('created')
  ) {
    return 'medium'
  }
  return 'low'
}

function formatImageTagValue(value, key = '') {
  if (key === 'GPSAltitudeRef' && (value instanceof Uint8Array || ArrayBuffer.isView(value))) {
    return value[0] === 1 ? 'Below sea level' : 'Above sea level'
  }
  if (value instanceof Date) return value.toISOString().replace('T', ' ').slice(0, 19)
  if (Array.isArray(value)) return truncateValue(value.join(', '))
  if (value instanceof Uint8Array || value instanceof ArrayBuffer) return `${value.byteLength} bytes`
  if (typeof value === 'object' && value !== null) return truncateValue(JSON.stringify(value))
  return truncateValue(String(value))
}

async function scanImage(bytes, fileInfo) {
  const exifrMod = await import('exifr')
  const exifr = typeof exifrMod.parse === 'function' ? exifrMod : exifrMod.default
  const findings = []
  let parsed = null

  try {
    parsed = await exifr.parse(bytes, {
      tiff: true,
      exif: true,
      gps: true,
      xmp: true,
      icc: true,
      iptc: true,
      jfif: false,
      translateKeys: true,
      translateValues: true,
      reviveValues: true,
    })
  } catch {
    // Still attempt to verify the image is decodable in browser canvas
  }

  let gpsInfo = null
  if (parsed && typeof parsed === 'object') {
    const lat = typeof parsed.latitude === 'number' && Number.isFinite(parsed.latitude) ? parsed.latitude : null
    const lon = typeof parsed.longitude === 'number' && Number.isFinite(parsed.longitude) ? parsed.longitude : null
    if (lat !== null && lon !== null) {
      gpsInfo = {
        latitude: lat,
        longitude: lon,
        altitude: typeof parsed.GPSAltitude === 'number' ? parsed.GPSAltitude : null,
        label: formatGps(lat, lon),
      }
      findings.push({
        id: 'img:gps-coordinates',
        field: 'GPS Location',
        source: 'EXIF GPS',
        value: gpsInfo.label,
        risk: 'high',
        category: 'gps',
      })
    }

    const skipKeys = new Set([
      'latitude', 'longitude', 'GPSLatitude', 'GPSLongitude',
      'GPSLatitudeRef', 'GPSLongitudeRef',
    ])
    const seenFields = new Set()
    for (const [key, value] of Object.entries(parsed)) {
      if (skipKeys.has(key) || value === undefined || value === null || value === '') continue
      if (seenFields.has(key.toLowerCase())) continue
      seenFields.add(key.toLowerCase())
      // Avoid dumping huge binary blobs as noisy rows
      if ((value instanceof Uint8Array || value instanceof ArrayBuffer) && value.byteLength > 2048) {
        findings.push({
          id: `img:${key}`,
          field: key,
          source: 'Embedded tag',
          value: `${(value.byteLength / 1024).toFixed(1)} KB embedded data`,
          risk: classifyImageFieldRisk(key),
          category: 'metadata',
        })
        continue
      }
      findings.push({
        id: `img:${key}`,
        field: key,
        source: 'EXIF / XMP / IPTC',
        value: formatImageTagValue(value, key),
        risk: classifyImageFieldRisk(key),
        category: 'metadata',
      })
    }
  }

  const c2paInfo = extractC2paDetails(bytes, parsed)
  const hasC2pa = c2paInfo.hasC2pa
  if (c2paInfo.isTrainedAlgorithmicMedia && !findings.some((f) => /digitalsourcetype/i.test(f.field))) {
    findings.unshift({
      id: 'img:digital-source-type',
      field: 'DigitalSourceType',
      source: 'XMP / IPTC',
      value: truncateValue(c2paInfo.digitalSourceType),
      risk: 'high',
      category: 'ai-metadata',
    })
  }
  if (hasC2pa) {
    const c2paValue = c2paInfo.softwareAgent || c2paInfo.claimGenerator
      ? `Claim generator: ${c2paInfo.softwareAgent || c2paInfo.claimGenerator}`
      : 'Embedded provenance / signing manifest detected'
    findings.unshift({
      id: 'img:c2pa',
      field: 'Content Credentials (C2PA)',
      source: 'JUMBF manifest',
      value: truncateValue(c2paValue),
      risk: 'high',
      category: 'c2pa',
    })
  }

  const warnings = [
    'Re-encoding an image through a canvas removes all EXIF, GPS, XMP, IPTC, and ICC tags together, including any embedded Content Credentials (e.g., C2PA).',
  ]

  // Sort high -> medium -> low
  const rank = { high: 0, medium: 1, low: 2 }
  findings.sort((a, b) => rank[a.risk] - rank[b.risk])

  const sourceDetection = detectSource(findings, {
    c2paInfo,
    aiDigitalSourceType: c2paInfo.isTrainedAlgorithmicMedia ? c2paInfo.digitalSourceType : '',
  })

  return {
    kind: 'image',
    ext: fileInfo.ext,
    mimeType: fileInfo.mimeType,
    findings,
    hasRevisionFindings: false,
    warnings,
    gpsInfo,
    hasC2pa,
    c2paInfo,
    sourceDetection,
  }
}

async function cleanImage(bytes, fileInfo, findings, selectedIds) {
  if (!selectedIds.length) {
    return { bytes, mimeType: fileInfo.mimeType, removedCount: 0 }
  }
  const blob = new Blob([bytes], { type: fileInfo.mimeType })
  const objectUrl = URL.createObjectURL(blob)

  try {
    const img = await new Promise((resolve, reject) => {
      const el = new Image()
      el.onload = () => resolve(el)
      el.onerror = () => reject(new CleanerError('This image appears corrupted or could not be decoded by your browser.', 'CORRUPTED_IMAGE'))
      el.src = objectUrl
    })

    const canvas = document.createElement('canvas')
    canvas.width = img.naturalWidth || img.width
    canvas.height = img.naturalHeight || img.height
    const ctx = canvas.getContext('2d')
    if (!ctx) throw new CleanerError('Your browser could not create a canvas to re-encode this image.')
    ctx.drawImage(img, 0, 0)

    const quality = fileInfo.mimeType === 'image/png' ? undefined : 0.95
    const cleanBlob = await new Promise((resolve, reject) => {
      canvas.toBlob(
        (result) => (result ? resolve(result) : reject(new CleanerError('Failed to encode cleaned image.'))),
        fileInfo.mimeType,
        quality,
      )
    })
    canvas.width = 0
    canvas.height = 0
    const outBytes = new Uint8Array(await cleanBlob.arrayBuffer())
    return {
      bytes: outBytes,
      mimeType: fileInfo.mimeType,
      removedCount: findings.length,
    }
  } finally {
    URL.revokeObjectURL(objectUrl)
  }
}

function formatCodePoint(code) {
  return `U+${code.toString(16).toUpperCase().padStart(4, '0')}`
}

function countOccurrences(text, char) {
  let count = 0
  let idx = text.indexOf(char)
  while (idx !== -1) {
    count += 1
    idx = text.indexOf(char, idx + 1)
  }
  return count
}

export function scanTextString(text) {
  const findings = []
  const groups = [
    { list: ZERO_WIDTH_CHARS, category: 'zero-width', source: 'Zero-width character', action: 'remove' },
    { list: OTHER_INVISIBLE_CHARS, category: 'invisible', source: 'Invisible Unicode', action: 'remove' },
    { list: NBSP_CHARS, category: 'nbsp', source: 'Non-breaking space', action: 'normalize' },
  ]

  for (const group of groups) {
    for (const entry of group.list) {
      const ch = String.fromCodePoint(entry.code)
      const count = countOccurrences(text, ch)
      if (!count) continue
      findings.push({
        id: `txt:${entry.code.toString(16)}`,
        field: `${entry.label} (${formatCodePoint(entry.code)})`,
        source: group.source,
        value: `${count} occurrence${count === 1 ? '' : 's'} · ${group.action === 'normalize' ? 'replace with space' : 'remove'}`,
        risk: entry.risk,
        category: group.category,
        count,
        meta: { code: entry.code, action: group.action },
      })
    }
  }
  return findings
}

export function cleanTextString(text, findings, selectedIds) {
  const selected = new Set(selectedIds)
  let output = text
  let totalRemoved = 0

  for (const item of findings) {
    if (!selected.has(item.id)) continue
    const ch = String.fromCodePoint(item.meta.code)
    const count = countOccurrences(output, ch)
    totalRemoved += count
    output = output.split(ch).join(item.meta.action === 'normalize' ? ' ' : '')
  }

  return { text: output, totalRemoved }
}

function scanText(bytes, fileInfo) {
  const decoder = new TextDecoder('utf-8', { fatal: false })
  const text = decoder.decode(bytes)
  const findings = scanTextString(text)
  return {
    kind: 'text',
    ext: fileInfo.ext,
    mimeType: fileInfo.mimeType,
    findings,
    hasRevisionFindings: false,
    warnings: [],
    gpsInfo: null,
    sourceDetection: detectSource(findings),
  }
}

function cleanText(bytes, fileInfo, findings, selectedIds) {
  const text = new TextDecoder('utf-8', { fatal: false }).decode(bytes)
  const { text: cleaned, totalRemoved } = cleanTextString(text, findings, selectedIds)
  const outBytes = new TextEncoder().encode(cleaned)
  return {
    bytes: outBytes,
    mimeType: fileInfo.mimeType,
    removedCount: totalRemoved,
  }
}

export async function scanFileBytes(filename, rawBytes) {
  const fileInfo = classifyFile(filename)
  if (!fileInfo) {
    throw new CleanerError(
      'Unsupported file type. Upload a DOCX, PPTX, XLSX, PDF, JPG, PNG, WebP, TXT, or MD file.',
      'UNSUPPORTED_TYPE',
    )
  }
  const bytes = rawBytes instanceof Uint8Array ? rawBytes : new Uint8Array(rawBytes)
  if (!bytes.byteLength) {
    throw new CleanerError('This file is empty. Choose a non-empty file to scan.', 'EMPTY_FILE')
  }

  if (fileInfo.kind === 'office') return scanOffice(bytes, fileInfo)
  if (fileInfo.kind === 'pdf') return scanPdf(bytes, fileInfo)
  if (fileInfo.kind === 'image') return scanImage(bytes, fileInfo)
  return scanText(bytes, fileInfo)
}

export function isPdfLibDefaultTag(finding) {
  if (!finding || (finding.id !== 'pdf:Creator' && finding.id !== 'pdf:Producer')) return false
  return /pdf-lib/i.test(String(finding.value || ''))
}

export function verifyCleanResult(originalFindings, selectedIds, rescanFindings, fileKind) {
  const selectedSet = new Set(selectedIds)
  const rescanById = new Map(rescanFindings.map((item) => [item.id, item]))
  const rawRemainingSelected = rescanFindings.filter((item) => selectedSet.has(item.id))

  const pdfLibWarnings = []
  const remainingSelected = []

  for (const item of rawRemainingSelected) {
    if (fileKind === 'pdf' && isPdfLibDefaultTag(item)) {
      pdfLibWarnings.push(
        `${item.field} was re-inserted automatically by pdf-lib during save (${item.value}) and could not be blanked.`,
      )
      continue
    }
    remainingSelected.push(item)
  }

  const remainingSelectedIds = new Set(remainingSelected.map((item) => item.id))
  const pdfLibWarningIds = new Set(
    rawRemainingSelected.filter((item) => fileKind === 'pdf' && isPdfLibDefaultTag(item)).map((item) => item.id),
  )

  let removedCount = 0
  const diffRows = originalFindings.map((item) => {
    const wasSelected = selectedSet.has(item.id)
    if (!wasSelected) {
      return {
        id: item.id,
        field: item.field,
        source: item.source,
        risk: item.risk,
        beforeValue: item.value,
        afterValue: item.value,
        status: 'kept',
      }
    }
    if (remainingSelectedIds.has(item.id)) {
      return {
        id: item.id,
        field: item.field,
        source: item.source,
        risk: item.risk,
        beforeValue: item.value,
        afterValue: rescanById.get(item.id)?.value || item.value,
        status: 'remaining',
      }
    }
    if (pdfLibWarningIds.has(item.id)) {
      return {
        id: item.id,
        field: item.field,
        source: item.source,
        risk: item.risk,
        beforeValue: item.value,
        afterValue: rescanById.get(item.id)?.value || 'pdf-lib default',
        status: 'pdflib-default',
      }
    }
    removedCount += fileKind === 'text' ? (item.count || 1) : 1
    return {
      id: item.id,
      field: item.field,
      source: item.source,
      risk: item.risk,
      beforeValue: item.value,
      afterValue: item.meta?.action === 'normalize' ? 'Normalized to space' : 'Removed',
      status: 'removed',
    }
  })

  return {
    verifiedClean: remainingSelected.length === 0,
    removedCount,
    selectedCount: selectedSet.size,
    remainingCount: remainingSelected.length,
    remainingFields: remainingSelected,
    pdfLibWarnings,
    unselectedRemainingCount: rescanFindings.filter((item) => !selectedSet.has(item.id)).length,
    diffRows,
  }
}

export async function cleanFileBytes(filename, rawBytes, scanResult, selectedIds) {
  const fileInfo = classifyFile(filename)
  if (!fileInfo) {
    throw new CleanerError('Unsupported file type.', 'UNSUPPORTED_TYPE')
  }
  const bytes = rawBytes instanceof Uint8Array ? rawBytes : new Uint8Array(rawBytes)

  if (fileInfo.kind === 'office') return cleanOffice(bytes, fileInfo, scanResult.findings, selectedIds)
  if (fileInfo.kind === 'pdf') return cleanPdf(bytes, fileInfo, scanResult.findings, selectedIds)
  if (fileInfo.kind === 'image') return cleanImage(bytes, fileInfo, scanResult.findings, selectedIds)
  return cleanText(bytes, fileInfo, scanResult.findings, selectedIds)
}
