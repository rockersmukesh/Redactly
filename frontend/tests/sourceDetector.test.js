import assert from 'node:assert/strict'
import fs from 'node:fs'
import path from 'node:path'
import test from 'node:test'
import {
  SOURCE_FINGERPRINTS,
  detectSource,
  formatSourceSummary,
} from '../src/lib/sourceFingerprints.js'
import { cleanFileBytes, scanFileBytes } from '../src/lib/metadataCleaner.js'

const SAMPLES = path.resolve('../samples')

test('sourceFingerprints includes all required tools, libraries, websites, and devices', () => {
  const names = SOURCE_FINGERPRINTS.map((f) => f.name.toLowerCase()).join(' | ')
  for (const required of [
    'canva', 'ilovepdf', 'smallpdf', 'google docs', 'google slides', 'chromium',
    'microsoft word', 'microsoft powerpoint', 'microsoft excel', 'apple pages',
    'apple keynote', 'quartz pdfcontext', 'adobe acrobat', 'adobe express',
    'photoshop', 'lightroom', 'illustrator', 'libreoffice', 'latex', 'overleaf',
    'reportlab', 'weasyprint', 'wkhtmltopdf', 'itext', 'pptxgenjs',
    'python-pptx', 'python-docx', 'pdf-lib', 'pandoc', 'figma',
  ]) {
    assert.ok(names.includes(required), `Missing fingerprint for: ${required}`)
  }
})

test('detects Chromium Skia/PDF as ambiguous Possible sources', async () => {
  const bytes = new Uint8Array(fs.readFileSync(path.join(SAMPLES, 'sample-chromium.pdf')))
  const scan = await scanFileBytes('sample-chromium.pdf', bytes)
  assert.equal(scan.sourceDetection.ambiguous, true)
  assert.ok(scan.sourceDetection.others.length >= 2)
  assert.match(scan.sourceDetection.label, /^Possible sources:/i)
  assert.ok(scan.sourceDetection.evidence.some((e) => /Skia\/PDF/i.test(e.value)))
})

test('detects PptxGenJS PPTX and clears source after cleaning', async () => {
  const bytes = new Uint8Array(fs.readFileSync(path.join(SAMPLES, 'sample-pptxgenjs.pptx')))
  const scan = await scanFileBytes('sample-pptxgenjs.pptx', bytes)
  assert.equal(scan.sourceDetection.primary.name, 'PptxGenJS')
  assert.equal(scan.sourceDetection.primary.type, 'library')
  assert.equal(scan.sourceDetection.primary.confidence, 'High')

  const cleaned = await cleanFileBytes(
    'sample-pptxgenjs.pptx',
    bytes,
    scan,
    scan.findings.map((f) => f.id),
  )
  const rescan = await scanFileBytes('sample-pptxgenjs-cleaned.pptx', cleaned.bytes)
  assert.equal(rescan.sourceDetection.primary, null)
  assert.equal(rescan.sourceDetection.label, 'Unknown - metadata may already be removed')
  assert.equal(formatSourceSummary(rescan.sourceDetection), 'Unknown')
})

test('detects Canva PDF and shows Before: Canva (High) -> After: Unknown', async () => {
  const bytes = new Uint8Array(fs.readFileSync(path.join(SAMPLES, 'sample-canva.pdf')))
  const scan = await scanFileBytes('sample-canva.pdf', bytes)
  assert.equal(scan.sourceDetection.primary.name, 'Canva')
  assert.equal(scan.sourceDetection.primary.type, 'website')
  assert.equal(scan.sourceDetection.primary.confidence, 'High')
  assert.equal(formatSourceSummary(scan.sourceDetection), 'Canva (High)')

  const cleaned = await cleanFileBytes(
    'sample-canva.pdf',
    bytes,
    scan,
    scan.findings.map((f) => f.id),
  )
  const rescan = await scanFileBytes('sample-canva-cleaned.pdf', cleaned.bytes)
  assert.equal(rescan.sourceDetection.primary, null)
  assert.equal(formatSourceSummary(rescan.sourceDetection), 'Unknown')
})

test('detects phone camera make and model from EXIF JPEG', async () => {
  const bytes = new Uint8Array(fs.readFileSync(path.join(SAMPLES, 'sample-location.jpg')))
  const scan = await scanFileBytes('sample-location.jpg', bytes)
  assert.equal(scan.sourceDetection.primary.name, 'Apple iPhone 15 Pro')
  assert.equal(scan.sourceDetection.primary.type, 'device')
  assert.equal(scan.sourceDetection.primary.confidence, 'High')
  assert.ok(scan.sourceDetection.evidence.some((e) => e.field === 'Make'))
})

test('detects AI-generated image via DigitalSourceType and C2PA softwareAgent', async () => {
  const bytes = new Uint8Array(fs.readFileSync(path.join(SAMPLES, 'sample-ai-generated.jpg')))
  const scan = await scanFileBytes('sample-ai-generated.jpg', bytes)
  assert.equal(scan.sourceDetection.primary.type, 'AI tool')
  assert.match(scan.sourceDetection.primary.name, /Adobe Firefly/i)
  assert.ok(scan.sourceDetection.evidence.some((e) => /DigitalSourceType/i.test(e.field)))
  assert.ok(scan.sourceDetection.evidence.some((e) => /C2PA/i.test(e.field)))
})

test('does not claim a plain image or cleaned file is AI-generated', async () => {
  const phoneBytes = new Uint8Array(fs.readFileSync(path.join(SAMPLES, 'sample-location.jpg')))
  const phoneScan = await scanFileBytes('sample-location.jpg', phoneBytes)
  assert.notEqual(phoneScan.sourceDetection.primary.type, 'AI tool')

  const empty = detectSource([])
  assert.equal(empty.primary, null)
  assert.equal(empty.label, 'Unknown - metadata may already be removed')
})

test('recognizes additional common document generators accurately', () => {
  const cases = [
    ['Creator', 'ReportLab PDF Library', 'ReportLab'],
    ['Producer', 'WeasyPrint 62.3', 'WeasyPrint'],
    ['Producer', 'wkhtmltopdf 0.12.6', 'wkhtmltopdf'],
    ['Producer', 'iText 7.2.5', 'iText'],
    ['Producer', 'pdfTeX-1.40.25', 'LaTeX / pdfTeX'],
    ['Producer', 'macOS Version 15.1 Quartz PDFContext', 'macOS Quartz PDFContext'],
    ['Creator', 'Smallpdf', 'Smallpdf'],
    ['Producer', 'iLovePDF', 'iLovePDF'],
    ['Application', 'LibreOffice/24.2', 'LibreOffice'],
    ['Application', 'python-docx', 'python-docx'],
    ['Application', 'python-pptx', 'python-pptx'],
    ['Creator', 'Pandoc', 'Pandoc'],
    ['Producer', 'pdf-lib (https://github.com/Hopding/pdf-lib)', 'pdf-lib'],
  ]
  for (const [field, value, expected] of cases) {
    const result = detectSource([{ field, value, source: 'test' }])
    assert.equal(result.primary?.name, expected, `Expected ${expected} for ${field}=${value}, got ${result.primary?.name}`)
  }
})
