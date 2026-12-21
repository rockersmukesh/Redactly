import assert from 'node:assert/strict'
import fs from 'node:fs'
import path from 'node:path'
import test from 'node:test'
import {
  cleanFileBytes,
  cleanTextString,
  makeCleanedFilename,
  scanFileBytes,
  scanTextString,
  verifyCleanResult,
} from '../src/lib/metadataCleaner.js'

const SAMPLES = path.resolve('../samples')

test('makeCleanedFilename appends -cleaned before extension', () => {
  assert.equal(makeCleanedFilename('report.docx'), 'report-cleaned.docx')
  assert.equal(makeCleanedFilename('my.vacation.photo.JPG'), 'my.vacation.photo-cleaned.JPG')
  assert.equal(makeCleanedFilename('README'), 'README-cleaned')
})

test('detects and removes zero-width chars, bidi overrides, and normalizes NBSP', () => {
  const input = '\uFEFFHello\u200Bworld\u200C!\u200D\u2060 Test\u00A0space\u202Fhere\u202E.'
  const findings = scanTextString(input)
  assert.ok(findings.length >= 6)

  const bom = findings.find((f) => f.id === 'txt:feff')
  const zwsp = findings.find((f) => f.id === 'txt:200b')
  const rlo = findings.find((f) => f.id === 'txt:202e')
  const nbsp = findings.find((f) => f.id === 'txt:a0')
  assert.equal(bom.risk, 'medium')
  assert.equal(zwsp.risk, 'medium')
  assert.equal(rlo.risk, 'high')
  assert.equal(nbsp.risk, 'low')

  const { text: cleaned, totalRemoved } = cleanTextString(
    input,
    findings,
    findings.map((f) => f.id),
  )
  assert.equal(cleaned, 'Helloworld! Test space here.')
  assert.equal(totalRemoved, 8)
  assert.equal(scanTextString(cleaned).length, 0)
})

test('scans and cleans sample-report.docx including revisions, comments, and custom props', async () => {
  const bytes = new Uint8Array(fs.readFileSync(path.join(SAMPLES, 'sample-report.docx')))
  const scan = await scanFileBytes('sample-report.docx', bytes)

  assert.equal(scan.kind, 'office')
  assert.equal(scan.hasRevisionFindings, true)
  const fields = scan.findings.map((f) => f.field)
  assert.ok(fields.includes('Author'))
  assert.ok(fields.includes('Last modified by'))
  assert.ok(fields.includes('Company'))
  assert.ok(fields.includes('Manager'))
  assert.ok(fields.includes('Application'))
  assert.ok(fields.includes('Template'))
  assert.ok(fields.includes('Comments & reviewer identities'))
  assert.ok(fields.includes('Tracked changes (insertions/deletions)'))
  assert.ok(fields.includes('Revision session IDs (RSIDs)'))
  assert.ok(fields.some((f) => f.startsWith('Custom: InternalProjectCode')))

  const authorFinding = scan.findings.find((f) => f.field === 'Author')
  assert.equal(authorFinding.risk, 'high')

  const cleaned = await cleanFileBytes(
    'sample-report.docx',
    bytes,
    scan,
    scan.findings.map((f) => f.id),
  )
  const rescan = await scanFileBytes('sample-report-cleaned.docx', cleaned.bytes)
  assert.equal(rescan.findings.length, 0)
})

test('scans and cleans sample-metadata.pdf including Info dict and XMP stream', async () => {
  const bytes = new Uint8Array(fs.readFileSync(path.join(SAMPLES, 'sample-metadata.pdf')))
  const scan = await scanFileBytes('sample-metadata.pdf', bytes)

  assert.equal(scan.kind, 'pdf')
  const fields = scan.findings.map((f) => f.field)
  assert.ok(fields.includes('Title'))
  assert.ok(fields.includes('Author'))
  assert.ok(fields.includes('Subject'))
  assert.ok(fields.includes('Keywords'))
  assert.ok(fields.includes('Creator (software)'))
  assert.ok(fields.includes('Producer (software)'))
  assert.ok(fields.includes('Creation date'))
  assert.ok(fields.includes('Modification date'))
  assert.ok(fields.includes('XMP metadata stream'))

  const cleaned = await cleanFileBytes(
    'sample-metadata.pdf',
    bytes,
    scan,
    scan.findings.map((f) => f.id),
  )
  const rescan = await scanFileBytes('sample-metadata-cleaned.pdf', cleaned.bytes)
  assert.equal(rescan.findings.length, 0)

  const report = verifyCleanResult(
    scan.findings,
    scan.findings.map((f) => f.id),
    rescan.findings,
    'pdf',
  )
  assert.equal(report.verifiedClean, true)
  assert.equal(report.removedCount, scan.findings.length)
  assert.equal(report.remainingCount, 0)
  assert.ok(report.diffRows.every((row) => row.status === 'removed' && row.afterValue === 'Removed'))
})

test('partial PDF cleaning only blanks ticked fields and leaves unticked fields intact', async () => {
  const bytes = new Uint8Array(fs.readFileSync(path.join(SAMPLES, 'sample-metadata.pdf')))
  const scan = await scanFileBytes('sample-metadata.pdf', bytes)

  const ticked = ['pdf:Author', 'pdf:Creator', 'pdf:Producer', 'pdf:CreationDate', 'pdf:ModDate', 'pdf:xmp']
  const cleaned = await cleanFileBytes('sample-metadata.pdf', bytes, scan, ticked)
  const rescan = await scanFileBytes('sample-metadata-cleaned.pdf', cleaned.bytes)

  const report = verifyCleanResult(scan.findings, ticked, rescan.findings, 'pdf')
  assert.equal(report.verifiedClean, true)
  assert.equal(report.remainingCount, 0)
  assert.equal(report.removedCount, ticked.length)

  const remainingFields = rescan.findings.map((f) => f.id)
  assert.ok(remainingFields.includes('pdf:Title'))
  assert.ok(remainingFields.includes('pdf:Subject'))
  assert.ok(remainingFields.includes('pdf:Keywords'))
  assert.ok(!remainingFields.includes('pdf:Author'))
  assert.ok(!remainingFields.includes('pdf:Creator'))
  assert.ok(!remainingFields.includes('pdf:Producer'))
  assert.ok(!remainingFields.includes('pdf:xmp'))

  const titleRow = report.diffRows.find((r) => r.id === 'pdf:Title')
  assert.equal(titleRow.status, 'kept')
})

test('verifyCleanResult flags remaining selected fields and explains pdf-lib defaults', () => {
  const original = [
    { id: 'pdf:Author', field: 'Author', source: 'PDF Info', value: 'Alice', risk: 'high' },
    { id: 'pdf:Producer', field: 'Producer (software)', source: 'PDF Info', value: 'Adobe', risk: 'medium' },
  ]
  const rescanWithAuthor = [
    { id: 'pdf:Author', field: 'Author', source: 'PDF Info', value: 'Alice', risk: 'high' },
  ]
  const failReport = verifyCleanResult(original, ['pdf:Author', 'pdf:Producer'], rescanWithAuthor, 'pdf')
  assert.equal(failReport.verifiedClean, false)
  assert.equal(failReport.remainingCount, 1)
  assert.equal(failReport.remainingFields[0].field, 'Author')
  assert.equal(failReport.diffRows.find((r) => r.id === 'pdf:Author').status, 'remaining')

  const rescanWithPdfLib = [
    { id: 'pdf:Producer', field: 'Producer (software)', source: 'PDF Info', value: 'pdf-lib (https://github.com/Hopding/pdf-lib)', risk: 'medium' },
  ]
  const pdfLibReport = verifyCleanResult(original, ['pdf:Author', 'pdf:Producer'], rescanWithPdfLib, 'pdf')
  assert.equal(pdfLibReport.verifiedClean, true)
  assert.equal(pdfLibReport.pdfLibWarnings.length, 1)
  assert.match(pdfLibReport.pdfLibWarnings[0], /pdf-lib/)
})

test('scans sample-location.jpg and extracts GPS coordinates and EXIF tags', async () => {
  const bytes = new Uint8Array(fs.readFileSync(path.join(SAMPLES, 'sample-location.jpg')))
  const scan = await scanFileBytes('sample-location.jpg', bytes)

  assert.equal(scan.kind, 'image')
  assert.ok(scan.gpsInfo, 'GPS info should be detected')
  assert.ok(Math.abs(scan.gpsInfo.latitude - 37.77492) < 0.01)
  assert.ok(Math.abs(scan.gpsInfo.longitude - -122.41942) < 0.01)
  assert.ok(scan.warnings.some((w) => w.includes('C2PA')))

  const gpsRow = scan.findings.find((f) => f.category === 'gps')
  assert.equal(gpsRow.risk, 'high')
  const artistRow = scan.findings.find((f) => f.field === 'Artist')
  assert.equal(artistRow?.value, 'Jane Doe')
})

test('scans and cleans sample-hidden-unicode.md', async () => {
  const bytes = new Uint8Array(fs.readFileSync(path.join(SAMPLES, 'sample-hidden-unicode.md')))
  const scan = await scanFileBytes('sample-hidden-unicode.md', bytes)
  assert.ok(scan.findings.length >= 6)

  const cleaned = await cleanFileBytes(
    'sample-hidden-unicode.md',
    bytes,
    scan,
    scan.findings.map((f) => f.id),
  )
  assert.ok(cleaned.removedCount > 0)
  const rescan = await scanFileBytes('sample-hidden-unicode-cleaned.md', cleaned.bytes)
  assert.equal(rescan.findings.length, 0)
})

test('rejects unsupported file types and corrupted archives cleanly', async () => {
  await assert.rejects(
    () => scanFileBytes('archive.zip', new Uint8Array([1, 2, 3])),
    /Unsupported file type/,
  )
  await assert.rejects(
    () => scanFileBytes('broken.docx', new Uint8Array([1, 2, 3, 4])),
    /corrupted|not a valid/,
  )
  await assert.rejects(
    () => scanFileBytes('broken.pdf', new Uint8Array([1, 2, 3, 4])),
    /corrupted|could not be parsed/,
  )
})
