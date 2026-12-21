/**
 * 100% client-side source fingerprint database and matcher.
 * Matches only against metadata already extracted from the file — no network calls.
 */

export const SOURCE_FINGERPRINTS = [
  // Websites & Online Design / Document Platforms
  {
    name: 'Canva',
    website: 'https://www.canva.com',
    type: 'website',
    fields: ['Creator', 'Producer', 'Application', 'Author', 'XMP', 'Keywords', 'Subject'],
    pattern: /\bcanva\b/i,
    confidence: 'High',
  },
  {
    name: 'iLovePDF',
    website: 'https://www.ilovepdf.com',
    type: 'website',
    fields: ['Creator', 'Producer', 'XMP', 'Application'],
    pattern: /\bilovepdf\b/i,
    confidence: 'High',
  },
  {
    name: 'Smallpdf',
    website: 'https://smallpdf.com',
    type: 'website',
    fields: ['Creator', 'Producer', 'XMP', 'Application'],
    pattern: /\bsmallpdf\b/i,
    confidence: 'High',
  },
  {
    name: 'Google Docs',
    website: 'https://docs.google.com',
    type: 'website',
    fields: ['Creator', 'Producer', 'Application', 'Template', 'XMP'],
    pattern: /\bgoogle\s+docs\b/i,
    confidence: 'High',
  },
  {
    name: 'Google Slides',
    website: 'https://slides.google.com',
    type: 'website',
    fields: ['Creator', 'Producer', 'Application', 'Template', 'XMP'],
    pattern: /\bgoogle\s+slides\b/i,
    confidence: 'High',
  },
  {
    name: 'Google Sheets',
    website: 'https://sheets.google.com',
    type: 'website',
    fields: ['Creator', 'Producer', 'Application', 'XMP'],
    pattern: /\bgoogle\s+sheets\b/i,
    confidence: 'High',
  },
  {
    name: 'Overleaf / LaTeX',
    website: 'https://www.overleaf.com',
    type: 'website',
    fields: ['Creator', 'Producer', 'XMP'],
    pattern: /\boverleaf\b/i,
    confidence: 'High',
  },
  {
    name: 'Adobe Express',
    website: 'https://express.adobe.com',
    type: 'website',
    fields: ['Creator', 'Producer', 'Application', 'Software', 'XMP'],
    pattern: /\badobe\s+(?:express|spark)\b/i,
    confidence: 'High',
  },
  {
    name: 'Figma',
    website: 'https://www.figma.com',
    type: 'website',
    fields: ['Creator', 'Producer', 'Application', 'Software', 'XMP'],
    pattern: /\bfigma\b/i,
    confidence: 'High',
  },

  // Desktop Applications
  {
    name: 'Microsoft Word',
    website: 'https://www.microsoft.com/microsoft-365/word',
    type: 'desktop app',
    fields: ['Application', 'Creator', 'Producer', 'Template', 'XMP'],
    pattern: /\bmicrosoft(?:\s+office)?\s+word\b|\bword\.dot[xm]?\b/i,
    confidence: 'High',
  },
  {
    name: 'Microsoft PowerPoint',
    website: 'https://www.microsoft.com/microsoft-365/powerpoint',
    type: 'desktop app',
    fields: ['Application', 'Creator', 'Producer', 'Template', 'XMP'],
    pattern: /\bmicrosoft(?:\s+office)?\s+powerpoint\b/i,
    confidence: 'High',
  },
  {
    name: 'Microsoft Excel',
    website: 'https://www.microsoft.com/microsoft-365/excel',
    type: 'desktop app',
    fields: ['Application', 'Creator', 'Producer', 'XMP'],
    pattern: /\bmicrosoft(?:\s+office)?\s+excel\b/i,
    confidence: 'High',
  },
  {
    name: 'Apple Pages',
    website: 'https://www.apple.com/pages/',
    type: 'desktop app',
    fields: ['Application', 'Creator', 'Producer', 'XMP'],
    pattern: /\bapple\s+pages\b|^pages(?:\s+\d|$)/i,
    confidence: 'High',
  },
  {
    name: 'Apple Keynote',
    website: 'https://www.apple.com/keynote/',
    type: 'desktop app',
    fields: ['Application', 'Creator', 'Producer', 'XMP'],
    pattern: /\bapple\s+keynote\b|^keynote(?:\s+\d|$)/i,
    confidence: 'High',
  },
  {
    name: 'macOS Quartz PDFContext',
    website: 'https://www.apple.com/macos/',
    type: 'desktop app',
    fields: ['Producer', 'Creator', 'XMP'],
    pattern: /\bquartz\s+pdfcontext\b/i,
    confidence: 'High',
  },
  {
    name: 'Adobe Acrobat',
    website: 'https://www.adobe.com/acrobat.html',
    type: 'desktop app',
    fields: ['Creator', 'Producer', 'Application', 'Software', 'XMP'],
    pattern: /\badobe\s+acrobat\b|\bacrobat\s+distiller\b|\bpdfmaker\b/i,
    confidence: 'High',
  },
  {
    name: 'Adobe Photoshop',
    website: 'https://www.adobe.com/products/photoshop.html',
    type: 'desktop app',
    fields: ['Software', 'Creator', 'Producer', 'Application', 'XMP'],
    pattern: /\badobe\s+photoshop\b/i,
    confidence: 'High',
  },
  {
    name: 'Adobe Lightroom',
    website: 'https://lightroom.adobe.com',
    type: 'desktop app',
    fields: ['Software', 'Creator', 'Producer', 'Application', 'XMP'],
    pattern: /\badobe\s+(?:photoshop\s+)?lightroom\b/i,
    confidence: 'High',
  },
  {
    name: 'Adobe Illustrator',
    website: 'https://www.adobe.com/products/illustrator.html',
    type: 'desktop app',
    fields: ['Creator', 'Producer', 'Software', 'Application', 'XMP'],
    pattern: /\badobe\s+illustrator\b/i,
    confidence: 'High',
  },
  {
    name: 'Adobe InDesign',
    website: 'https://www.adobe.com/products/indesign.html',
    type: 'desktop app',
    fields: ['Creator', 'Producer', 'Software', 'Application', 'XMP'],
    pattern: /\badobe\s+indesign\b/i,
    confidence: 'High',
  },
  {
    name: 'LibreOffice',
    website: 'https://www.libreoffice.org',
    type: 'desktop app',
    fields: ['Application', 'Creator', 'Producer', 'XMP'],
    pattern: /\blibreoffice\b|\bopenoffice\b/i,
    confidence: 'High',
  },
  {
    name: 'Adobe PDF Library',
    website: 'https://www.adobe.com',
    type: 'library',
    fields: ['Producer', 'Creator', 'XMP'],
    pattern: /\badobe\s+pdf\s+library\b/i,
    confidence: 'Medium',
  },

  // Shared browser/PDF engine (ambiguous — multiple possible sources)
  {
    name: 'Chrome / Chromium "Save as PDF"',
    website: 'https://www.chromium.org',
    type: 'desktop app',
    fields: ['Creator', 'Producer', 'XMP'],
    pattern: /\bskia\/pdf\b|\bchromium\b|\bgoogle\s+chrome\b/i,
    confidence: 'Medium',
    ambiguousGroup: 'skia-pdf',
  },
  {
    name: 'Google Docs / Slides (via Skia/PDF)',
    website: 'https://docs.google.com',
    type: 'website',
    fields: ['Creator', 'Producer', 'XMP'],
    pattern: /\bskia\/pdf\b/i,
    confidence: 'Low',
    ambiguousGroup: 'skia-pdf',
  },
  {
    name: 'Figma / web export (via Skia/PDF)',
    website: 'https://www.figma.com',
    type: 'website',
    fields: ['Creator', 'Producer', 'XMP'],
    pattern: /\bskia\/pdf\b/i,
    confidence: 'Low',
    ambiguousGroup: 'skia-pdf',
  },

  // Programming / Document Libraries
  {
    name: 'LaTeX / pdfTeX',
    website: 'https://www.latex-project.org',
    type: 'library',
    fields: ['Creator', 'Producer', 'XMP'],
    pattern: /\bpdftex\b|\bxetex\b|\bluatex\b|\blatex\b|\bmiktex\b|\btexlive\b/i,
    confidence: 'High',
  },
  {
    name: 'ReportLab',
    website: 'https://www.reportlab.com',
    type: 'library',
    fields: ['Creator', 'Producer', 'XMP'],
    pattern: /\breportlab\b/i,
    confidence: 'High',
  },
  {
    name: 'WeasyPrint',
    website: 'https://weasyprint.org',
    type: 'library',
    fields: ['Creator', 'Producer', 'XMP'],
    pattern: /\bweasyprint\b/i,
    confidence: 'High',
  },
  {
    name: 'wkhtmltopdf',
    website: 'https://wkhtmltopdf.org',
    type: 'library',
    fields: ['Creator', 'Producer', 'XMP'],
    pattern: /\bwkhtmltopdf\b/i,
    confidence: 'High',
  },
  {
    name: 'iText',
    website: 'https://itextpdf.com',
    type: 'library',
    fields: ['Creator', 'Producer', 'XMP'],
    pattern: /\bitext(?:sharp|\s+\d|\b)/i,
    confidence: 'High',
  },
  {
    name: 'PptxGenJS',
    website: 'https://gitbrent.github.io/PptxGenJS/',
    type: 'library',
    fields: ['Application', 'Creator', 'Producer', 'Company', 'Author'],
    pattern: /\bpptxgenjs\b/i,
    confidence: 'High',
  },
  {
    name: 'python-pptx',
    website: 'https://python-pptx.readthedocs.io',
    type: 'library',
    fields: ['Application', 'Creator', 'Producer', 'Author'],
    pattern: /\bpython-pptx\b/i,
    confidence: 'High',
  },
  {
    name: 'python-docx',
    website: 'https://python-docx.readthedocs.io',
    type: 'library',
    fields: ['Application', 'Creator', 'Producer', 'Author'],
    pattern: /\bpython-docx\b/i,
    confidence: 'High',
  },
  {
    name: 'pdf-lib',
    website: 'https://pdf-lib.js.org',
    type: 'library',
    fields: ['Creator', 'Producer', 'XMP'],
    pattern: /\bpdf-lib\b/i,
    confidence: 'High',
  },
  {
    name: 'Pandoc',
    website: 'https://pandoc.org',
    type: 'library',
    fields: ['Creator', 'Producer', 'Application', 'XMP'],
    pattern: /\bpandoc\b/i,
    confidence: 'High',
  },
  {
    name: 'Headless Chrome / Puppeteer / Playwright',
    website: null,
    type: 'library',
    fields: ['Creator', 'Producer', 'XMP'],
    pattern: /\bheadlesschrome\b|\bpuppeteer\b|\bplaywright\b/i,
    confidence: 'High',
  },

  // Generic AI metadata markers (only fires when metadata explicitly declares it)
  {
    name: 'Made by a generative AI tool',
    website: null,
    type: 'AI tool',
    fields: ['DigitalSourceType'],
    pattern: /trainedAlgorithmicMedia/i,
    confidence: 'High',
  },

  // Camera / phone makers (secondary fallback when specific Make+Model pair isn't built)
  {
    name: 'Apple iPhone / Camera',
    website: 'https://www.apple.com/iphone/',
    type: 'device',
    fields: ['Make', 'Model'],
    pattern: /\bapple\b|\biphone\b|\bipad\b/i,
    confidence: 'High',
  },
  {
    name: 'Samsung Camera / Phone',
    website: 'https://www.samsung.com',
    type: 'device',
    fields: ['Make', 'Model'],
    pattern: /\bsamsung\b|\bgalaxy\b|\bsm-[a-z]\d{3}/i,
    confidence: 'High',
  },
  {
    name: 'Google Pixel',
    website: 'https://store.google.com/category/phones',
    type: 'device',
    fields: ['Make', 'Model'],
    pattern: /\bpixel\s*\d|\bgoogle\b/i,
    confidence: 'High',
  },
  {
    name: 'Canon Camera',
    website: 'https://www.canon.com',
    type: 'device',
    fields: ['Make', 'Model'],
    pattern: /\bcanon\b|\beos\b/i,
    confidence: 'High',
  },
  {
    name: 'Nikon Camera',
    website: 'https://www.nikon.com',
    type: 'device',
    fields: ['Make', 'Model'],
    pattern: /\bnikon\b/i,
    confidence: 'High',
  },
  {
    name: 'Sony Camera',
    website: 'https://www.sony.com',
    type: 'device',
    fields: ['Make', 'Model'],
    pattern: /\bsony\b|\bilce-\b/i,
    confidence: 'High',
  },
  {
    name: 'Fujifilm Camera',
    website: 'https://fujifilm-x.com',
    type: 'device',
    fields: ['Make', 'Model'],
    pattern: /\bfujifilm\b/i,
    confidence: 'High',
  },
  {
    name: 'OnePlus / Xiaomi / Oppo / Vivo Phone',
    website: null,
    type: 'device',
    fields: ['Make', 'Model'],
    pattern: /\boneplus\b|\bxiaomi\b|\bredmi\b|\boppo\b|\bvivo\b|\brealme\b|\bmotorola\b/i,
    confidence: 'High',
  },
]

const CONFIDENCE_RANK = { High: 3, Medium: 2, Low: 1 }
const TYPE_PRIORITY = {
  'AI tool': 5,
  website: 4,
  'desktop app': 3,
  library: 2,
  device: 1,
}

function fieldMatchesTarget(findingField, allowedFields) {
  const lower = String(findingField || '').toLowerCase()
  return allowedFields.some((allowed) => lower.includes(allowed.toLowerCase()))
}

function buildDeviceMatch(findings) {
  const makeFinding = findings.find((f) => /^make$/i.test(f.field))
  const modelFinding = findings.find((f) => /^model$/i.test(f.field))
  if (!makeFinding && !modelFinding) return null

  const make = String(makeFinding?.value || '').trim()
  const model = String(modelFinding?.value || '').trim()
  let label = ''
  if (make && model) {
    label = model.toLowerCase().includes(make.toLowerCase()) ? model : `${make} ${model}`
  } else {
    label = model || make
  }
  if (!label) return null

  let website = null
  const combined = label.toLowerCase()
  if (combined.includes('iphone') || combined.includes('apple')) website = 'https://www.apple.com/iphone/'
  else if (combined.includes('pixel')) website = 'https://store.google.com/category/phones'
  else if (combined.includes('samsung') || combined.includes('galaxy')) website = 'https://www.samsung.com'
  else if (combined.includes('canon')) website = 'https://www.canon.com'
  else if (combined.includes('nikon')) website = 'https://www.nikon.com'
  else if (combined.includes('sony')) website = 'https://www.sony.com'
  else if (combined.includes('fujifilm')) website = 'https://fujifilm-x.com'

  const evidence = []
  if (makeFinding) evidence.push({ field: makeFinding.field, value: makeFinding.value, source: makeFinding.source })
  if (modelFinding) evidence.push({ field: modelFinding.field, value: modelFinding.value, source: modelFinding.source })

  return {
    name: label,
    website,
    type: 'device',
    confidence: 'High',
    ambiguousGroup: null,
    evidence,
    score: 36,
  }
}

export function detectSource(findings = [], context = {}) {
  const evidenceMap = new Map()
  const candidateMap = new Map()

  const addEvidence = (item) => {
    const key = `${item.field}::${item.value}`
    if (!evidenceMap.has(key)) evidenceMap.set(key, item)
  }

  const addCandidate = (candidate) => {
    const existing = candidateMap.get(candidate.name)
    if (!existing) {
      candidateMap.set(candidate.name, candidate)
      return
    }
    if (CONFIDENCE_RANK[candidate.confidence] > CONFIDENCE_RANK[existing.confidence]) {
      existing.confidence = candidate.confidence
      existing.score = Math.max(existing.score, candidate.score)
    }
    for (const ev of candidate.evidence) {
      if (!existing.evidence.some((e) => e.field === ev.field && e.value === ev.value)) {
        existing.evidence.push(ev)
      }
    }
  }

  // 1. Explicit C2PA Claim Generator / Software Agent (metadata-declared only)
  const c2pa = context.c2paInfo || null
  if (c2pa && (c2pa.claimGenerator || c2pa.softwareAgent)) {
    const label = c2pa.softwareAgent || c2pa.claimGenerator
    const isAiAgent = /\b(firefly|dall-e|dalle|midjourney|stable\s*diffusion|imagen|openai|chatgpt|flux|ideogram|leonardo\.ai|bing\s+image\s+creator|designer|generative|ai\b)/i.test(label)
    const ev = []
    if (c2pa.claimGenerator) {
      ev.push({ field: 'C2PA Claim Generator', value: c2pa.claimGenerator, source: 'C2PA / JUMBF' })
    }
    if (c2pa.softwareAgent && c2pa.softwareAgent !== c2pa.claimGenerator) {
      ev.push({ field: 'C2PA Software Agent', value: c2pa.softwareAgent, source: 'C2PA / JUMBF' })
    }
    if (c2pa.isTrainedAlgorithmicMedia) {
      ev.push({ field: 'DigitalSourceType', value: c2pa.digitalSourceType || 'trainedAlgorithmicMedia', source: 'XMP / IPTC / C2PA' })
    }
    ev.forEach(addEvidence)
    addCandidate({
      name: label,
      website: null,
      type: (isAiAgent || c2pa.isTrainedAlgorithmicMedia) ? 'AI tool' : 'desktop app',
      confidence: 'High',
      ambiguousGroup: null,
      evidence: ev,
      score: c2pa.isTrainedAlgorithmicMedia ? 110 : 95,
    })
  }

  // 2. Explicit XMP/IPTC DigitalSourceType = trainedAlgorithmicMedia
  if (context.aiDigitalSourceType) {
    const ev = [{
      field: 'DigitalSourceType',
      value: context.aiDigitalSourceType,
      source: 'XMP / IPTC',
    }]
    ev.forEach(addEvidence)
    addCandidate({
      name: 'Made by a generative AI tool',
      website: null,
      type: 'AI tool',
      confidence: 'High',
      ambiguousGroup: null,
      evidence: ev,
      score: 100,
    })
  }

  // 3. Exact device Make + Model pairing from EXIF
  const deviceMatch = buildDeviceMatch(findings)
  if (deviceMatch) {
    deviceMatch.evidence.forEach(addEvidence)
    addCandidate(deviceMatch)
  }

  // 4. Match every fingerprint against extracted metadata findings
  for (const finding of findings) {
    const val = String(finding?.value || '')
    if (!val) continue

    for (const fp of SOURCE_FINGERPRINTS) {
      // Skip generic phone maker fallback when exact Make+Model already matched
      if (deviceMatch && fp.type === 'device') continue
      if (!fieldMatchesTarget(finding.field, fp.fields)) continue
      if (!fp.pattern.test(val)) continue

      const ev = { field: finding.field, value: val, source: finding.source || 'Metadata' }
      addEvidence(ev)

      const baseScore =
        CONFIDENCE_RANK[fp.confidence] * 20 +
        (TYPE_PRIORITY[fp.type] || 1) * 3 +
        (fp.ambiguousGroup ? -10 : 10)

      addCandidate({
        name: fp.name,
        website: fp.website,
        type: fp.type,
        confidence: fp.confidence,
        ambiguousGroup: fp.ambiguousGroup || null,
        evidence: [ev],
        score: baseScore,
      })
    }
  }

  const allCandidates = [...candidateMap.values()].sort((a, b) => b.score - a.score)
  if (!allCandidates.length) {
    return {
      primary: null,
      others: [],
      evidence: [],
      ambiguous: false,
      label: 'Unknown - metadata may already be removed',
    }
  }

  const primary = allCandidates[0]
  const others = allCandidates.slice(1)

  // Ambiguous if the top match belongs to a shared engine group (e.g. Skia/PDF)
  // and no higher-specificity non-ambiguous source outranked it.
  const ambiguous = Boolean(
    primary.ambiguousGroup &&
    others.some((item) => item.ambiguousGroup === primary.ambiguousGroup),
  )

  return {
    primary: {
      name: primary.name,
      website: primary.website,
      type: primary.type,
      confidence: primary.confidence,
      evidence: primary.evidence,
    },
    others: others.map((item) => ({
      name: item.name,
      website: item.website,
      type: item.type,
      confidence: item.confidence,
    })),
    evidence: [...evidenceMap.values()],
    ambiguous,
    label: ambiguous
      ? `Possible sources: ${[primary, ...others.filter((o) => o.ambiguousGroup === primary.ambiguousGroup)].map((x) => x.name).join(', ')}`
      : `${primary.name} (${primary.confidence})`,
  }
}

export function formatSourceSummary(sourceDetection) {
  if (!sourceDetection?.primary) return 'Unknown'
  if (sourceDetection.ambiguous) {
    const names = [sourceDetection.primary, ...sourceDetection.others].slice(0, 3).map((x) => x.name)
    return `Possible: ${names.join(' / ')}`
  }
  return `${sourceDetection.primary.name} (${sourceDetection.primary.confidence})`
}
