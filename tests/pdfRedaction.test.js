import assert from 'node:assert/strict'
import test from 'node:test'
import { drawPdfRedactions, getPageRedactionSegments } from '../src/pdfGeometry.js'

test('maps selected matches to the text items and offsets they overlap', () => {
  const pageLayout = {
    start: 12,
    text: 'name @example.com',
    items: [
      { start: 0, end: 4, charStart: 0, sourceLength: 4, text: 'name' },
      { start: 5, end: 17, charStart: 0, sourceLength: 12, text: '@example.com' },
    ],
  }
  const matches = [
    { id: 'selected', start: 14, end: 27 },
    { id: 'unselected', start: 12, end: 16 },
  ]

  assert.deepEqual(
    getPageRedactionSegments(pageLayout, matches, ['selected']).map((segment) => ({
      matchId: segment.matchId,
      from: segment.from,
      to: segment.to,
    })),
    [
      { matchId: 'selected', from: 2, to: 4 },
      { matchId: 'selected', from: 0, to: 10 },
    ],
  )
})

test('draws black boxes for mapped text fragments and reports covered matches', () => {
  const rectangles = []
  const context = {
    save() {},
    restore() {},
    translate() {},
    rotate() {},
    fillRect(...rectangle) { rectangles.push(rectangle) },
  }
  const pdfjs = { Util: { transform: (_viewportTransform, itemTransform) => itemTransform } }
  const viewport = { transform: [1, 0, 0, 1, 0, 0], scale: 2 }
  const item = {
    transform: [10, 0, 0, 10, 100, 200],
    width: 50,
    sourceLength: 10,
    fontName: 'font',
  }

  const redacted = drawPdfRedactions(context, pdfjs, viewport, {
    font: { ascent: 0.8, descent: -0.2 },
  }, [{ item, matchId: 'match-1', from: 2, to: 4 }])

  assert.equal(redacted.has('match-1'), true)
  assert.equal(rectangles.length, 1)
  assert.deepEqual(rectangles[0], [18.5, -9.5, 23, 13])
})

test('uses glyph widths to position partial text-item redactions', () => {
  const rectangles = []
  const context = {
    font: '',
    save() {},
    restore() {},
    translate() {},
    rotate() {},
    fillRect(...rectangle) { rectangles.push(rectangle) },
    measureText(text) {
      return { width: [...text].reduce((width, character) => width + (character === 'i' ? 1 : 10), 0) }
    },
  }
  const pdfjs = { Util: { transform: (_viewportTransform, itemTransform) => itemTransform } }
  const item = {
    transform: [10, 0, 0, 10, 100, 200],
    width: 110,
    sourceLength: 2,
    sourceText: 'iW',
    text: 'iW',
    fontName: 'font',
  }

  drawPdfRedactions(context, pdfjs, { transform: [1, 0, 0, 1, 0, 0], scale: 1 }, {
    font: { ascent: 0.8, descent: -0.2, fontFamily: 'sans-serif' },
  }, [{ item, matchId: 'match-1', from: 1, to: 2 }])

  assert.deepEqual(rectangles[0], [8.5, -9.5, 103, 13])
})

test('does not map matches when a page has no document text offset', () => {
  assert.deepEqual(
    getPageRedactionSegments({ start: null, items: [] }, [{ id: 'match-1' }], ['match-1']),
    [],
  )
})
