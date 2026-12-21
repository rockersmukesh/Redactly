# Redactly

Redactly is a local-first document redaction tool with a 100% client-side **Metadata & Hidden Data Cleaner**. It detects common sensitive patterns, highlights individual occurrences, lets you redact only the matches you select, and strips hidden metadata or invisible Unicode characters directly in your browser.

## Features

### Document Redaction
- Email, Indian mobile, common international phone, landline, PAN, and Aadhaar-like number detection.
- Case-insensitive custom keyword matching.
- Unique match IDs and exact character offsets; repeated values are treated as separate occurrences.
- Review table with per-item checkboxes and category selection.
- Selective redaction that preserves all unselected text and punctuation.
- Original/redacted preview, copy, plain-text download, and configurable replacement labels.
- `.txt` and selectable-text `.pdf` upload, browser-local processing summaries that persist across refreshes, responsive layout, and dark/light appearance.
- PDF.js page previews with navigation and zoom, side-by-side original/redacted pages, and permanent redacted PDF downloads.
- PDF text extraction and page rendering happen in the browser; PDF files themselves never reach the Flask analyzer.
- Flask analyzer bound to `127.0.0.1`; document text is held in memory and is not stored or logged by the application.

### Metadata & Hidden Data Cleaner (100% Client-Side)
- **Zero uploads:** files are inspected, cleaned, and re-scanned purely in browser memory using lazy-loaded libraries (`jszip`, `pdf-lib`, and `exifr`).
- **Office documents (`.docx`, `.pptx`, `.xlsx`):** clears author, lastModifiedBy, company, manager, application, template, title, subject, keywords, description, dates, and custom properties in `docProps/core.xml`, `docProps/app.xml`, and `docProps/custom.xml`, plus optional removal of comments, tracked changes, and revision IDs (RSIDs).
- **PDFs (`.pdf`):** clears Info dictionary fields (Title, Author, Subject, Keywords, Creator, Producer, creation/modification dates) and removes the embedded XMP metadata stream. Detects password-protected PDFs with a friendly error message.
- **Images (`.jpg`, `.jpeg`, `.png`, `.webp`):** parses EXIF, GPS, XMP, IPTC, and ICC tags, flags GPS coordinates, warns about embedded Content Credentials (e.g., C2PA), displays a before/after preview, and re-encodes through HTML canvas to drop all embedded tags.
- **Plain text & Markdown (`.txt`, `.md`):** detects and removes zero-width characters (`U+200B`, `U+200C`, `U+200D`, `U+2060`, `U+FEFF`) and other invisible Unicode (including high-risk bidi overrides), and normalizes non-breaking spaces.
- **Post-clean verification:** re-scans every cleaned output and displays a green **Verified clean** summary before you share `<originalname>-cleaned.<ext>`.
- **Demo samples:** ready-to-test files are included in the [`samples/`](samples/) directory.

## Technology

- React and JavaScript with Vite
- Tailwind CSS and custom responsive styles (`#0b1020` dark theme)
- Lucide React icons
- JSZip, pdf-lib, PDF.js, and exifr (lazy-loaded client-side)
- Python, Flask, and Python regular expressions

## Requirements

- Python 3.9 or newer
- Node.js 20 or newer and npm (required by the PDF.js version)

## Project Structure

```text
Redactly/
├── frontend/
│   ├── public/images/
│   ├── src/
│   │   ├── components/    # MetadataCleaner.jsx, PdfPagePreview.jsx
│   │   ├── lib/           # api, metadataCleaner, sourceFingerprints, pdf*, redaction, historyStorage
│   │   ├── App.jsx
│   │   ├── main.jsx
│   │   └── styles.css
│   ├── tests/             # Frontend Node unit tests
│   ├── index.html
│   ├── package.json
│   ├── postcss.config.js
│   ├── tailwind.config.js
│   ├── vercel.json
│   └── vite.config.js
├── backend/
│   ├── server/
│   │   ├── __init__.py
│   │   ├── app.py
│   │   └── db.py
│   ├── tests/             # Backend Python unittest suite
│   └── requirements.txt
├── samples/               # Demo files for Metadata Cleaner & Source Detector
├── .env.example
├── package.json           # Root convenience scripts forwarding to frontend/
├── render.yaml
└── README.md
```

## Installation

From the project directory, create and activate a Python virtual environment (recommended), then install backend dependencies:

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r backend\requirements.txt
```

Install frontend dependencies:

```powershell
npm --prefix frontend install
```

## Run the application

Open two terminals in the project directory.

Terminal 1 — backend server (`backend/`):

```powershell
cd backend
python -m server.app
```

Terminal 2 — frontend dev server (`frontend/`):

```powershell
npm run dev
```

*(or `cd frontend; npm run dev`)*

Open the local URL printed by Vite (normally `http://localhost:5173`). Vite proxies `/api` requests to Flask on `127.0.0.1:5000`. The Flask API can be checked at `http://127.0.0.1:5000/api/health`.

To enable email/password **Register & Login** with **PostgreSQL**, create a database named `redactly` (for example via `createdb redactly` or pgAdmin), copy `.env.example` to `.env.local`, and set:

```text
DATABASE_URL=postgresql://postgres:YOUR_PASSWORD@127.0.0.1:5432/redactly
FLASK_SECRET_KEY=your-random-secret
```

Restart Flask after editing `.env.local`. Redactly automatically creates the `users` table on startup and checks connectivity at `http://127.0.0.1:5000/api/health` (`"database": "connected"`).

To enable Google account sign-in, create a Google OAuth 2.0 Web Client ID and add the Vite origin (`http://localhost:5173`) to its authorized JavaScript origins. If you also run Vite with `127.0.0.1`, add `http://127.0.0.1:5173` as a separate authorized origin. Set both `VITE_GOOGLE_CLIENT_ID` and `GOOGLE_CLIENT_ID` in `.env.local`, along with a random `FLASK_SECRET_KEY`. Restart both services after changing the environment file. Google credentials are verified by Flask before a signed, HttpOnly session cookie is issued. The OAuth client secret is not needed for this sign-in flow and must never be placed in frontend configuration.

To create a production frontend bundle, run `npm run build`. Serve the generated `dist` directory with a static web server and run the local Flask service alongside it; configure that server to proxy `/api` to `127.0.0.1:5000`.

## Demo Samples

Try the Metadata & Hidden Data Cleaner with the sample files in `samples/`:

- `samples/sample-report.docx` — Office document with author, lastModifiedBy, company, manager, custom properties, comments, tracked changes, and revision IDs.
- `samples/sample-location.jpg` — JPEG image with EXIF camera details, artist, and embedded GPS coordinates.
- `samples/sample-metadata.pdf` — PDF with Info dictionary fields and an embedded XMP metadata stream.
- `samples/sample-hidden-unicode.md` — Markdown file with zero-width characters, BOM, bidi override marker, and non-breaking spaces.

## Example

Input:

```text
Hello, my name is Ahmed.
My email is ahmed@gmail.com.
My phone number is +91 9876543210.
```

With the email and phone selected, output:

```text
Hello, my name is Ahmed.
My email is [REDACTED].
My phone number is [REDACTED].
```

The original name and all other unselected content remain unchanged. Identical values at different character positions are separate selectable matches.

## Privacy and limitations

PDF text extraction and page rendering are done in the browser with PDF.js; the PDF file itself is not sent to Flask. Only extracted text for the redaction workflow is sent to the local Flask process on the same machine for detection. The Metadata & Hidden Data Cleaner runs 100% client-side and never sends files to Flask or any external server. Redacted PDF downloads are rebuilt from rendered page images with the selected areas painted black; this permanently covers the source content but means the output PDF is not text-searchable. Image-only PDFs are not OCR processed. For images, canvas re-encoding drops EXIF, GPS, XMP, IPTC, ICC tags, and embedded content credentials (such as C2PA).

Processing and metadata-cleaning history contain generated labels, timestamps, and aggregate counts only, saved in browser local storage and scoped to the local session or signed-in account. The browser does not save document text, detected values, file bytes, or original metadata values. Clearing browser site data removes this history. Do not expose the Flask service to a public network.

Detection is pattern-based and cannot identify every form of sensitive information. Phone number patterns are intentionally conservative and may miss uncommon formats. Aadhaar-like detection identifies a 12-digit number pattern only; it does not validate the number. Redaction is not a guarantee of anonymization, and users should inspect output and metadata before sharing.

> Redactly helps identify common sensitive information patterns but does not guarantee complete anonymization or legal compliance. Always review the redacted document before sharing.

## Tests

Run frontend tests, backend detection tests, and a production build with:

```powershell
npm test
python -m unittest discover -s backend/tests -t backend -v
npm run build
```
