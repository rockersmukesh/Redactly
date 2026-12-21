# Redactly

Redactly is a local-first document redaction tool with an additional authorized, passive website security assessment module. It detects common sensitive patterns, highlights individual occurrences, and lets you redact only the matches you select.

## Features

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
- Authorized website assessments for security headers, TLS, cookies, HTTPS redirects, homepage mixed-content references, and the standard public `robots.txt` and `sitemap.xml` endpoints.
- Browser-local scan history with JSON and PDF assessment reports. The scanner is disabled until exact authorized domains are configured.

## Technology

- React and JavaScript with Vite
- Tailwind CSS and custom responsive styles
- Lucide React icons
- Python, Flask, and Python regular expressions
- Python standard-library HTTP, TLS, DNS, and IP-address validation for the passive website scanner

## Requirements

- Python 3.9 or newer
- Node.js 20 or newer and npm (required by the PDF.js version)

## Installation

From the project directory, create and activate a Python virtual environment (recommended), then install backend dependencies:

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
```

Install frontend dependencies:

```powershell
npm install
```

## Run the application

Open two terminals in the project directory.

Terminal 1 — local analyzer:

```powershell
python -m server.app
```

Terminal 2 — React development server:

```powershell
npm run dev
```

Open the local URL printed by Vite (normally `http://localhost:5173`). Vite proxies `/api` requests to Flask on `127.0.0.1:5000`. The Flask API can be checked at `http://127.0.0.1:5000/api/health`.

To enable Google account sign-in, create a Google OAuth 2.0 Web Client ID and add the Vite origin (`http://localhost:5173`) to its authorized JavaScript origins. If you also run Vite with `127.0.0.1`, add `http://127.0.0.1:5173` as a separate authorized origin. Copy `.env.example` to `.env.local`, set both `VITE_GOOGLE_CLIENT_ID` and `GOOGLE_CLIENT_ID` to the client ID, and set a random `FLASK_SECRET_KEY`. Restart both services after changing the environment file. Google credentials are verified by Flask before a signed, HttpOnly session cookie is issued. The OAuth client secret is not needed for this sign-in flow and must never be placed in frontend configuration. Local mode remains available without Google configuration.

To enable the Website Security Scanner, set `SCANNER_ALLOWED_HOSTS` in `.env.local` to a comma-separated list of exact public hostnames you own or are authorized to assess, for example `example.com,www.example.com`. Wildcards are not supported; an empty value disables scanning. The scanner also requires an explicit authorization confirmation for every assessment. Without Firecrawl, it makes at most six sequential GET requests, with a 512 KiB response limit, to the homepage and standard public metadata endpoints. It uses certificate-verifying TLS, pins each connection to a validated public DNS address, blocks private/reserved addresses, and does not follow cross-host or HTTPS-to-HTTP redirects.

Optional Firecrawl page mapping is off by default and requires `FIRECRAWL_API_KEY` in `.env.local`. The user must opt in on each scan. Firecrawl receives the verified starting origin and returns up to five same-host public URLs (sitemap use and subdomains are disabled); Redactly then checks the homepage and at most four additional discovered pages using its existing safe, pinned HTTP client. This mode is limited to ten local GET requests total plus one Firecrawl map API request. Firecrawl processes public site data, consumes Firecrawl credits, and its provider privacy/retention terms apply. The API key remains server-side. Neither page URLs nor response bodies nor cookie values are retained in scan results; page bodies are analyzed in memory only. Both modes avoid sensitive file paths, embedded resources, form submission, authentication, and exploit attempts. Scan summaries are kept in browser memory; the local Flask process retains job results in memory for up to 15 minutes to support progress polling.

To create a production frontend bundle, run `npm run build`. Serve the generated `dist` directory with a static web server and run the local Flask service alongside it; configure that server to proxy `/api` to `127.0.0.1:5000`.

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

PDF text extraction and page rendering are done in the browser with PDF.js; the PDF file itself is not sent to Flask. Only the extracted text is sent to the local Flask process on the same machine for detection. Redacted PDF downloads are rebuilt from rendered page images with the selected areas painted black; this permanently covers the source content but means the output PDF is not text-searchable. Image-only PDFs are not OCR processed. Neither the browser UI nor the Flask app writes original text to persistent storage or application logs. Processing history contains generated labels, timestamps, and aggregate counts only; processing and authorized scan summaries are saved in browser local storage, scoped to the local session or signed-in account. The browser does not save document text, detected values, response bodies, or cookie values. Clearing browser site data removes this history. Do not expose the Flask service to a public network.

Detection is pattern-based and cannot identify every form of sensitive information. PDF support extracts selectable text only; scanned, image-only PDFs are not OCR processed. Phone number patterns are intentionally conservative and may miss uncommon formats. Aadhaar-like detection identifies a 12-digit number pattern only; it does not validate the number. Redaction is not a guarantee of anonymization, and users should inspect output and metadata before sharing.

The website scanner is a limited snapshot of observable public responses, not a penetration test or security guarantee. It contacts only exact allowlisted hostnames after authorization confirmation. It does not fetch page-linked resources or inspect private/configuration paths. Response bodies and cookie values are not included in reports or saved by the application. Review findings in context before changing a production site.

> Redactly helps identify common sensitive information patterns but does not guarantee complete anonymization or legal compliance. Always review the redacted document before sharing.

## Tests

Run frontend tests, backend detection/API/scanner tests, and a production build with:

```powershell
npm test
python -m unittest discover -s tests -v
npm run build
```
