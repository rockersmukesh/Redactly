# Redactly

Redactly is a local-first document redaction tool. It detects common sensitive patterns, highlights individual occurrences, and lets you redact only the matches you select.

## Features

- Email, Indian mobile, common international phone, landline, PAN, and Aadhaar-like number detection.
- Case-insensitive custom keyword matching.
- Unique match IDs and exact character offsets; repeated values are treated as separate occurrences.
- Review table with per-item checkboxes and category selection.
- Selective redaction that preserves all unselected text and punctuation.
- Original/redacted preview, copy, plain-text download, and configurable replacement labels.
- `.txt` and selectable-text `.pdf` upload, session-only processing summaries, responsive layout, and dark/light appearance.
- PDF text extraction in the browser using PDF.js; PDF files themselves never reach the Flask analyzer.
- Flask analyzer bound to `127.0.0.1`; document text is held in memory and is not stored or logged by the application.

## Technology

- React and JavaScript with Vite
- Tailwind CSS and custom responsive styles
- Lucide React icons
- Python, Flask, and Python regular expressions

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
python server\app.py
```

Terminal 2 — React development server:

```powershell
npm run dev
```

Open the local URL printed by Vite (normally `http://localhost:5173`). Vite proxies `/api` requests to Flask on `127.0.0.1:5000`. The Flask API can be checked at `http://127.0.0.1:5000/api/health`.

To enable Google account sign-in, create a Google OAuth 2.0 Web Client ID and add the Vite origin (`http://localhost:5173`) to its authorized JavaScript origins. Copy `.env.example` to `.env.local`, set both `VITE_GOOGLE_CLIENT_ID` and `GOOGLE_CLIENT_ID` to the client ID, and set a random `FLASK_SECRET_KEY`. Restart both services after changing the environment file. Google credentials are verified by Flask before a signed, HttpOnly session cookie is issued. The OAuth client secret is not needed for this sign-in flow and must never be placed in frontend configuration. Local mode remains available without Google configuration.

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

PDF text extraction is done in the browser with PDF.js; the PDF file itself is not sent to Flask. Only the extracted text is sent to the local Flask process on the same machine for detection. Neither the browser UI nor the Flask app writes original text to persistent storage or application logs. Session history stores only aggregate counts and timestamps in page memory, and is cleared by refreshing or closing the tab. Do not expose the Flask service to a public network.

Detection is pattern-based and cannot identify every form of sensitive information. PDF support extracts selectable text only; scanned, image-only PDFs are not OCR processed. Phone number patterns are intentionally conservative and may miss uncommon formats. Aadhaar-like detection identifies a 12-digit number pattern only; it does not validate the number. Redaction is not a guarantee of anonymization, and users should inspect output and metadata before sharing.

> Redactly helps identify common sensitive information patterns but does not guarantee complete anonymization or legal compliance. Always review the redacted document before sharing.

## Tests

Run backend detection and API validation tests with:

```powershell
python -m unittest discover -s tests -v
```
