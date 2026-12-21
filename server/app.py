import re
import os
import secrets
from pathlib import Path

from dotenv import load_dotenv
from flask import Flask, jsonify, request, session
from flask_cors import CORS
from google.auth.exceptions import TransportError
from google.auth.transport.requests import Request as GoogleRequest
from google.oauth2 import id_token

from server.security_scanner import ALLOWED_CATEGORIES
from server.security_scanner.jobs import (
    ScanJobCapacityError,
    get_scan_job,
    start_scan_job,
)
from server.security_scanner.url_validator import (
    ScanTargetDenied,
    ScanURLValidationError,
    ScannerNotConfigured,
    validate_scan_target,
)

load_dotenv(Path(__file__).resolve().parent.parent / ".env.local")
app = Flask(__name__)
app.config["SECRET_KEY"] = os.environ.get("FLASK_SECRET_KEY") or secrets.token_urlsafe(32)
app.config["GOOGLE_CLIENT_ID"] = os.environ.get("GOOGLE_CLIENT_ID") or os.environ.get("VITE_GOOGLE_CLIENT_ID")
app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "None"
app.config["SESSION_COOKIE_SECURE"] = bool(os.environ.get("RENDER"))
app.config["SCANNER_ALLOWED_HOSTS"] = [
    host.strip()
    for host in os.environ.get("SCANNER_ALLOWED_HOSTS", "").split(",")
    if host.strip()
]
app.config["FIRECRAWL_API_KEY"] = os.environ.get("FIRECRAWL_API_KEY", "").strip()
allowed_origins = [
    origin.strip()
    for origin in os.environ.get("ALLOWED_ORIGINS", "").split(",")
    if origin.strip()
]
allowed_origins.extend(["http://127.0.0.1:5173", "http://localhost:5173"])
CORS(app, resources={r"/api/*": {"origins": list(dict.fromkeys(allowed_origins))}}, supports_credentials=True)
app.config["MAX_CONTENT_LENGTH"] = 5 * 1024 * 1024

PATTERNS = {
    "email": re.compile(
        r"(?<![\w.+-])[A-Z0-9.!#$%&'*+/=?^_`{|}~-]+@[A-Z0-9](?:[A-Z0-9-]{0,61}[A-Z0-9])?"
        r"(?:\.[A-Z0-9](?:[A-Z0-9-]{0,61}[A-Z0-9])?)+(?![\w.-])",
        re.IGNORECASE,
    ),
    "pan": re.compile(r"(?<![A-Z0-9])[A-Z]{5}\d{4}[A-Z](?![A-Z0-9])", re.IGNORECASE),
    "aadhaar": re.compile(r"(?<!\d)\d{12}(?!\d)"),
    "phone": re.compile(
        r"(?<![\w@])(?:"
        r"(?:\+|00)91[\s.-]?[6-9]\d{4}[\s.-]?\d{5}|"
        r"91[\s.-][6-9]\d{4}[\s.-]?\d{5}|"
        r"0\d{2,4}[\s.-]\d{6,8}|"
        r"\+[1-9]\d{0,2}(?:[\s.-]?\d){7,12}|"
        r"[6-9]\d{9}"
        r")(?!\w)",
        re.IGNORECASE,
    ),
}

CATEGORY_PRIORITY = {"email": 0, "pan": 1, "aadhaar": 1, "phone": 2, "keyword": 3}
CATEGORY_NAMES = {
    "email": "Email",
    "pan": "PAN",
    "aadhaar": "Aadhaar-like ID",
    "phone": "Phone",
    "keyword": "Custom keyword",
}


def detect_sensitive_items(text, custom_keywords=None):
    """Return non-overlapping sensitive occurrences with exact, zero-based offsets."""
    if not isinstance(text, str):
        raise ValueError("Document text must be a string.")

    candidates = []
    for category, pattern in PATTERNS.items():
        for match in pattern.finditer(text):
            candidates.append({
                "start": match.start(),
                "end": match.end(),
                "text": match.group(),
                "category": "id" if category in ("pan", "aadhaar") else category,
                "kind": category,
            })

    for keyword in custom_keywords or []:
        if not isinstance(keyword, str) or not keyword.strip():
            continue
        escaped = re.compile(re.escape(keyword.strip()), re.IGNORECASE)
        for match in escaped.finditer(text):
            candidates.append({
                "start": match.start(),
                "end": match.end(),
                "text": match.group(),
                "category": "keyword",
                "kind": "keyword",
            })

    candidates.sort(key=lambda item: (
        item["start"], CATEGORY_PRIORITY[item["kind"]], -(item["end"] - item["start"])
    ))
    selected = []
    last_end = -1
    for candidate in candidates:
        if candidate["start"] < last_end:
            continue
        selected.append(candidate)
        last_end = candidate["end"]

    for index, item in enumerate(selected, start=1):
        item["id"] = f"match-{index}"
        item["occurrence"] = index
        item["label"] = CATEGORY_NAMES[item["kind"]]
        del item["kind"]
    return selected


@app.get("/api/health")
def health():
    return jsonify({"status": "ok", "service": "Redactly local analyzer"})


@app.get("/api/auth/session")
def auth_session():
    user = session.get("user")
    if not user:
        response = jsonify({"authenticated": False})
    else:
        response = jsonify({"authenticated": True, "user": user})
    response.headers["Cache-Control"] = "no-store"
    return response


@app.post("/api/auth/google")
def google_auth():
    payload = request.get_json(silent=True)
    credential = payload.get("credential") if isinstance(payload, dict) else None
    client_id = app.config.get("GOOGLE_CLIENT_ID")
    if not isinstance(credential, str) or not credential:
        return jsonify({"error": "A Google sign-in credential is required."}), 400
    if not client_id:
        return jsonify({"error": "Google sign-in is not configured on the server."}), 503

    try:
        claims = id_token.verify_oauth2_token(credential, GoogleRequest(), client_id)
    except ValueError:
        return jsonify({"error": "Google could not verify the sign-in response. Please try again."}), 401
    except TransportError:
        return jsonify({"error": "Google verification is temporarily unavailable. Please try again."}), 503

    subject = claims.get("sub")
    email = claims.get("email")
    if not isinstance(subject, str) or not subject or not isinstance(email, str) or not email:
        return jsonify({"error": "Google returned an incomplete account profile."}), 401
    if claims.get("email_verified") is not True:
        return jsonify({"error": "Sign in with a Google account that has a verified email address."}), 401

    user = {
        "id": subject,
        "email": email,
        "name": claims.get("name") if isinstance(claims.get("name"), str) else email,
    }
    session.clear()
    session["user"] = user
    return jsonify({"authenticated": True, "user": user})


@app.post("/api/auth/logout")
def auth_logout():
    session.clear()
    return jsonify({"authenticated": False})


@app.post("/api/analyze")
def analyze():
    payload = request.get_json(silent=True)
    if not isinstance(payload, dict) or not isinstance(payload.get("text"), str):
        return jsonify({"error": "Provide document text as a string."}), 400
    text = payload["text"]
    if not text.strip():
        return jsonify({"error": "Add document text before analyzing."}), 400
    keywords = payload.get("customKeywords", [])
    if not isinstance(keywords, list) or not all(isinstance(item, str) for item in keywords):
        return jsonify({"error": "Custom keywords must be a list of strings."}), 400
    matches = detect_sensitive_items(text, keywords)
    return jsonify({"matches": matches, "total": len(matches)})


@app.post("/api/security/scan")
def security_scan():
    payload = request.get_json(silent=True)
    if not isinstance(payload, dict):
        return jsonify({"error": "Provide scan options as a JSON object."}), 400
    if payload.get("authorized") is not True:
        return jsonify({"error": "Confirm that you own this website or are explicitly authorized to assess it."}), 403
    categories = payload.get("categories")
    if (not isinstance(categories, list) or not categories
            or any(not isinstance(category, str) or category not in ALLOWED_CATEGORIES for category in categories)):
        return jsonify({"error": "Select one or more supported safe assessment categories."}), 400
    use_firecrawl = payload.get("use_firecrawl", False)
    if not isinstance(use_firecrawl, bool):
        return jsonify({"error": "Firecrawl enrichment must be enabled or disabled."}), 400
    if use_firecrawl and not app.config["FIRECRAWL_API_KEY"]:
        return jsonify({"error": "Firecrawl is not configured. Set FIRECRAWL_API_KEY in .env.local and restart Flask."}), 503
    try:
        validate_scan_target(
            payload.get("url"),
            app.config["SCANNER_ALLOWED_HOSTS"],
        )
    except ScannerNotConfigured as error:
        return jsonify({"error": str(error)}), 503
    except ScanTargetDenied as error:
        return jsonify({"error": str(error)}), 403
    except ScanURLValidationError as error:
        return jsonify({"error": str(error)}), 400
    try:
        job = start_scan_job(
            payload.get("url"),
            payload.get("authorized"),
            categories,
            app.config["SCANNER_ALLOWED_HOSTS"],
            use_firecrawl=use_firecrawl,
            firecrawl_api_key=app.config["FIRECRAWL_API_KEY"] if use_firecrawl else None,
        )
    except ScanJobCapacityError as error:
        return jsonify({"error": str(error)}), 429
    response = jsonify({
        "scan_id": job["scan_id"],
        "status": job["status"],
        "status_url": f"/api/security/scan/status/{job['scan_id']}",
    })
    response.status_code = 202
    response.headers["Cache-Control"] = "no-store"
    return response


@app.get("/api/security/scan/status/<scan_id>")
def security_scan_status(scan_id):
    if not re.fullmatch(r"[a-f0-9]{32}", scan_id):
        return jsonify({"error": "Scan not found or expired."}), 404
    job = get_scan_job(scan_id)
    if not job:
        return jsonify({"error": "Scan not found or expired."}), 404
    response = jsonify(job)
    response.headers["Cache-Control"] = "no-store"
    return response


@app.errorhandler(413)
def request_too_large(_error):
    return jsonify({"error": "Document is too large. The maximum size is 5 MB."}), 413


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=False)
