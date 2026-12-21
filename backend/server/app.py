import re
import os
import secrets
from pathlib import Path

import psycopg2
from dotenv import load_dotenv
from flask import Flask, jsonify, request, session
from flask_cors import CORS
from google.auth.exceptions import TransportError
from google.auth.transport.requests import Request as GoogleRequest
from google.oauth2 import id_token
from werkzeug.security import check_password_hash, generate_password_hash

from server.db import (
    DatabaseNotConfigured,
    DuplicateEmailError,
    check_db_health,
    create_user,
    get_user_by_email,
    init_db,
    touch_user_login,
    upsert_google_user,
)

load_dotenv(Path(__file__).resolve().parent.parent.parent / ".env.local")
app = Flask(__name__)
app.config["SECRET_KEY"] = os.environ.get("FLASK_SECRET_KEY") or secrets.token_urlsafe(32)
app.config["GOOGLE_CLIENT_ID"] = os.environ.get("GOOGLE_CLIENT_ID") or os.environ.get("VITE_GOOGLE_CLIENT_ID")
app.config["DATABASE_URL"] = os.environ.get("DATABASE_URL", "").strip()
app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "None"
app.config["SESSION_COOKIE_SECURE"] = bool(os.environ.get("RENDER"))

_EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")

if app.config["DATABASE_URL"]:
    try:
        init_db(app.config["DATABASE_URL"])
    except Exception:
        # Leave startup non-fatal; auth routes return a clear 503 until DB is reachable.
        pass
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
    return jsonify({
        "status": "ok",
        "service": "Redactly local analyzer",
        "database": check_db_health(app.config["DATABASE_URL"]),
    })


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

    display_name = claims.get("name") if isinstance(claims.get("name"), str) else email
    user = {
        "id": subject,
        "email": email.strip().lower(),
        "name": display_name,
        "provider": "google",
    }
    if app.config["DATABASE_URL"]:
        try:
            saved = upsert_google_user(
                app.config["DATABASE_URL"],
                subject,
                display_name,
                email,
            )
            user["id"] = saved["id"]
            user["email"] = saved["email"]
            user["name"] = saved["name"]
        except psycopg2.Error:
            return jsonify({"error": "Could not save your Google account to PostgreSQL. Ensure PostgreSQL is running."}), 503
    session.clear()
    session["user"] = user
    return jsonify({"authenticated": True, "user": user})


@app.post("/api/auth/register")
def auth_register():
    payload = request.get_json(silent=True)
    if not isinstance(payload, dict):
        return jsonify({"error": "Provide registration details as JSON."}), 400
    name = payload.get("name")
    email = payload.get("email")
    password = payload.get("password")

    if not isinstance(name, str) or not name.strip():
        return jsonify({"error": "Enter your name."}), 400
    if not isinstance(email, str) or not _EMAIL_RE.match(email.strip()):
        return jsonify({"error": "Enter a valid email address."}), 400
    if not isinstance(password, str) or len(password) < 6:
        return jsonify({"error": "Password must be at least 6 characters."}), 400

    clean_name = name.strip()
    clean_email = email.strip().lower()
    password_hash = generate_password_hash(password)

    try:
        record = create_user(app.config["DATABASE_URL"], clean_name, clean_email, password_hash)
    except DatabaseNotConfigured as error:
        return jsonify({"error": str(error)}), 503
    except DuplicateEmailError:
        return jsonify({"error": "An account with this email already exists. Try logging in instead."}), 409
    except psycopg2.Error:
        return jsonify({"error": "Could not connect to PostgreSQL. Check DATABASE_URL and ensure PostgreSQL is running."}), 503

    user = {
        "id": record["id"],
        "email": record["email"],
        "name": record["name"],
        "provider": "account",
    }
    session.clear()
    session["user"] = user
    return jsonify({"authenticated": True, "user": user}), 201


@app.post("/api/auth/login")
def auth_login():
    payload = request.get_json(silent=True)
    if not isinstance(payload, dict):
        return jsonify({"error": "Provide login details as JSON."}), 400
    email = payload.get("email")
    password = payload.get("password")

    if not isinstance(email, str) or not _EMAIL_RE.match(email.strip()):
        return jsonify({"error": "Enter a valid email address."}), 400
    if not isinstance(password, str) or not password:
        return jsonify({"error": "Enter your password."}), 400

    clean_email = email.strip().lower()
    try:
        record = get_user_by_email(app.config["DATABASE_URL"], clean_email)
    except DatabaseNotConfigured as error:
        return jsonify({"error": str(error)}), 503
    except psycopg2.Error:
        return jsonify({"error": "Could not connect to PostgreSQL. Check DATABASE_URL and ensure PostgreSQL is running."}), 503

    if not record:
        return jsonify({"error": "Invalid email or password."}), 401
    if not record.get("password_hash"):
        return jsonify({"error": "This account uses Google Sign-In. Click Continue with Google to sign in."}), 401
    if not check_password_hash(record["password_hash"], password):
        return jsonify({"error": "Invalid email or password."}), 401

    try:
        touch_user_login(app.config["DATABASE_URL"], record["id"])
    except psycopg2.Error:
        pass

    user = {
        "id": record["id"],
        "email": record["email"],
        "name": record["name"],
        "provider": "account",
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


@app.errorhandler(413)
def request_too_large(_error):
    return jsonify({"error": "Document is too large. The maximum size is 5 MB."}), 413


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=False)
