import unittest
from unittest.mock import patch
from werkzeug.security import generate_password_hash
from server.app import app, detect_sensitive_items
from server.db import DatabaseNotConfigured, DuplicateEmailError


class DetectionTests(unittest.TestCase):
    def setUp(self):
        self.client = app.test_client()

    def test_detects_emails_indian_phones_and_ids(self):
        text = "john@gmail.com +91 9876543210 022-12345678 ABCDE1234F 123456789012"
        matches = detect_sensitive_items(text)
        self.assertEqual([item["category"] for item in matches], ["email", "phone", "phone", "id", "id"])
        self.assertEqual([text[item["start"]:item["end"]] for item in matches],
                         ["john@gmail.com", "+91 9876543210", "022-12345678", "ABCDE1234F", "123456789012"])

    def test_duplicate_occurrences_have_distinct_offsets_and_ids(self):
        text = "same@test.com then same@test.com"
        matches = detect_sensitive_items(text)
        self.assertEqual(len(matches), 2)
        self.assertNotEqual(matches[0]["id"], matches[1]["id"])
        self.assertNotEqual(matches[0]["start"], matches[1]["start"])

    def test_custom_keyword_is_case_insensitive_and_literal(self):
        text = "Account ACME. acme. support."
        matches = detect_sensitive_items(text, ["ACME."])
        self.assertEqual([text[item["start"]:item["end"]] for item in matches], ["ACME.", "acme."])
        self.assertTrue(all(item["category"] == "keyword" for item in matches))

    def test_analysis_rejects_empty_document(self):
        response = self.client.post("/api/analyze", json={"text": "  "})
        self.assertEqual(response.status_code, 400)

    def test_plain_numbers_are_not_detected_as_phones(self):
        self.assertEqual(detect_sensitive_items("Order 12345, year 2026"), [])

    def test_google_sign_in_verifies_credential_and_creates_session(self):
        claims = {
            "sub": "google-user-id",
            "email": "person@example.com",
            "email_verified": True,
            "name": "Example Person",
        }
        saved_user = {
            "id": "google-user-id",
            "email": "person@example.com",
            "name": "Example Person",
            "auth_provider": "google",
        }
        with patch.dict(app.config, {
            "GOOGLE_CLIENT_ID": "test-client-id",
            "DATABASE_URL": "postgresql://localhost/test",
        }), patch(
            "server.app.id_token.verify_oauth2_token", return_value=claims
        ) as verify_token, patch(
            "server.app.upsert_google_user", return_value=saved_user
        ) as upsert_user:
            response = self.client.post("/api/auth/google", json={"credential": "signed-token"})

        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json["user"]["email"], "person@example.com")
        verify_token.assert_called_once()
        upsert_user.assert_called_once_with(
            "postgresql://localhost/test",
            "google-user-id",
            "Example Person",
            "person@example.com",
        )
        session_response = self.client.get("/api/auth/session")
        self.assertTrue(session_response.json["authenticated"])
        self.assertEqual(session_response.json["user"]["id"], "google-user-id")
        self.assertEqual(session_response.headers["Cache-Control"], "no-store")
        self.client.post("/api/auth/logout")
        self.assertFalse(self.client.get("/api/auth/session").json["authenticated"])

    def test_google_sign_in_rejects_unverified_email(self):
        claims = {
            "sub": "google-user-id",
            "email": "person@example.com",
            "email_verified": False,
        }
        with patch.dict(app.config, {"GOOGLE_CLIENT_ID": "test-client-id"}), patch(
            "server.app.id_token.verify_oauth2_token", return_value=claims
        ):
            response = self.client.post("/api/auth/google", json={"credential": "signed-token"})

        self.assertEqual(response.status_code, 401)
        self.assertFalse(self.client.get("/api/auth/session").json["authenticated"])

    def test_google_sign_in_rejects_invalid_token(self):
        with patch.dict(app.config, {"GOOGLE_CLIENT_ID": "test-client-id"}), patch(
            "server.app.id_token.verify_oauth2_token", side_effect=ValueError
        ):
            response = self.client.post("/api/auth/google", json={"credential": "invalid-token"})

        self.assertEqual(response.status_code, 401)
        self.assertFalse(self.client.get("/api/auth/session").json["authenticated"])

    def test_register_login_and_duplicate_email_handling(self):
        fake_users = {}

        def fake_create(_db_url, name, email, password_hash):
            if email in fake_users:
                raise DuplicateEmailError("Duplicate")
            record = {"id": "user-1", "name": name, "email": email, "password_hash": password_hash}
            fake_users[email] = record
            return {"id": record["id"], "name": record["name"], "email": record["email"]}

        def fake_get(_db_url, email):
            return fake_users.get(email)

        with patch.dict(app.config, {"DATABASE_URL": "postgresql://localhost/test"}), patch(
            "server.app.create_user", side_effect=fake_create
        ), patch("server.app.get_user_by_email", side_effect=fake_get), patch(
            "server.app.touch_user_login"
        ):
            reg = self.client.post("/api/auth/register", json={
                "name": "Asha Rao",
                "email": "Asha@Example.com",
                "password": "secretpassword",
            })
            self.assertEqual(reg.status_code, 201)
            self.assertTrue(reg.json["authenticated"])
            self.assertEqual(reg.json["user"]["email"], "asha@example.com")
            self.assertEqual(reg.json["user"]["provider"], "account")

            dup = self.client.post("/api/auth/register", json={
                "name": "Asha Again",
                "email": "asha@example.com",
                "password": "anotherpassword",
            })
            self.assertEqual(dup.status_code, 409)

            self.client.post("/api/auth/logout")
            self.assertFalse(self.client.get("/api/auth/session").json["authenticated"])

            bad_login = self.client.post("/api/auth/login", json={
                "email": "asha@example.com",
                "password": "wrongpassword",
            })
            self.assertEqual(bad_login.status_code, 401)

            good_login = self.client.post("/api/auth/login", json={
                "email": "asha@example.com",
                "password": "secretpassword",
            })
            self.assertEqual(good_login.status_code, 200)
            self.assertEqual(good_login.json["user"]["name"], "Asha Rao")
            self.assertTrue(self.client.get("/api/auth/session").json["authenticated"])

    def test_auth_returns_503_when_database_not_configured(self):
        with patch.dict(app.config, {"DATABASE_URL": ""}), patch(
            "server.app.create_user", side_effect=DatabaseNotConfigured("PostgreSQL is not configured.")
        ):
            response = self.client.post("/api/auth/register", json={
                "name": "Asha",
                "email": "asha@example.com",
                "password": "secretpassword",
            })
        self.assertEqual(response.status_code, 503)
        self.assertIn("PostgreSQL", response.json["error"])

    def test_login_uses_hashed_password_from_postgres(self):
        stored = {
            "id": "pg-user-42",
            "name": "Dev User",
            "email": "dev@example.com",
            "password_hash": generate_password_hash("correcthorse"),
        }
        with patch.dict(app.config, {"DATABASE_URL": "postgresql://localhost/test"}), patch(
            "server.app.get_user_by_email", return_value=stored
        ), patch("server.app.touch_user_login"):
            ok = self.client.post("/api/auth/login", json={
                "email": "dev@example.com",
                "password": "correcthorse",
            })
        self.assertEqual(ok.status_code, 200)
        self.assertEqual(ok.json["user"]["id"], "pg-user-42")


if __name__ == "__main__":
    unittest.main()
