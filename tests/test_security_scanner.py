import json
import socket
import unittest
from unittest.mock import patch

from server.app import app
from server.security_scanner.checks import (
    analyze_cookies,
    analyze_headers,
    analyze_hsts,
    analyze_mixed_content,
    build_summary,
)
from server.security_scanner.firecrawl import FirecrawlError, discover_site_pages
from server.security_scanner.http_client import (
    RequestBudget,
    SafeResponse,
    TLSCertificateError,
    fetch_same_host,
)
from server.security_scanner.scanner import run_security_scan
from server.security_scanner.url_validator import (
    ScanTargetDenied,
    ScanURLValidationError,
    validate_redirect,
    validate_scan_target,
)


PUBLIC_ADDRESS = "93.184.216.34"


def response(status=200, headers=None, body=b"", final_url="https://example.com/"):
    return SafeResponse(
        status=status,
        headers=headers or {},
        body=body,
        truncated=False,
        final_url=final_url,
        tls={"protocol": "TLSv1.3", "issuer": "Example CA", "expires_at": "2027-01-20T00:00:00+00:00"},
        redirects=[],
    )


class FakeFirecrawlResponse:
    def __init__(self, payload, content_type="application/json"):
        self.payload = payload
        self.headers = {"Content-Type": content_type}

    def __enter__(self):
        return self

    def __exit__(self, *_args):
        return False

    def read(self, size=-1):
        return self.payload if size < 0 else self.payload[:size]


class FirecrawlClientTests(unittest.TestCase):
    @patch("server.security_scanner.firecrawl.urlopen")
    def test_map_request_is_bounded_and_uses_server_side_authorization(self, urlopen):
        urlopen.return_value = FakeFirecrawlResponse(json.dumps({
            "success": True,
            "links": [{"url": "https://example.com/"}],
        }).encode("utf-8"))

        pages = discover_site_pages("https://example.com", "fc-secret")

        self.assertEqual(pages, [{"url": "https://example.com/"}])
        request = urlopen.call_args.args[0]
        self.assertEqual(request.full_url, "https://api.firecrawl.dev/v2/map")
        self.assertEqual(request.get_header("Authorization"), "Bearer fc-secret")
        payload = json.loads(request.data)
        self.assertEqual(payload["limit"], 5)
        self.assertFalse(payload["includeSubdomains"])
        self.assertTrue(payload["ignoreQueryParameters"])
        self.assertEqual(payload["sitemap"], "skip")
        self.assertNotIn("fc-secret", request.data.decode("utf-8"))
        self.assertEqual(urlopen.call_args.kwargs["timeout"], 15)

    @patch("server.security_scanner.firecrawl.urlopen")
    def test_map_request_rejects_non_json_and_oversized_responses(self, urlopen):
        urlopen.return_value = FakeFirecrawlResponse(b"not-json", "text/html")
        with self.assertRaisesRegex(FirecrawlError, "non-JSON"):
            discover_site_pages("https://example.com", "fc-secret")

        urlopen.return_value = FakeFirecrawlResponse(
            b"x" * (256 * 1024 + 1),
        )
        with self.assertRaisesRegex(FirecrawlError, "more map data"):
            discover_site_pages("https://example.com", "fc-secret")

    @patch("server.security_scanner.firecrawl.urlopen")
    def test_missing_api_key_does_not_make_a_request(self, urlopen):
        with self.assertRaisesRegex(FirecrawlError, "FIRECRAWL_API_KEY"):
            discover_site_pages("https://example.com", "")
        urlopen.assert_not_called()


class URLValidationTests(unittest.TestCase):
    @patch("server.security_scanner.url_validator.resolve_public_addresses", return_value=[PUBLIC_ADDRESS])
    def test_accepts_only_an_exact_allowlisted_public_origin(self, resolve):
        target = validate_scan_target("https://example.com", ["example.com"])
        self.assertEqual(target.origin, "https://example.com")
        resolve.assert_called_once_with("example.com", 443)

    def test_rejects_non_http_urls_paths_queries_credentials_and_ip_literals(self):
        invalid_urls = (
            "ftp://example.com",
            "https://example.com/admin",
            "https://example.com/?token=value",
            "https://user:pass@example.com",
            "https://127.0.0.1",
        )
        for url in invalid_urls:
            with self.subTest(url=url), self.assertRaises(ScanURLValidationError):
                validate_scan_target(url, ["example.com"])

    def test_requires_an_exact_configured_authorized_domain(self):
        with patch("server.security_scanner.url_validator.resolve_public_addresses") as resolve:
            with self.assertRaises(ScanTargetDenied):
                validate_scan_target("https://not-example.com", ["example.com"])
        resolve.assert_not_called()

    @patch("server.security_scanner.url_validator.socket.getaddrinfo")
    def test_blocks_dns_results_that_include_any_private_address(self, getaddrinfo):
        getaddrinfo.return_value = [
            (socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", (PUBLIC_ADDRESS, 443)),
            (socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", ("10.0.0.8", 443)),
        ]
        with self.assertRaises(ScanTargetDenied):
            validate_scan_target("https://example.com", ["example.com"])

    def test_rejects_cross_host_redirects(self):
        with self.assertRaises(ScanTargetDenied):
            validate_redirect("https://example.com/", "https://other.example/", "example.com")

    @patch("server.security_scanner.http_client._request_once")
    def test_scanner_does_not_follow_cross_host_redirects(self, request_once):
        request_once.return_value = response(
            status=302,
            headers={"location": ["https://other.example/"]},
        )
        result = fetch_same_host("https://example.com/", "example.com", RequestBudget())
        self.assertIsNotNone(result.redirect_blocked)
        request_once.assert_called_once()

    @patch("server.security_scanner.url_validator.resolve_public_addresses", return_value=[PUBLIC_ADDRESS])
    @patch("server.security_scanner.http_client._request_once")
    def test_scanner_blocks_https_to_http_downgrades(self, request_once, _resolve):
        request_once.return_value = response(
            status=301,
            headers={"location": ["http://example.com/"]},
        )
        result = fetch_same_host("https://example.com/", "example.com", RequestBudget())
        self.assertEqual(result.redirect_blocked, "https_downgrade")
        request_once.assert_called_once()

    def test_authorization_is_required_before_dns_or_network_access(self):
        with patch("server.security_scanner.url_validator.resolve_public_addresses") as resolve:
            with self.assertRaises(ScanURLValidationError):
                run_security_scan("https://example.com", False, ["headers"], ["example.com"])
        resolve.assert_not_called()


class PassiveCheckTests(unittest.TestCase):
    def test_missing_headers_are_findings_not_critical_by_default(self):
        checks, findings = analyze_headers({})
        self.assertTrue(checks)
        self.assertTrue(findings)
        self.assertNotIn("critical", {finding["severity"] for finding in findings})

    def test_hsts_requires_a_positive_max_age_on_https(self):
        checks, findings = analyze_hsts({"strict-transport-security": ["max-age=0"]}, True)
        self.assertEqual(checks[0]["status"], "finding")
        self.assertEqual(findings[0]["id"], "hsts-not-enforced")
        skipped, _ = analyze_hsts({}, False)
        self.assertEqual(skipped[0]["status"], "not_tested")

    def test_cookie_findings_never_include_cookie_values(self):
        checks, findings = analyze_cookies(
            ["session=do-not-disclose; HttpOnly; SameSite=Lax"],
            is_https=True,
        )
        output = json.dumps({"checks": checks, "findings": findings})
        self.assertNotIn("do-not-disclose", output)
        self.assertIn("cookie-missing-secure", {finding["id"] for finding in findings})

    def test_mixed_content_check_only_detects_resource_urls(self):
        body = b'<img src="http://assets.example.com/logo.png"><a href="http://example.com/page">link</a>'
        checks, findings = analyze_mixed_content(body, "text/html", True, False)
        self.assertEqual(len(findings), 1)
        self.assertIn("1 HTTP resource", findings[0]["evidence"])
        self.assertEqual(checks[0]["status"], "finding")

    def test_score_uses_documented_severity_penalties(self):
        summary = build_summary(
            [{"status": "pass"}, {"status": "finding"}, {"status": "info"}],
            [{"severity": "medium"}, {"severity": "low"}],
        )
        self.assertEqual(summary["score"], 89)
        self.assertEqual(summary["passed_checks"], 1)
        self.assertEqual(summary["failed_checks"], 1)

    @patch("server.security_scanner.url_validator.resolve_public_addresses", return_value=[PUBLIC_ADDRESS])
    @patch("server.security_scanner.scanner.fetch_once_same_host")
    @patch("server.security_scanner.scanner.fetch_same_host")
    def test_scanner_uses_real_response_analyzers_without_exposing_cookie_values(
        self, fetch_homepage, fetch_once, _resolve,
    ):
        homepage = response(
            headers={
                "content-security-policy": ["default-src 'self'"],
                "strict-transport-security": ["max-age=31536000"],
                "x-content-type-options": ["nosniff"],
                "x-frame-options": ["DENY"],
                "referrer-policy": ["strict-origin-when-cross-origin"],
                "set-cookie": ["session=private-value; Secure; HttpOnly; SameSite=Lax"],
                "content-type": ["text/html"],
            },
            body=b'<html><img src="http://assets.example.com/image.png"></html>',
        )
        http_response = response(
            status=301,
            headers={"location": ["https://example.com/"]},
            final_url="http://example.com/",
        )
        robots = response(status=200, final_url="https://example.com/robots.txt")
        sitemap = response(status=404, final_url="https://example.com/sitemap.xml")
        fetch_homepage.return_value = homepage
        fetch_once.side_effect = [http_response, robots, sitemap]

        result = run_security_scan(
            "https://example.com",
            True,
            ["headers", "tls", "cookies", "https", "disclosure", "mixed_content"],
            ["example.com"],
        )

        serialized = json.dumps(result)
        self.assertNotIn("private-value", serialized)
        self.assertEqual(result["status"], "complete")
        self.assertEqual(result["summary"]["severity_counts"]["medium"], 1)
        self.assertTrue(any(finding["id"] == "mixed-content" for finding in result["findings"]))
        self.assertTrue(all("technical_example" in finding for finding in result["findings"]))

    @patch("server.security_scanner.url_validator.resolve_public_addresses", return_value=[PUBLIC_ADDRESS])
    @patch("server.security_scanner.scanner.fetch_same_host", side_effect=TLSCertificateError("certificate has expired"))
    def test_invalid_tls_is_reported_without_an_unverified_retry(self, fetch_homepage, _resolve):
        result = run_security_scan(
            "https://example.com",
            True,
            ["headers", "tls", "https"],
            ["example.com"],
        )
        self.assertEqual(result["status"], "partial")
        self.assertIn("tls-certificate-invalid", {finding["id"] for finding in result["findings"]})
        fetch_homepage.assert_called_once()

    @patch("server.security_scanner.url_validator.resolve_public_addresses", return_value=[PUBLIC_ADDRESS])
    @patch("server.security_scanner.scanner.fetch_same_host")
    def test_progress_only_announces_checks_that_were_selected(self, fetch_homepage, _resolve):
        fetch_homepage.return_value = response()
        updates = []
        run_security_scan(
            "https://example.com",
            True,
            ["headers"],
            ["example.com"],
            progress_callback=lambda stage, progress, steps: updates.append((stage, list(steps))),
        )

        stages = [stage for stage, _ in updates]
        self.assertIn("Finalizing selected passive checks", stages)
        self.assertIn("Preparing assessment summary", stages)
        self.assertNotIn("Checking TLS and HTTPS configuration", stages)
        self.assertNotIn("Checking public metadata endpoints", stages)

    @patch("server.security_scanner.url_validator.resolve_public_addresses", return_value=[PUBLIC_ADDRESS])
    @patch("server.security_scanner.scanner.discover_site_pages")
    @patch("server.security_scanner.scanner.fetch_same_host")
    @patch("server.security_scanner.scanner.fetch_once_same_host")
    def test_firecrawl_only_adds_safe_same_host_pages_and_never_retains_their_urls(
        self, fetch_page, fetch_homepage, discover_pages, _resolve,
    ):
        homepage = response(headers={"content-type": ["text/html"]}, body=b"<html></html>")
        page = response(
            headers={"content-type": ["text/html"]},
            body=b"<html><img src='http://assets.example.com/image.png'></html>",
            final_url="https://example.com/page",
        )
        fetch_homepage.return_value = homepage
        fetch_page.side_effect = [
            response(
                status=302,
                headers={"location": ["https://example.com/admin"]},
                final_url="https://example.com/about",
            ),
            page,
            page,
            page,
        ]
        discover_pages.return_value = [
            {"url": "https://example.com/"},
            {"url": "https://example.com/about"},
            {"url": "https://www.example.com/news"},
            {"url": "http://example.com/insecure"},
            {"url": "https://example.com/admin"},
            {"url": "https://example.com/profile?token=query-value-4815"},
            {"url": "https://example.com/contact"},
            {"url": "https://example.com/news"},
            {"url": "https://example.com/legal"},
            {"url": "https://example.com/extra"},
        ]

        result = run_security_scan(
            "https://example.com",
            True,
            ["mixed_content"],
            ["example.com"],
            use_firecrawl=True,
            firecrawl_api_key="fc-secret",
        )

        self.assertEqual(fetch_homepage.call_count, 1)
        self.assertEqual(fetch_page.call_count, 4)
        scan_budget = fetch_homepage.call_args.args[2]
        self.assertEqual(scan_budget.limit, 10)
        self.assertTrue(all(call.args[2] is scan_budget for call in fetch_page.call_args_list))
        self.assertEqual(
            [call.args[0] for call in fetch_page.call_args_list],
            [
                "https://example.com/about",
                "https://example.com/contact",
                "https://example.com/news",
                "https://example.com/legal",
            ],
        )
        discover_pages.assert_called_once_with("https://example.com", "fc-secret")
        enrichment = result["firecrawl_enrichment"]
        self.assertEqual(enrichment["status"], "complete")
        self.assertEqual(enrichment["pages_checked"], 5)
        self.assertEqual(enrichment["additional_pages_checked"], 4)
        self.assertNotIn("/about", json.dumps(result))
        self.assertNotIn("/admin", json.dumps(result))
        self.assertNotIn("query-value-4815", json.dumps(result))
        self.assertTrue(any(check["id"] == "additional-page-redirect-2" for check in result["checks"]))
        self.assertNotIn("fc-secret", json.dumps(result))
        mixed_finding = next(item for item in result["findings"] if item["id"] == "mixed-content")
        self.assertIn("3 additional page(s)", mixed_finding["evidence"])

    @patch("server.security_scanner.url_validator.resolve_public_addresses", return_value=[PUBLIC_ADDRESS])
    @patch("server.security_scanner.scanner.discover_site_pages", side_effect=FirecrawlError("Firecrawl rate limit reached."))
    @patch("server.security_scanner.scanner.fetch_same_host")
    def test_firecrawl_failure_is_reported_without_discarding_the_base_scan(
        self, fetch_homepage, _discover_pages, _resolve,
    ):
        fetch_homepage.return_value = response()
        result = run_security_scan(
            "https://example.com",
            True,
            ["headers"],
            ["example.com"],
            use_firecrawl=True,
            firecrawl_api_key="fc-secret",
        )

        self.assertEqual(result["status"], "complete")
        self.assertEqual(result["firecrawl_enrichment"]["status"], "failed")
        self.assertIn("rate limit", result["firecrawl_enrichment"]["error"])
        fetch_homepage.assert_called_once()


class SecurityScanAPITests(unittest.TestCase):
    def setUp(self):
        self.client = app.test_client()

    def test_api_rejects_unconfirmed_authorization(self):
        with patch.dict(app.config, {"SCANNER_ALLOWED_HOSTS": ["example.com"]}):
            response = self.client.post("/api/security/scan", json={
                "url": "https://example.com",
                "authorized": False,
                "categories": ["headers"],
            })
        self.assertEqual(response.status_code, 403)
        self.assertIn("authorized", response.json["error"].lower())

    def test_api_returns_clear_disabled_message_without_allowlist(self):
        with patch.dict(app.config, {"SCANNER_ALLOWED_HOSTS": []}):
            response = self.client.post("/api/security/scan", json={
                "url": "https://example.com",
                "authorized": True,
                "categories": ["headers"],
            })
        self.assertEqual(response.status_code, 503)
        self.assertIn("SCANNER_ALLOWED_HOSTS", response.json["error"])

    def test_api_queues_an_authorized_scan_without_running_network_checks_inline(self):
        queued_job = {"scan_id": "a" * 32, "status": "running"}
        with patch.dict(app.config, {"SCANNER_ALLOWED_HOSTS": ["example.com"]}), patch(
            "server.app.validate_scan_target"
        ) as validate_target, patch("server.app.start_scan_job", return_value=queued_job) as start_job:
            response = self.client.post("/api/security/scan", json={
                "url": "https://example.com",
                "authorized": True,
                "categories": ["headers"],
            })

        self.assertEqual(response.status_code, 202)
        self.assertEqual(response.json["scan_id"], "a" * 32)
        self.assertEqual(response.json["status_url"], f"/api/security/scan/status/{'a' * 32}")
        validate_target.assert_called_once()
        start_job.assert_called_once()

    def test_api_requires_a_server_key_only_when_firecrawl_is_opted_in(self):
        with patch.dict(app.config, {"SCANNER_ALLOWED_HOSTS": ["example.com"], "FIRECRAWL_API_KEY": ""}), patch(
            "server.app.start_scan_job"
        ) as start_job:
            response = self.client.post("/api/security/scan", json={
                "url": "https://example.com",
                "authorized": True,
                "categories": ["headers"],
                "use_firecrawl": True,
            })

        self.assertEqual(response.status_code, 503)
        self.assertIn("FIRECRAWL_API_KEY", response.json["error"])
        start_job.assert_not_called()

    def test_api_passes_firecrawl_key_only_to_the_server_side_job(self):
        queued_job = {"scan_id": "c" * 32, "status": "running"}
        with patch.dict(app.config, {
            "SCANNER_ALLOWED_HOSTS": ["example.com"],
            "FIRECRAWL_API_KEY": "fc-server-secret",
        }), patch("server.app.validate_scan_target"), patch(
            "server.app.start_scan_job", return_value=queued_job,
        ) as start_job:
            response = self.client.post("/api/security/scan", json={
                "url": "https://example.com",
                "authorized": True,
                "categories": ["headers"],
                "use_firecrawl": True,
            })

        self.assertEqual(response.status_code, 202)
        self.assertNotIn("fc-server-secret", response.get_data(as_text=True))
        start_job.assert_called_once_with(
            "https://example.com",
            True,
            ["headers"],
            ["example.com"],
            use_firecrawl=True,
            firecrawl_api_key="fc-server-secret",
        )

    def test_api_rejects_non_boolean_firecrawl_opt_in(self):
        response = self.client.post("/api/security/scan", json={
            "url": "https://example.com",
            "authorized": True,
            "categories": ["headers"],
            "use_firecrawl": "yes",
        })
        self.assertEqual(response.status_code, 400)
        self.assertIn("Firecrawl", response.json["error"])

    def test_status_endpoint_returns_only_the_requested_in_memory_job(self):
        scan_id = "b" * 32
        job = {"scan_id": scan_id, "status": "complete", "result": {"target_domain": "example.com"}}
        with patch("server.app.get_scan_job", return_value=job) as get_job:
            response = self.client.get(f"/api/security/scan/status/{scan_id}")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json["result"]["target_domain"], "example.com")
        self.assertEqual(response.headers["Cache-Control"], "no-store")
        get_job.assert_called_once_with(scan_id)


if __name__ == "__main__":
    unittest.main()
