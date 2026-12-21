import uuid
from datetime import datetime, timezone
from urllib.parse import unquote, urlsplit, urlunsplit

from .checks import (
    analyze_cookies,
    analyze_headers,
    analyze_hsts,
    analyze_mixed_content,
    analyze_public_endpoint,
    build_summary,
    utc_timestamp,
)
from .http_client import (
    MAX_REQUESTS_PER_SCAN,
    RequestBudget,
    ScanConnectionError,
    TLSCertificateError,
    fetch_once_same_host,
    fetch_same_host,
)
from .firecrawl import FIRECRAWL_PAGE_LIMIT, FirecrawlError, discover_site_pages
from .url_validator import (
    ScanTargetDenied,
    ScanURLValidationError,
    normalize_hostname,
    validate_redirect,
    validate_scan_target,
)


ALLOWED_CATEGORIES = {
    "headers",
    "tls",
    "cookies",
    "https",
    "disclosure",
    "mixed_content",
    "public_endpoints",
}
MAX_ADDITIONAL_FIRECRAWL_PAGES = FIRECRAWL_PAGE_LIMIT - 1
SENSITIVE_PATH_SEGMENTS = {
    ".git", ".hg", ".svn", "account", "accounts", "admin", "administrator",
    "api", "auth", "backup", "backups", "config", "configuration", "dashboard",
    "internal", "login", "private", "secret", "secrets", "settings", "signin",
    "sign-in",
}
SENSITIVE_FILE_EXTENSIONS = {
    ".7z", ".bak", ".backup", ".conf", ".css", ".db", ".doc", ".docx", ".env",
    ".gif", ".gz", ".ini", ".jpeg", ".jpg", ".js", ".key", ".log", ".pdf",
    ".pem", ".png", ".p12", ".pfx", ".rar", ".sql", ".sqlite", ".sqlite3",
    ".svg", ".tar", ".webp", ".woff", ".woff2", ".xls", ".xlsx", ".xml",
    ".yaml", ".yml", ".zip",
}


def _validate_categories(categories):
    if not isinstance(categories, list) or not categories:
        raise ScanURLValidationError("Select at least one safe assessment category.")
    if any(not isinstance(category, str) or category not in ALLOWED_CATEGORIES for category in categories):
        raise ScanURLValidationError("One or more assessment categories are unsupported.")
    return list(dict.fromkeys(categories))


def _not_tested(check_id, title, reason):
    return {"id": check_id, "title": title, "status": "not_tested", "evidence": reason}


def _certificate_finding(error):
    reason = error.verify_message.lower()
    if "expired" in reason:
        title = "HTTPS certificate is expired or not yet valid"
        evidence = "The platform TLS verifier rejected the certificate validity period."
    elif "hostname" in reason or "name mismatch" in reason:
        title = "HTTPS certificate hostname does not match"
        evidence = "The platform TLS verifier rejected the certificate hostname."
    else:
        title = "HTTPS certificate could not be verified"
        evidence = "The platform TLS verifier rejected the certificate chain or configuration."
    return {
        "id": "tls-certificate-invalid",
        "title": title,
        "category": "tls",
        "severity": "high",
        "description": "A standard certificate-verifying TLS connection could not be established.",
        "evidence": evidence,
        "affected": "HTTPS connection to the authorized homepage",
        "impact": "Visitors may be unable to authenticate the server or establish a trusted encrypted connection.",
        "recommended_fix": "Install a currently valid certificate for this hostname and configure the full trusted certificate chain.",
        "technical_example": "Use a certificate issued for the exact hostname by a trusted certificate authority; do not disable certificate verification.",
        "verification": "Retry the scan after correcting the certificate and confirm a normal browser connection has no certificate warning.",
        "owasp": "OWASP Top 10 2021 A02: Cryptographic Failures",
        "cwe": "CWE-295",
        "confidence": "high",
        "status": "confirmed_misconfiguration",
    }


def _tls_checks(tls_details, tls_error):
    checks = []
    findings = []
    if tls_error:
        checks.append({
            "id": "tls-certificate",
            "title": "TLS certificate verification",
            "status": "finding",
            "evidence": "Certificate verification failed; no unverified fallback was attempted.",
        })
        findings.append(_certificate_finding(tls_error))
        return checks, findings

    if not tls_details:
        checks.append(_not_tested(
            "tls-certificate", "TLS certificate verification",
            "No HTTPS connection completed during the selected checks.",
        ))
        return checks, findings

    expiry = datetime.fromisoformat(tls_details["expires_at"])
    days_remaining = (expiry - datetime.now(timezone.utc)).days
    checks.append({
        "id": "tls-certificate",
        "title": "TLS certificate verification",
        "status": "pass" if days_remaining >= 30 else "finding",
        "evidence": f"Certificate verified; issuer: {tls_details.get('issuer') or 'not supplied'}; expires: {expiry.date().isoformat()}.",
    })
    if days_remaining < 30:
        findings.append({
            "id": "tls-certificate-expiring",
            "title": "HTTPS certificate expires soon",
            "category": "tls",
            "severity": "low",
            "description": "The certificate was trusted at scan time but is due to expire within 30 days.",
            "evidence": f"Verified certificate expiry date: {expiry.date().isoformat()}.",
            "affected": "HTTPS certificate for the authorized hostname",
            "impact": "If not renewed, visitors may later see certificate warnings or fail to connect securely.",
            "recommended_fix": "Renew the certificate and verify automatic renewal monitoring.",
            "technical_example": "Enable the certificate provider's renewal workflow and alert on renewal failures.",
            "verification": "Recheck the certificate expiry date after renewal.",
            "owasp": "OWASP Top 10 2021 A02: Cryptographic Failures",
            "cwe": "CWE-324",
            "confidence": "high",
            "status": "confirmed_misconfiguration",
        })
    return checks, findings


def _https_checks(target, homepage, http_probe, https_probe, tls_error):
    checks = []
    findings = []
    https_available = bool(homepage and homepage.tls) or bool(https_probe and https_probe.tls)

    if https_available:
        checks.append({
            "id": "https-available",
            "title": "HTTPS availability",
            "status": "pass",
            "evidence": "A certificate-verified HTTPS connection completed.",
        })
    elif tls_error:
        checks.append({
            "id": "https-available",
            "title": "HTTPS availability",
            "status": "finding",
            "evidence": "HTTPS certificate verification failed; the scanner did not retry without verification.",
        })
    else:
        checks.append({
            "id": "https-available",
            "title": "HTTPS availability",
            "status": "finding",
            "evidence": "No certificate-verified HTTPS connection completed.",
        })
        findings.append({
            "id": "https-unavailable",
            "title": "HTTPS was not confirmed",
            "category": "https",
            "severity": "high",
            "description": "The authorized homepage did not establish a certificate-verified HTTPS connection.",
            "evidence": "No verified HTTPS response was observed.",
            "affected": target.origin,
            "impact": "Traffic may lack confidentiality and server authentication when accessed over HTTP.",
            "recommended_fix": "Enable HTTPS with a valid certificate and configure the website to use it.",
            "technical_example": "Configure the web server to serve HTTPS on port 443 and redirect HTTP requests to the same hostname over HTTPS.",
            "verification": "Open the HTTPS origin in a browser and confirm the certificate is trusted and HTTP redirects to HTTPS.",
            "owasp": "OWASP Top 10 2021 A02: Cryptographic Failures",
            "cwe": "CWE-319",
            "confidence": "medium",
            "status": "potential_concern",
        })

    if target.scheme == "http" and homepage:
        redirected = any(
            item["from_scheme"] == "http" and item["to_scheme"] == "https"
            for item in homepage.redirects
        )
        if redirected:
            checks.append({
                "id": "http-redirect",
                "title": "HTTP to HTTPS redirect",
                "status": "pass",
                "evidence": "The homepage redirected from HTTP to HTTPS on the same hostname.",
            })
        elif tls_error:
            checks.append(_not_tested(
                "http-redirect", "HTTP to HTTPS redirect",
                "HTTPS certificate verification failed, so a secure redirect could not be confirmed.",
            ))
        elif https_probe and https_probe.tls:
            checks.append({
                "id": "http-redirect",
                "title": "HTTP to HTTPS redirect",
                "status": "finding",
                "evidence": "HTTPS was available, but the HTTP homepage did not redirect to it.",
            })
            findings.append(_missing_https_redirect())
        else:
            checks.append({
                "id": "http-redirect",
                "title": "HTTP to HTTPS redirect",
                "status": "finding",
                "evidence": "The homepage remained on HTTP and no verified HTTPS endpoint was confirmed.",
            })
            if not any(item["id"] == "https-unavailable" for item in findings):
                findings.append(_missing_https_redirect())
    elif target.scheme == "https" and http_probe:
        location = (http_probe.headers.get("location") or [""])[0]
        redirects_to_https = False
        if 300 <= http_probe.status < 400 and location:
            try:
                redirected_url = validate_redirect(http_probe.final_url, location, target.hostname)
                redirects_to_https = urlsplit(redirected_url).scheme == "https"
            except ScanTargetDenied:
                redirects_to_https = False
        if redirects_to_https:
            checks.append({
                "id": "http-redirect",
                "title": "HTTP to HTTPS redirect",
                "status": "pass",
                "evidence": "The HTTP homepage redirects to HTTPS on the same hostname.",
            })
        else:
            checks.append({
                "id": "http-redirect",
                "title": "HTTP to HTTPS redirect",
                "status": "finding",
                "evidence": f"The HTTP homepage returned HTTP {http_probe.status} without a verified same-host HTTPS redirect.",
            })
            findings.append(_missing_https_redirect())
    else:
        checks.append(_not_tested(
            "http-redirect", "HTTP to HTTPS redirect",
            "The HTTP redirect check could not be completed.",
        ))
    return checks, findings


def _missing_https_redirect():
    return {
        "id": "http-no-https-redirect",
        "title": "HTTP does not redirect to HTTPS",
        "category": "https",
        "severity": "medium",
        "description": "A verified HTTPS endpoint was available, but the HTTP homepage did not redirect to HTTPS.",
        "evidence": "The scanner made one request to the same hostname over HTTP and did not follow cross-host redirects.",
        "affected": "HTTP homepage",
        "impact": "Visitors who begin with an HTTP URL may remain on an unencrypted connection.",
        "recommended_fix": "Redirect HTTP requests to the HTTPS version of the same hostname.",
        "technical_example": "Configure a permanent same-host HTTP-to-HTTPS redirect at the web server or trusted edge.",
        "verification": "Request the HTTP homepage and confirm it returns a redirect to HTTPS on the same hostname.",
        "owasp": "OWASP Top 10 2021 A02: Cryptographic Failures",
        "cwe": "CWE-319",
        "confidence": "high",
        "status": "confirmed_misconfiguration",
    }


def _scan_public_paths(homepage, target, budget, checks, findings):
    scheme = urlsplit(homepage.final_url).scheme
    for path in ("robots.txt", "sitemap.xml"):
        url = f"{scheme}://{target.hostname}/{path}"
        try:
            response = fetch_once_same_host(url, target.hostname, budget)
        except (ScanConnectionError, ScanTargetDenied):
            checks.append(_not_tested(
                f"public-{path}", f"Public {path} availability",
                "The endpoint check failed or the scan request budget was reached.",
            ))
            continue
        check, finding = analyze_public_endpoint(path, response)
        checks.append(check)
        if finding:
            findings.append(finding)


def _validated_discovered_page(raw_url, target, expected_scheme=None):
    if not isinstance(raw_url, str) or not raw_url or len(raw_url) > 2048:
        return None
    if any(ord(char) < 32 for char in raw_url):
        return None
    try:
        parsed = urlsplit(raw_url)
        port = parsed.port
        hostname = normalize_hostname(parsed.hostname or "")
    except (ScanURLValidationError, ValueError):
        return None
    expected_scheme = expected_scheme or target.scheme
    if (
        parsed.scheme.lower() != expected_scheme
        or hostname != target.hostname
        or parsed.username is not None
        or parsed.password is not None
        or port not in (None, 443 if expected_scheme == "https" else 80)
        or parsed.query
        or parsed.fragment
    ):
        return None

    decoded_path = unquote(parsed.path or "/")
    if "\\" in decoded_path or any(ord(char) < 32 for char in decoded_path):
        return None
    segments = {segment.lower() for segment in decoded_path.split("/") if segment}
    if segments.intersection(SENSITIVE_PATH_SEGMENTS):
        return None
    if any(decoded_path.lower().endswith(extension) for extension in SENSITIVE_FILE_EXTENSIONS):
        return None
    return urlunsplit((expected_scheme, target.hostname, parsed.path or "/", "", ""))


def _additional_page_checks(response, page_number, selected_categories):
    checks = [{
        "id": f"additional-page-response-{page_number}",
        "title": f"Additional page {page_number} response",
        "status": "pass" if 200 <= response.status < 300 else "info",
        "evidence": f"The discovered page returned HTTP {response.status}; its URL and response body are not retained.",
    }]
    findings = []
    headers = response.headers
    is_https = urlsplit(response.final_url).scheme == "https"

    if "headers" in selected_categories or "disclosure" in selected_categories:
        header_checks, header_findings = analyze_headers(headers)
        checks.extend(
            item for item in header_checks
            if (
                item["id"] == "server-disclosure" and "disclosure" in selected_categories
            ) or (
                item["id"] != "server-disclosure" and "headers" in selected_categories
            )
        )
        findings.extend(
            item for item in header_findings
            if (
                item["category"] == "disclosure" and "disclosure" in selected_categories
            ) or (
                item["category"] != "disclosure" and "headers" in selected_categories
            )
        )
    if "headers" in selected_categories:
        header_checks, header_findings = analyze_hsts(headers, is_https)
        checks.extend(header_checks)
        findings.extend(header_findings)
    if "cookies" in selected_categories:
        cookie_checks, cookie_findings = analyze_cookies(
            headers.get("set-cookie", []), is_https
        )
        checks.extend(cookie_checks)
        findings.extend(cookie_findings)
    if "mixed_content" in selected_categories:
        mixed_checks, mixed_findings = analyze_mixed_content(
            response.body,
            (headers.get("content-type") or [""])[0],
            is_https,
            response.truncated,
        )
        checks.extend(mixed_checks)
        findings.extend(mixed_findings)

    for check in checks[1:]:
        check["id"] = f"{check['id']}-additional-page-{page_number}"
        check["title"] = f"{check['title']} (additional page {page_number})"
    return checks, findings


def _merge_additional_page_findings(findings, page_findings):
    existing_by_id = {finding["id"]: finding for finding in findings}
    for finding_id, entry in page_findings.items():
        count = entry["count"]
        if finding_id in existing_by_id:
            existing = existing_by_id[finding_id]
            existing["affected"] = "Homepage and additional pages"
            existing["evidence"] = f"{existing['evidence']} Also observed on {count} additional page(s)."
        else:
            finding = entry["finding"]
            finding["affected"] = f"{count} additional page(s)"
            finding["description"] = finding["description"].replace(
                "homepage", "discovered page"
            ).replace("Homepage", "Discovered page")
            finding["evidence"] = (
                f"Observed on {count} additional page(s); page URLs are not retained. "
                f"{finding['evidence']}"
            )
            findings.append(finding)


def _scan_with_firecrawl(target, homepage, selected_categories, budget, checks, findings, api_key):
    enrichment = {
        "requested": True,
        "status": "skipped",
        "max_pages": FIRECRAWL_PAGE_LIMIT,
        "pages_checked": 0,
        "additional_pages_checked": 0,
        "additional_pages_failed": 0,
        "error": None,
    }
    if not homepage:
        enrichment["error"] = "The homepage could not be verified, so Firecrawl mapping was skipped."
        return enrichment

    try:
        verified_scheme = urlsplit(homepage.final_url).scheme
        crawl_origin = f"{verified_scheme}://{target.hostname}"
        discovered_pages = discover_site_pages(crawl_origin, api_key)
    except FirecrawlError as error:
        enrichment.update({"status": "failed", "error": str(error)})
        return enrichment

    enrichment["status"] = "complete"
    homepage_urls = {
        f"{target.origin}/",
        urlunsplit((verified_scheme, target.hostname, "/", "", "")),
    }
    final_url = urlsplit(homepage.final_url)
    homepage_urls.add(urlunsplit((verified_scheme, target.hostname, final_url.path or "/", "", "")))
    selected_urls = []
    seen_urls = set(homepage_urls)
    ignored_urls = 0
    for link in discovered_pages:
        raw_url = link.get("url") if isinstance(link, dict) else None
        page_url = _validated_discovered_page(raw_url, target, verified_scheme)
        if not page_url:
            ignored_urls += 1
            continue
        if page_url in seen_urls:
            continue
        seen_urls.add(page_url)
        selected_urls.append(page_url)
        if len(selected_urls) >= MAX_ADDITIONAL_FIRECRAWL_PAGES:
            break

    page_findings = {}
    enrichment["pages_checked"] = 1
    enrichment["ignored_pages"] = ignored_urls
    for page_number, page_url in enumerate(selected_urls, start=2):
        try:
            response = fetch_once_same_host(page_url, target.hostname, budget)
        except (ScanConnectionError, ScanTargetDenied):
            enrichment["additional_pages_failed"] += 1
            checks.append(_not_tested(
                f"additional-page-fetch-{page_number}",
                f"Additional page {page_number} fetch",
                "The discovered page could not be checked safely or the scan request budget was reached.",
            ))
            continue

        page_checks, page_findings_list = _additional_page_checks(
            response, page_number, selected_categories
        )
        if 300 <= response.status < 400 and (response.headers.get("location") or []):
            page_checks.append({
                "id": f"additional-page-redirect-{page_number}",
                "title": f"Additional page {page_number} redirect",
                "status": "info",
                "evidence": "A redirect response was not followed for this discovered page.",
            })
        checks.extend(page_checks)
        enrichment["additional_pages_checked"] += 1
        enrichment["pages_checked"] += 1
        for finding in page_findings_list:
            entry = page_findings.setdefault(
                finding["id"],
                {"finding": dict(finding), "count": 0},
            )
            entry["count"] += 1

    _merge_additional_page_findings(findings, page_findings)
    if enrichment["additional_pages_failed"]:
        enrichment["status"] = "partial"
    return enrichment


def run_security_scan(
    raw_url,
    authorized,
    categories,
    allowed_hosts,
    progress_callback=None,
    use_firecrawl=False,
    firecrawl_api_key=None,
):
    def update_progress(stage, progress, completed_steps):
        if progress_callback:
            progress_callback(stage, progress, completed_steps)

    update_progress("Validating authorization and authorized hostname", 5, [])
    if authorized is not True:
        raise ScanURLValidationError("Confirm that you own this website or are explicitly authorized to assess it.")
    selected_categories = _validate_categories(categories)
    target = validate_scan_target(raw_url, allowed_hosts)
    completed_steps = ["authorization"]
    update_progress("Connecting to the authorized homepage", 18, completed_steps)

    checks = []
    findings = []
    extra_request_limit = MAX_ADDITIONAL_FIRECRAWL_PAGES if use_firecrawl else 0
    budget = RequestBudget(limit=MAX_REQUESTS_PER_SCAN + extra_request_limit)
    homepage = None
    tls_error = None
    try:
        homepage = fetch_same_host(target.url, target.hostname, budget)
    except TLSCertificateError as error:
        tls_error = error
    completed_steps.append("connection")
    update_progress("Analyzing the homepage response", 36, completed_steps)

    https_probe = None
    http_probe = None
    if homepage and "https" in selected_categories and target.scheme == "https":
        try:
            http_probe = fetch_once_same_host(
                f"http://{target.hostname}/", target.hostname, budget
            )
        except ScanConnectionError:
            http_probe = None
    if homepage and target.scheme == "http" and urlsplit(homepage.final_url).scheme != "https":
        if "https" in selected_categories or "tls" in selected_categories:
            try:
                https_probe = fetch_same_host(
                    f"https://{target.hostname}/", target.hostname, budget
                )
            except TLSCertificateError as error:
                tls_error = error

    if homepage:
        _check_status = "pass" if 200 <= homepage.status < 300 and not homepage.redirect_blocked else "info"
        checks.append({
            "id": "homepage-response",
            "title": "Homepage response",
            "status": _check_status,
            "evidence": f"The homepage returned HTTP {homepage.status}; response body is not included in the report.",
        })
        if homepage.redirect_blocked:
            checks.append({
                "id": "redirect-boundary",
                "title": "Redirect safety boundary",
                "status": "info",
                "evidence": "A redirect was blocked by the scanner's safety rules; it was not followed.",
            })
            if homepage.redirect_blocked == "https_downgrade":
                findings.append({
                    "id": "https-downgrade-redirect",
                    "title": "HTTPS attempts to redirect to HTTP",
                    "category": "https",
                    "severity": "medium",
                    "description": "The HTTPS homepage attempted to redirect to an unencrypted HTTP URL.",
                    "evidence": "A same-host HTTPS-to-HTTP redirect was detected and blocked; the scanner did not make the downgraded request.",
                    "affected": "HTTPS homepage redirect",
                    "impact": "Following the redirect could move visitors to an unencrypted connection.",
                    "recommended_fix": "Keep redirects on HTTPS and update canonical URLs and proxy rules to avoid downgrading secure requests.",
                    "technical_example": "Configure redirects so HTTPS requests remain on HTTPS and HTTP requests upgrade to HTTPS.",
                    "verification": "Request the HTTPS homepage and confirm every redirect destination remains HTTPS.",
                    "owasp": "OWASP Top 10 2021 A02: Cryptographic Failures",
                    "cwe": "CWE-319",
                    "confidence": "high",
                    "status": "confirmed_misconfiguration",
                })
        headers = homepage.headers
        is_https = urlsplit(homepage.final_url).scheme == "https"

        if "headers" in selected_categories or "disclosure" in selected_categories:
            header_checks, header_findings = analyze_headers(headers)
            for item in header_checks:
                if item["id"] == "server-disclosure":
                    if "disclosure" in selected_categories:
                        checks.append(item)
                elif "headers" in selected_categories:
                    checks.append(item)
            for finding in header_findings:
                if finding["category"] == "disclosure":
                    if "disclosure" in selected_categories:
                        findings.append(finding)
                elif "headers" in selected_categories:
                    findings.append(finding)
            if "headers" in selected_categories:
                completed_steps.append("headers")

        if "headers" in selected_categories:
            hsts_checks, hsts_findings = analyze_hsts(headers, is_https)
            checks.extend(hsts_checks)
            findings.extend(hsts_findings)

        if "cookies" in selected_categories:
            cookie_checks, cookie_findings = analyze_cookies(
                headers.get("set-cookie", []), is_https
            )
            checks.extend(cookie_checks)
            findings.extend(cookie_findings)
            completed_steps.append("cookies")

        if "mixed_content" in selected_categories:
            mixed_checks, mixed_findings = analyze_mixed_content(
                homepage.body,
                (headers.get("content-type") or [""])[0],
                is_https,
                homepage.truncated,
            )
            checks.extend(mixed_checks)
            findings.extend(mixed_findings)
            completed_steps.append("mixed_content")
    else:
        checks.append(_not_tested(
            "homepage-response", "Homepage response",
            "TLS certificate verification failed before an HTTP response was received.",
        ))

    if tls_error or "tls" in selected_categories or "https" in selected_categories:
        update_progress("Checking TLS and HTTPS configuration", 68, completed_steps)
    else:
        update_progress("Finalizing selected passive checks", 68, completed_steps)
    if tls_error:
        tls_checks, tls_findings = _tls_checks(None, tls_error)
        checks.extend(tls_checks)
        findings.extend(tls_findings)
        completed_steps.append("tls")
    elif "tls" in selected_categories:
        tls_details = (homepage.tls if homepage else None) or (https_probe.tls if https_probe else None)
        tls_checks, tls_findings = _tls_checks(tls_details, tls_error)
        checks.extend(tls_checks)
        findings.extend(tls_findings)
        completed_steps.append("tls")

    if "https" in selected_categories:
        https_checks, https_findings = _https_checks(
            target, homepage, http_probe, https_probe, tls_error
        )
        checks.extend(https_checks)
        findings.extend(https_findings)
        completed_steps.append("https")

    if "disclosure" in selected_categories or "public_endpoints" in selected_categories:
        update_progress("Checking public metadata endpoints", 84, completed_steps)
        if homepage:
            _scan_public_paths(homepage, target, budget, checks, findings)
        else:
            checks.extend([
                _not_tested("public-robots.txt", "Public robots.txt availability", "Homepage could not be checked."),
                _not_tested("public-sitemap.xml", "Public sitemap.xml availability", "Homepage could not be checked."),
            ])
        completed_steps.append("disclosure")
    else:
        update_progress("Preparing assessment summary", 84, completed_steps)

    firecrawl_enrichment = None
    if use_firecrawl:
        update_progress("Mapping authorized public pages with Firecrawl", 88, completed_steps)
        firecrawl_enrichment = _scan_with_firecrawl(
            target, homepage, selected_categories, budget, checks, findings, firecrawl_api_key,
        )
        completed_steps.append("firecrawl")

    update_progress("Scoring findings and preparing results", 94, completed_steps)
    summary = build_summary(checks, findings)
    recommendations = sorted(
        findings,
        key=lambda item: (
            ("critical", "high", "medium", "low", "info").index(item["severity"]),
            item["title"].lower(),
        ),
    )
    result = {
        "scan_id": uuid.uuid4().hex,
        "scan_date": utc_timestamp(),
        "target_domain": target.hostname,
        "target_url": target.origin,
        "authorization_confirmed": True,
        "status": "complete" if homepage else "partial",
        "categories": selected_categories,
        "summary": summary,
        "checks": checks,
        "findings": findings,
        "recommendations": recommendations,
        "limitations": [
            (
                "Firecrawl maps up to five public URLs on the exact authorized hostname; Redactly checks the homepage "
                "and at most four additional discovered pages. Subdomains, query URLs, sensitive paths, and file paths are ignored."
                if use_firecrawl else
                "Only the authorized homepage and standard public robots.txt and sitemap.xml paths are requested."
            ),
            (
                "The scan is limited to ten sequential GET requests maximum and 512 KiB per response, plus one Firecrawl map API request."
                if use_firecrawl else
                "Each scan is limited to six sequential GET requests maximum and 512 KiB per response."
            ),
            "The scanner does not submit forms, authenticate, fetch embedded resources, or test sensitive file paths.",
            "All redirects are revalidated and restricted to the exact authorized hostname; private and reserved IP ranges are blocked.",
            "A scan is a limited snapshot, not proof that a website is secure.",
            *(
                ["Firecrawl receives the verified starting origin to map public pages; page URLs are fetched locally, and response bodies are analyzed in memory only."]
                if use_firecrawl else []
            ),
        ],
    }
    if firecrawl_enrichment is not None:
        result["firecrawl_enrichment"] = firecrawl_enrichment
    update_progress("Assessment complete", 100, completed_steps + ["summary"])
    return result
