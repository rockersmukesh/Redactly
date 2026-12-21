from datetime import datetime, timezone
from html.parser import HTMLParser
from http.cookies import CookieError, SimpleCookie
import re


SEVERITIES = ("critical", "high", "medium", "low", "info")
SCORE_PENALTIES = {"critical": 25, "high": 15, "medium": 8, "low": 3, "info": 0}


class _MixedContentParser(HTMLParser):
    RESOURCE_ATTRIBUTES = {
        "audio": {"src"},
        "embed": {"src"},
        "iframe": {"src"},
        "img": {"src"},
        "link": {"href"},
        "script": {"src"},
        "source": {"src"},
        "track": {"src"},
        "video": {"src"},
    }

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.references = 0

    def handle_starttag(self, tag, attrs):
        allowed = self.RESOURCE_ATTRIBUTES.get(tag, set())
        attributes = dict(attrs)
        if tag == "link":
            relations = set((attributes.get("rel") or "").lower().split())
            if not relations.intersection({"icon", "manifest", "preload", "prefetch", "stylesheet"}):
                return
        for name, value in attrs:
            if name in allowed and isinstance(value, str) and value.strip().lower().startswith("http://"):
                self.references += 1


def _check(checks, check_id, title, status, evidence):
    checks.append({
        "id": check_id,
        "title": title,
        "status": status,
        "evidence": evidence,
    })


def _finding(finding_id, title, category, severity, description, evidence, impact, fix,
             example, verification, owasp, cwe, confidence="high", status="confirmed_misconfiguration"):
    return {
        "id": finding_id,
        "title": title,
        "category": category,
        "severity": severity,
        "description": description,
        "evidence": evidence,
        "affected": "Website homepage response",
        "impact": impact,
        "recommended_fix": fix,
        "technical_example": example,
        "verification": verification,
        "owasp": owasp,
        "cwe": cwe,
        "confidence": confidence,
        "status": status,
    }


def analyze_headers(headers):
    checks = []
    findings = []
    csp = (headers.get("content-security-policy") or [""])[0].strip()
    header_rules = [
        (
            "x-content-type-options",
            "X-Content-Type-Options",
            "low",
            "Without nosniff, browsers may interpret a response using a content type different from the one declared.",
            "Add `X-Content-Type-Options: nosniff` to application responses.",
            "X-Content-Type-Options: nosniff",
            "CWE-693",
            lambda value: value.lower() == "nosniff",
        ),
        (
            "referrer-policy",
            "Referrer-Policy",
            "low",
            "A missing policy leaves referrer disclosure behavior to browser defaults and page context.",
            "Set an explicit referrer policy that fits the site's navigation and analytics needs.",
            "Referrer-Policy: strict-origin-when-cross-origin",
            "CWE-200",
            lambda value: value.lower() in {
                "no-referrer", "no-referrer-when-downgrade", "origin",
                "origin-when-cross-origin", "same-origin", "strict-origin",
                "strict-origin-when-cross-origin",
            },
        ),
        (
            "permissions-policy",
            "Permissions-Policy",
            "info",
            "No Permissions-Policy was observed. This header can limit browser features that the site does not use.",
            "Consider disabling unneeded browser features, after checking application requirements.",
            "Permissions-Policy: camera=(), microphone=(), geolocation=()",
            "CWE-693",
            lambda value: bool(value),
        ),
    ]

    if csp:
        _check(checks, "header-csp", "Content-Security-Policy", "pass", "A non-empty policy was present.")
    else:
        _check(checks, "header-csp", "Content-Security-Policy", "finding", "Header was not present.")
        findings.append(_finding(
            "missing-csp", "Content-Security-Policy is missing", "headers", "medium",
            "The homepage response did not include a Content-Security-Policy header.",
            "No Content-Security-Policy response header was observed.",
            "The browser has no CSP layer to restrict the sources and types of content the page may load. This is a defense-in-depth concern, not proof of an injection vulnerability.",
            "Design a policy for the site's actual scripts, styles, APIs, and media; test it in report-only mode before enforcement.",
            "Content-Security-Policy: default-src 'self'; object-src 'none'; base-uri 'self'",
            "Review browser reports and confirm required site features still work before enforcing the policy.",
            "OWASP Top 10 2021 A05: Security Misconfiguration", "CWE-693",
            confidence="high",
        ))

    for header, title, severity, description, fix, example, cwe, is_valid in header_rules:
        value = (headers.get(header) or [""])[0].strip()
        if value and is_valid(value):
            _check(checks, f"header-{header}", title, "pass", "A recognized configuration was present.")
            continue
        missing = not value
        issue_title = f"{title} is missing" if missing else f"{title} is misconfigured"
        evidence = f"No {title} response header was observed." if missing else (
            f"The response supplied an unrecognized {title} value: "
            f"{''.join(char for char in value if char.isprintable())[:100]}."
        )
        _check(checks, f"header-{header}", title, "finding", evidence)
        findings.append(_finding(
            f"misconfigured-{header}", issue_title, "headers", severity,
            f"{description}" if missing else f"The {title} response header did not use a recognized safe value. {description}",
            evidence,
            description,
            fix,
            example,
            "Check the response headers after deployment and verify expected browser behavior.",
            "OWASP Top 10 2021 A05: Security Misconfiguration", cwe,
            confidence="high",
            status="informational_observation" if severity == "info" else "confirmed_misconfiguration",
        ))

    frame_options = (headers.get("x-frame-options") or [""])[0].strip().lower()
    has_frame_policy = frame_options in ("deny", "sameorigin") or "frame-ancestors" in csp.lower()
    if has_frame_policy:
        _check(checks, "header-framing", "Clickjacking protection", "pass", "X-Frame-Options or CSP frame-ancestors was present.")
    else:
        _check(checks, "header-framing", "Clickjacking protection", "finding", "Neither X-Frame-Options nor CSP frame-ancestors was observed.")
        findings.append(_finding(
            "missing-framing-policy", "Framing policy is missing", "headers", "low",
            "No recognized response policy was observed that restricts framing of the homepage.",
            "X-Frame-Options was absent and the observed CSP had no frame-ancestors directive.",
            "A page that permits framing may be more exposed to UI redressing if sensitive actions are available.",
            "Set an appropriate CSP frame-ancestors directive; use X-Frame-Options for legacy browser compatibility if needed.",
            "Content-Security-Policy: frame-ancestors 'self';",
            "Inspect response headers and test legitimate embedding requirements.",
            "OWASP Top 10 2021 A05: Security Misconfiguration", "CWE-1021",
        ))

    server_headers = (
        ("server", "Server"),
        ("x-powered-by", "X-Powered-By"),
        ("x-aspnet-version", "X-AspNet-Version"),
        ("x-runtime", "X-Runtime"),
    )
    disclosures = []
    for key, title in server_headers:
        values = headers.get(key) or []
        if values and values[0].strip():
            safe_value = "".join(char for char in values[0] if char.isprintable())[:100]
            disclosures.append(f"{title}: {safe_value}")
    if disclosures:
        _check(checks, "server-disclosure", "Technology disclosure", "info", "One or more technology-identifying headers were present.")
        findings.append(_finding(
            "technology-disclosure", "Response headers disclose server technology", "disclosure", "info",
            "Some response headers identify server software or runtime details.",
            "; ".join(disclosures),
            "This information may help visitors fingerprint the deployment but does not establish that the software is vulnerable.",
            "Remove unnecessary product and version details where practical, while retaining headers required for operation.",
            "Configure the web server to omit optional product/version headers.",
            "Recheck the homepage response headers after configuration changes.",
            "OWASP Top 10 2021 A05: Security Misconfiguration", "CWE-200",
            confidence="high", status="informational_observation",
        ))
    else:
        _check(checks, "server-disclosure", "Technology disclosure", "pass", "No commonly identifying server headers were observed.")
    return checks, findings


def analyze_hsts(headers, is_https):
    if not is_https:
        return [
            {"id": "header-hsts", "title": "HTTP Strict Transport Security", "status": "not_tested",
             "evidence": "HSTS is only evaluated on HTTPS responses."}
        ], []
    value = (headers.get("strict-transport-security") or [""])[0].strip()
    max_age = re.search(r"(?:^|;)\s*max-age\s*=\s*(\d+)", value, re.IGNORECASE)
    if max_age and int(max_age.group(1)) > 0:
        return [
            {"id": "header-hsts", "title": "HTTP Strict Transport Security", "status": "pass",
             "evidence": "A positive HSTS max-age directive was present on the HTTPS response."}
        ], []
    is_missing = not value
    title = "HTTP Strict Transport Security is missing" if is_missing else "HTTP Strict Transport Security is disabled or misconfigured"
    evidence = "No Strict-Transport-Security header was observed on the HTTPS response." if is_missing else (
        "The Strict-Transport-Security header did not contain a positive max-age directive."
    )
    finding = _finding(
        "hsts-not-enforced", title, "https", "low",
        "The HTTPS homepage response did not enforce a positive HSTS max-age.",
        evidence,
        "Browsers are not instructed to prefer HTTPS for future visits after a successful secure connection.",
        "After confirming HTTPS works for all required subdomains, add a suitable HSTS policy and deploy it carefully.",
        "Strict-Transport-Security: max-age=31536000",
        "Confirm the header is returned over HTTPS and test subdomain coverage before enabling includeSubDomains.",
        "OWASP Top 10 2021 A02: Cryptographic Failures", "CWE-319",
    )
    return [
        {"id": "header-hsts", "title": "HTTP Strict Transport Security", "status": "finding",
         "evidence": evidence}
    ], [finding]


def analyze_cookies(set_cookie_headers, is_https):
    checks = []
    findings = []
    parsed_cookies = []

    for raw_header in set_cookie_headers:
        cookie = SimpleCookie()
        try:
            cookie.load(raw_header)
        except (CookieError, ValueError):
            continue
        parsed_cookies.extend(cookie.values())

    if not parsed_cookies:
        return [
            {"id": "cookies", "title": "Cookie security attributes", "status": "info",
             "evidence": "No parseable Set-Cookie headers were observed; cookie attributes were not applicable."}
        ], []

    attributes = (
        ("secure", "Secure", "medium", "CWE-614",
         "Without Secure, a cookie may be sent over an unencrypted HTTP connection.",
         "Mark cookies Secure and serve the site exclusively over HTTPS.",
         "Set-Cookie: session=…; Secure; HttpOnly; SameSite=Lax"),
        ("httponly", "HttpOnly", "low", "CWE-1004",
         "Without HttpOnly, client-side scripts may read a cookie if a separate script-injection issue exists.",
         "Mark authentication and session cookies HttpOnly unless client-side access is specifically required.",
         "Set-Cookie: session=…; Secure; HttpOnly; SameSite=Lax"),
        ("samesite", "SameSite", "low", "CWE-1275",
         "Without SameSite, browsers may send the cookie in more cross-site request contexts.",
         "Set an appropriate SameSite value and verify cross-site login or payment flows still work.",
         "Set-Cookie: session=…; Secure; HttpOnly; SameSite=Lax"),
    )
    for attribute, title, severity, cwe, impact, fix, example in attributes:
        missing_count = sum(not bool(cookie[attribute]) for cookie in parsed_cookies)
        if missing_count:
            _check(checks, f"cookie-{attribute}", f"Cookie {title}", "finding",
                   f"{missing_count} of {len(parsed_cookies)} observed cookies lack the attribute.")
        else:
            _check(checks, f"cookie-{attribute}", f"Cookie {title}", "pass",
                   f"All {len(parsed_cookies)} observed cookies include the attribute.")
            continue

        if missing_count:
            description = f"At least one of {len(parsed_cookies)} observed Set-Cookie headers lacked the {title} attribute."
            if attribute == "secure" and not is_https:
                description += " The homepage was served over HTTP."
            findings.append(_finding(
                f"cookie-missing-{attribute}", f"Cookie {title} attribute is missing", "cookies", severity,
                description,
                f"{missing_count} cookie(s) lacked {title}; cookie names and values are intentionally omitted.",
                impact,
                fix,
                example,
                "Inspect Set-Cookie flags in the browser's network tools; confirm no cookie values are exposed in reports.",
                "OWASP Top 10 2021 A05: Security Misconfiguration", cwe,
            ))
    return checks, findings


def analyze_mixed_content(body, content_type, is_https, truncated):
    if not is_https:
        return [
            {"id": "mixed-content", "title": "Mixed content references", "status": "not_tested",
             "evidence": "Mixed content is only evaluated for an HTTPS homepage."}
        ], []
    if "html" not in content_type.lower():
        return [
            {"id": "mixed-content", "title": "Mixed content references", "status": "not_tested",
             "evidence": "The homepage response was not identified as HTML."}
        ], []

    parser = _MixedContentParser()
    parser.feed(body.decode("utf-8", errors="replace"))

    if parser.references:
        finding = _finding(
            "mixed-content", "HTTP resource references found in HTTPS page", "mixed_content", "medium",
            "The homepage HTML contains resource attributes that reference plain HTTP URLs.",
            f"{parser.references} HTTP resource reference(s) were found in the inspected HTML; resource URLs were not fetched or recorded.",
            "Browsers may block or insecurely load some resources, which can affect page integrity or privacy.",
            "Update resource URLs to HTTPS or use secure relative URLs; verify each resource supports HTTPS.",
            "Use https:// for external resources and enforce HTTPS for first-party assets.",
            "Inspect the page source and browser console after updating resource references.",
            "OWASP Top 10 2021 A02: Cryptographic Failures", "CWE-319",
        )
        return [
            {"id": "mixed-content", "title": "Mixed content references", "status": "finding",
             "evidence": f"{parser.references} HTTP resource reference(s) were observed."}
        ], [finding]

    evidence = "No HTTP resource references were found in the inspected HTML."
    if truncated:
        evidence += " The response exceeded the inspection size limit, so later content was not inspected."
    return [
        {"id": "mixed-content", "title": "Mixed content references", "status": "pass",
         "evidence": evidence}
    ], []


def analyze_public_endpoint(path, response):
    title = f"Public {path} availability"
    if response is None:
        return {"id": f"public-{path}", "title": title, "status": "not_tested",
                "evidence": "Request budget or connection conditions prevented this check."}, None
    available = 200 <= response.status < 300
    status = "info" if available or response.status == 404 or response.status >= 300 else "pass"
    evidence = f"Returned HTTP {response.status}; response body and contents were not retained."
    finding = None
    if available:
        finding = _finding(
            f"public-{path}-available", f"{path} is publicly available", "disclosure", "info",
            f"The standard public {path} endpoint returned a successful response.",
            evidence,
            "This is an informational observation and is not a vulnerability by itself.",
            "Review the published file to ensure it contains only information intended for public access.",
            "No configuration change is required solely because this file is available.",
            f"Open the public {path} endpoint and review its contents yourself.",
            "Informational observation", "N/A", confidence="high", status="informational_observation",
        )
    return {
        "id": f"public-{path}",
        "title": title,
        "status": status,
        "evidence": evidence,
    }, finding


def build_summary(checks, findings):
    severity_counts = {severity: 0 for severity in SEVERITIES}
    for finding in findings:
        severity_counts[finding["severity"]] += 1
    penalty = sum(SCORE_PENALTIES[finding["severity"]] for finding in findings)
    return {
        "score": max(0, 100 - min(100, penalty)),
        "total_checks": len(checks),
        "passed_checks": sum(check["status"] == "pass" for check in checks),
        "failed_checks": sum(check["status"] == "finding" for check in checks),
        "severity_counts": severity_counts,
        "score_method": "Indicative score starts at 100 and subtracts 25/15/8/3/0 for each critical/high/medium/low/info finding; it is not a security guarantee.",
    }


def utc_timestamp():
    return datetime.now(timezone.utc).isoformat()
