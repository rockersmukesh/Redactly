import http.client
import ipaddress
import socket
import ssl
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Optional
from urllib.parse import urlsplit

from .url_validator import ScanTargetDenied, resolve_public_addresses, validate_redirect


MAX_REQUESTS_PER_SCAN = 6
MAX_RESPONSE_BYTES = 512 * 1024
CONNECT_TIMEOUT_SECONDS = 3
READ_TIMEOUT_SECONDS = 4
REQUEST_INTERVAL_SECONDS = 0.5
REDIRECT_STATUSES = {301, 302, 303, 307, 308}


class ScanConnectionError(RuntimeError):
    pass


class ScanTimeoutError(ScanConnectionError):
    pass


class TLSCertificateError(ScanConnectionError):
    def __init__(self, verify_message):
        self.verify_message = verify_message
        super().__init__("The HTTPS certificate could not be verified.")


class ScanRequestLimitError(ScanConnectionError):
    pass


@dataclass
class SafeResponse:
    status: int
    headers: dict
    body: bytes
    truncated: bool
    final_url: str
    tls: Optional[dict]
    redirects: list
    redirect_blocked: Optional[str] = None


class RequestBudget:
    def __init__(self, limit=MAX_REQUESTS_PER_SCAN):
        self.limit = limit
        self.used = 0

    def acquire(self):
        if self.used >= self.limit:
            raise ScanRequestLimitError("The scan reached its strict request limit.")
        if self.used:
            time.sleep(REQUEST_INTERVAL_SECONDS)
        self.used += 1


def _socket_for_address(address, port, timeout):
    parsed = ipaddress.ip_address(address)
    family = socket.AF_INET6 if parsed.version == 6 else socket.AF_INET
    sock = socket.socket(family, socket.SOCK_STREAM)
    sock.settimeout(timeout)
    destination = (address, port, 0, 0) if family == socket.AF_INET6 else (address, port)
    try:
        sock.connect(destination)
        sock.settimeout(READ_TIMEOUT_SECONDS)
        return sock
    except OSError:
        sock.close()
        raise


class _PinnedHTTPConnection(http.client.HTTPConnection):
    def __init__(self, hostname, address, port, timeout):
        super().__init__(hostname, port=port, timeout=timeout)
        self._pinned_address = address

    def connect(self):
        self.sock = _socket_for_address(self._pinned_address, self.port, self.timeout)


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    def __init__(self, hostname, address, port, timeout, context):
        super().__init__(hostname, port=port, timeout=timeout, context=context)
        self._pinned_address = address

    def connect(self):
        raw_socket = _socket_for_address(self._pinned_address, self.port, self.timeout)
        try:
            self.sock = self._context.wrap_socket(raw_socket, server_hostname=self.host)
        except (OSError, ssl.SSLError, ValueError):
            raw_socket.close()
            raise


def _certificate_details(connection):
    sock = connection.sock
    if not sock:
        return None
    certificate = sock.getpeercert()
    issuer = None
    for group in certificate.get("issuer", ()):
        for key, value in group:
            if key == "commonName":
                issuer = value[:120]
                break
        if issuer:
            break
    expiry_timestamp = ssl.cert_time_to_seconds(certificate["notAfter"])
    expiry = datetime.fromtimestamp(expiry_timestamp, timezone.utc).isoformat()
    return {
        "protocol": sock.version(),
        "issuer": issuer,
        "expires_at": expiry,
    }


def _request_once(url, budget):
    parsed = urlsplit(url)
    port = 443 if parsed.scheme == "https" else 80
    addresses = resolve_public_addresses(parsed.hostname, port)
    budget.acquire()

    connection = None
    try:
        if parsed.scheme == "https":
            context = ssl.create_default_context()
            context.minimum_version = ssl.TLSVersion.TLSv1_2
            connection = _PinnedHTTPSConnection(
                parsed.hostname, addresses[0], port, CONNECT_TIMEOUT_SECONDS, context
            )
        else:
            connection = _PinnedHTTPConnection(
                parsed.hostname, addresses[0], port, CONNECT_TIMEOUT_SECONDS
            )

        request_path = parsed.path or "/"
        connection.request("GET", request_path, headers={
            "Accept": "text/html,application/xhtml+xml,*/*;q=0.1",
            "Accept-Encoding": "identity",
            "User-Agent": "Redactly-Safe-Site-Check/1.0",
            "Connection": "close",
        })
        response = connection.getresponse()
        tls = _certificate_details(connection) if parsed.scheme == "https" else None
        response_headers = {}
        for name, value in response.getheaders()[:60]:
            key = name.lower()
            limit = 2048 if key == "set-cookie" else 512
            response_headers.setdefault(key, []).append(value[:limit])
        body = response.read(MAX_RESPONSE_BYTES + 1)
        truncated = len(body) > MAX_RESPONSE_BYTES
        return SafeResponse(
            status=response.status,
            headers=response_headers,
            body=body[:MAX_RESPONSE_BYTES],
            truncated=truncated,
            final_url=url,
            tls=tls,
            redirects=[],
        )
    except ssl.SSLCertVerificationError as error:
        raise TLSCertificateError(getattr(error, "verify_message", "")) from error
    except (socket.timeout, TimeoutError) as error:
        raise ScanTimeoutError("The website did not respond within the safe timeout.") from error
    except ScanConnectionError:
        raise
    except (OSError, ssl.SSLError, http.client.HTTPException) as error:
        raise ScanConnectionError("The website could not be checked safely.") from error
    finally:
        if connection:
            connection.close()


def fetch_same_host(url, hostname, budget, max_redirects=2):
    current_url = url
    redirects = []
    for redirect_count in range(max_redirects + 1):
        response = _request_once(current_url, budget)
        location = (response.headers.get("location") or [None])[0]
        if response.status not in REDIRECT_STATUSES or not location:
            response.final_url = current_url
            response.redirects = redirects
            return response
        if redirect_count >= max_redirects:
            response.final_url = current_url
            response.redirects = redirects
            response.redirect_blocked = "The safe redirect limit was reached."
            return response
        try:
            next_url = validate_redirect(current_url, location, hostname)
        except ScanTargetDenied:
            response.final_url = current_url
            response.redirects = redirects
            response.redirect_blocked = "A redirect target failed same-host or public-address validation."
            return response
        if (urlsplit(current_url).scheme == "https"
                and urlsplit(next_url).scheme == "http"):
            response.final_url = current_url
            response.redirects = redirects
            response.redirect_blocked = "https_downgrade"
            return response
        redirects.append({
            "status": response.status,
            "from_scheme": urlsplit(current_url).scheme,
            "to_scheme": urlsplit(next_url).scheme,
        })
        current_url = next_url

    raise ScanConnectionError("The website redirect chain could not be checked safely.")


def fetch_once_same_host(url, hostname, budget):
    parsed = urlsplit(url)
    if parsed.hostname != hostname:
        raise ScanTargetDenied("Only the authorized hostname may be requested.")
    return _request_once(url, budget)
