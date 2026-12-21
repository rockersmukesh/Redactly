import ipaddress
import re
import socket
from dataclasses import dataclass
from urllib.parse import urljoin, urlsplit, urlunsplit


class ScanURLValidationError(ValueError):
    pass


class ScanTargetDenied(PermissionError):
    pass


class ScannerNotConfigured(ScanTargetDenied):
    pass


@dataclass(frozen=True)
class ScanTarget:
    scheme: str
    hostname: str
    port: int

    @property
    def origin(self):
        return f"{self.scheme}://{self.hostname}"

    @property
    def url(self):
        return f"{self.origin}/"


def normalize_hostname(hostname):
    if not isinstance(hostname, str) or not hostname:
        raise ScanURLValidationError("Enter a valid website hostname.")
    try:
        normalized = hostname.rstrip(".").encode("idna").decode("ascii").lower()
    except UnicodeError as error:
        raise ScanURLValidationError("Enter a valid website hostname.") from error
    if not normalized:
        raise ScanURLValidationError("Enter a valid website hostname.")
    if len(normalized) > 253 or not all(
        re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label)
        for label in normalized.split(".")
    ):
        raise ScanURLValidationError("Enter a valid website hostname.")
    if "." not in normalized:
        raise ScanURLValidationError("Enter a fully qualified public website hostname.")
    try:
        ipaddress.ip_address(normalized)
    except ValueError:
        return normalized
    raise ScanURLValidationError("Enter a hostname, not a raw IP address.")


def _configured_hosts(allowed_hosts):
    if isinstance(allowed_hosts, str):
        values = allowed_hosts.split(",")
    else:
        values = allowed_hosts or []
    hosts = set()
    for value in values:
        value = value.strip()
        if not value:
            continue
        try:
            hosts.add(normalize_hostname(value))
        except ScanURLValidationError:
            continue
    return hosts


def resolve_public_addresses(hostname, port):
    try:
        records = socket.getaddrinfo(hostname, port, type=socket.SOCK_STREAM)
    except OSError as error:
        raise ScanTargetDenied("The website hostname could not be resolved.") from error

    addresses = []
    for record in records:
        try:
            address = ipaddress.ip_address(record[4][0])
        except ValueError as error:
            raise ScanTargetDenied("The hostname resolved to an invalid address.") from error
        if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped:
            address = address.ipv4_mapped
        if (not address.is_global or address.is_private or address.is_loopback
                or address.is_link_local or address.is_reserved or address.is_multicast):
            raise ScanTargetDenied("The website resolves to a non-public or reserved network address.")
        if str(address) not in addresses:
            addresses.append(str(address))

    if not addresses:
        raise ScanTargetDenied("The website did not resolve to a public address.")
    return addresses


def validate_scan_target(raw_url, allowed_hosts):
    if not isinstance(raw_url, str) or not raw_url.strip() or len(raw_url) > 2048:
        raise ScanURLValidationError("Enter a website URL up to 2,048 characters long.")
    if any(ord(char) < 32 for char in raw_url):
        raise ScanURLValidationError("The website URL contains unsupported control characters.")

    try:
        parsed = urlsplit(raw_url.strip())
        port = parsed.port
    except ValueError as error:
        raise ScanURLValidationError("The website URL is malformed.") from error

    if parsed.scheme.lower() not in ("http", "https") or not parsed.netloc:
        raise ScanURLValidationError("Use a complete HTTP or HTTPS website URL.")
    if parsed.username is not None or parsed.password is not None:
        raise ScanURLValidationError("URLs containing usernames or passwords are not accepted.")
    if parsed.query or parsed.fragment or parsed.path not in ("", "/"):
        raise ScanURLValidationError("Enter the website origin only, without a path, query, or fragment.")

    try:
        hostname = normalize_hostname(parsed.hostname or "")
    except ScanURLValidationError:
        raise
    expected_port = 443 if parsed.scheme.lower() == "https" else 80
    if port not in (None, expected_port):
        raise ScanURLValidationError("Only the standard HTTP and HTTPS ports are supported.")

    hosts = _configured_hosts(allowed_hosts)
    if not hosts:
        raise ScannerNotConfigured(
            "Website scanning is disabled until an authorized domain is added to SCANNER_ALLOWED_HOSTS."
        )
    if hostname not in hosts:
        raise ScanTargetDenied("This hostname is not in the server's authorized scan allowlist.")

    target = ScanTarget(parsed.scheme.lower(), hostname, expected_port)
    resolve_public_addresses(target.hostname, target.port)
    return target


def validate_redirect(current_url, location, expected_hostname):
    if not location or len(location) > 2048 or any(ord(char) < 32 for char in location):
        raise ScanTargetDenied("The website returned an invalid redirect; it was not followed.")

    redirected = urlsplit(urljoin(current_url, location))
    if redirected.scheme.lower() not in ("http", "https") or not redirected.hostname:
        raise ScanTargetDenied("The website returned an unsupported redirect; it was not followed.")
    if redirected.username is not None or redirected.password is not None or redirected.query:
        raise ScanTargetDenied("The website returned a redirect with credentials or a query; it was not followed.")

    try:
        hostname = normalize_hostname(redirected.hostname)
        port = redirected.port
    except ValueError as error:
        raise ScanTargetDenied("The website returned an invalid redirect; it was not followed.") from error
    if hostname != expected_hostname:
        raise ScanTargetDenied("Cross-host redirects are not followed by this scanner.")
    expected_port = 443 if redirected.scheme.lower() == "https" else 80
    if port not in (None, expected_port):
        raise ScanTargetDenied("Redirects to non-standard ports are not followed.")

    resolve_public_addresses(hostname, expected_port)
    path = redirected.path or "/"
    return urlunsplit((redirected.scheme.lower(), hostname, path, "", ""))
