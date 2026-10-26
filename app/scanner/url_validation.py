import ipaddress
import socket
from typing import Iterable, Set
from urllib.parse import urljoin, urlparse

ALLOWED_SCHEMES = {"http", "https"}
FORBIDDEN_HOST_SUFFIXES = (".localhost", "localhost")


def _is_restricted_ip(value: str) -> bool:
    try:
        address = ipaddress.ip_address(value)
    except ValueError:
        return True

    return (
        address.is_private
        or address.is_loopback
        or address.is_link_local
        or address.is_multicast
        or address.is_unspecified
        or address.is_reserved
        or not address.is_global
    )


def _resolve_public_addresses(hostname: str, port: int) -> Set[str]:
    try:
        infos = socket.getaddrinfo(hostname, port, proto=socket.IPPROTO_TCP)
    except socket.gaierror as exc:  # pragma: no cover - exercised through API validation
        raise ValueError(f"DNS resolution failed for '{hostname}'.") from exc

    addresses: Set[str] = set()
    for info in infos:
        sockaddr = info[4]
        if not sockaddr:
            continue
        ip_text = sockaddr[0]
        if ip_text:
            addresses.add(ip_text)

    if not addresses:
        raise ValueError(f"No reachable public IPs were resolved for '{hostname}'.")

    restricted = [ip for ip in addresses if _is_restricted_ip(ip)]
    if restricted and len(restricted) == len(addresses):
        raise ValueError(f"'{hostname}' resolves only to private or non-public IP ranges.")

    for ip_text in list(addresses):
        if _is_restricted_ip(ip_text):
            addresses.remove(ip_text)

    if not addresses:
        raise ValueError(f"'{hostname}' does not resolve to a public IP address.")

    return addresses


def validate_url(raw_url: str) -> str:
    if not isinstance(raw_url, str) or not raw_url.strip():
        raise ValueError("A valid HTTP or HTTPS URL is required.")

    candidate = raw_url.strip()
    if "//" not in candidate and "://" not in candidate:
        candidate = f"https://{candidate}"

    parsed = urlparse(candidate)
    if parsed.scheme.lower() not in ALLOWED_SCHEMES:
        raise ValueError("Only HTTP and HTTPS URLs are supported.")
    if parsed.username or parsed.password:
        raise ValueError("Embedded credentials in URLs are not allowed.")

    hostname = parsed.hostname
    if not hostname:
        raise ValueError("The URL does not include a valid hostname.")

    hostname = hostname.lower().rstrip(".")
    if hostname in FORBIDDEN_HOST_SUFFIXES or hostname.endswith(".localhost"):
        raise ValueError("Localhost and loopback destinations are blocked for security reasons.")

    try:
        ip = ipaddress.ip_address(hostname)
    except ValueError:
        ip = None

    if ip is not None:
        if _is_restricted_ip(str(ip)):
            raise ValueError("Only public IP addresses are allowed for scanning.")
    else:
        _resolve_public_addresses(hostname, parsed.port or 443 if parsed.scheme.lower() == "https" else 80)

    normalized = parsed._replace(netloc=parsed.netloc, scheme=parsed.scheme.lower())
    return normalized.geturl()


def validate_redirect_target(current_url: str, redirect_target: str) -> str:
    base = urlparse(current_url)
    next_url = urljoin(current_url, redirect_target)
    validated = validate_url(next_url)
    current_host = (base.hostname or "").lower()
    next_host = urlparse(validated).hostname or ""
    if current_host and current_host != next_host and current_host.endswith(".local"):
        raise ValueError("Redirects to local or private destinations are not allowed.")
    return validated


def resolve_public_addresses(raw_url: str) -> Set[str]:
    parsed = urlparse(validate_url(raw_url))
    host = parsed.hostname or ""
    port = parsed.port or (443 if parsed.scheme.lower() == "https" else 80)
    return _resolve_public_addresses(host, port)
