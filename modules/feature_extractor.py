"""Static/lexical URL feature extractor for PHISHGUARD.

Important: This module NEVER makes HTTP/HTTPS requests to submitted URLs.
All checks are performed locally using string parsing, regex, and ipaddress.
"""

import ipaddress
import re
from urllib.parse import urlparse

import config

# Explicit scheme patterns so schemeless hosts (e.g., example.com:8080/login)
# are NOT mistaken for non-HTTP schemes like javascript: or data:.
EXPLICIT_SCHEME_RE = re.compile(r"^[a-zA-Z][a-zA-Z0-9+.-]*://")
NON_HTTP_SCHEME_RE = re.compile(
    r"^(javascript|file|data|ftp|mailto|tel|vbscript|blob|about):",
    re.IGNORECASE,
)


def _normalize_url(raw_url: str) -> tuple[str, str | None]:
    """Normalize URL input without mutating explicit non-HTTP schemes.

    Returns (normalized_url, scheme_error).
    """
    cleaned = raw_url.strip()
    if not cleaned:
        return "", "URL cannot be empty."

    # 1. Reject explicit non-HTTP schemes before any normalization.
    if EXPLICIT_SCHEME_RE.match(cleaned):
        scheme = cleaned.split("://", 1)[0].lower()
        if scheme not in {"http", "https"}:
            return cleaned, f"Unsupported URL scheme '{scheme}'. Only HTTP and HTTPS are allowed."
        return cleaned, None

    # 2. Reject scheme-less dangerous/non-web prefixes (e.g., javascript:alert(1), data:text/html,...).
    non_http_match = NON_HTTP_SCHEME_RE.match(cleaned)
    if non_http_match:
        scheme = non_http_match.group(1).lower()
        return cleaned, f"Unsupported URL scheme '{scheme}'. Only HTTP and HTTPS are allowed."

    # 3. Otherwise, treat as a schemeless host/path (including ports like example.com:8080).
    return f"http://{cleaned}", None


def _is_ip_address(hostname: str) -> bool:
    """Return True if hostname is a valid IPv4 or IPv6 address."""
    if not hostname:
        return False

    # Strip brackets for IPv6 literals like [2001:db8::1]
    host = hostname.strip("[]")
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def _count_subdomains(hostname: str, is_ip: bool) -> int:
    """Estimate subdomain count for domain names (0 for IP addresses)."""
    if not hostname or is_ip:
        return 0

    parts = [part for part in hostname.split(".") if part]
    if len(parts) <= 2:
        return 0

    # Beginner-friendly heuristic: subtract main domain + TLD (e.g., a.b.example.com -> 2)
    return len(parts) - 2


def _find_suspicious_keywords(url_lower: str) -> list[str]:
    """Return unique suspicious keywords found anywhere in the URL."""
    matches = []
    for keyword in config.SUSPICIOUS_KEYWORDS:
        if keyword in url_lower:
            matches.append(keyword)
    return matches


def _find_suspicious_characters(raw_url: str, path_and_query: str) -> dict:
    """Detect characters commonly abused in phishing/redirect tricks."""
    at_symbol = "@" in raw_url
    double_slash_in_path = "//" in path_and_query
    hyphen_count = raw_url.count("-")
    percent_encoding_count = len(re.findall(r"%[0-9a-fA-F]{2}", raw_url))

    return {
        "has_at_symbol": at_symbol,
        "double_slash_in_path": double_slash_in_path,
        "hyphen_count": hyphen_count,
        "percent_encoding_count": percent_encoding_count,
    }


def _has_high_risk_tld(hostname: str, is_ip: bool) -> str | None:
    """Return matching high-risk TLD if present, otherwise None."""
    if not hostname or is_ip:
        return None

    host_lower = hostname.lower()
    for tld in config.HIGH_RISK_TLDS:
        if host_lower.endswith(tld):
            return tld
    return None


def extract_url_features(raw_url: str) -> dict:
    """Extract lexical features from a URL without contacting the network.

    Returns a dictionary containing `is_valid`, `error`, `normalized_url`,
    and a `features` payload (or None if invalid).
    """
    if not isinstance(raw_url, str) or not raw_url.strip():
        return {
            "is_valid": False,
            "error": "URL cannot be empty.",
            "normalized_url": "",
            "features": None,
        }

    normalized_url, scheme_error = _normalize_url(raw_url)
    if scheme_error:
        return {
            "is_valid": False,
            "error": scheme_error,
            "normalized_url": normalized_url,
            "features": None,
        }

    parsed = urlparse(normalized_url)

    # Double-check scheme after parsing
    if parsed.scheme.lower() not in {"http", "https"}:
        return {
            "is_valid": False,
            "error": f"Unsupported URL scheme '{parsed.scheme}'. Only HTTP and HTTPS are allowed.",
            "normalized_url": normalized_url,
            "features": None,
        }

    hostname = (parsed.hostname or "").lower()
    if not hostname:
        return {
            "is_valid": False,
            "error": "Could not extract a valid hostname from the URL.",
            "normalized_url": normalized_url,
            "features": None,
        }

    # Validate port if one was provided (e.g., example.com:8080)
    try:
        port = parsed.port
    except ValueError:
        return {
            "is_valid": False,
            "error": "Invalid port number in URL.",
            "normalized_url": normalized_url,
            "features": None,
        }

    # Basic sanity check: domains should contain a dot or be a valid IP
    is_ip = _is_ip_address(hostname)
    if not is_ip and "." not in hostname:
        return {
            "is_valid": False,
            "error": "Hostname must be a valid domain name or IP address.",
            "normalized_url": normalized_url,
            "features": None,
        }

    path_and_query = f"{parsed.path}{('?' + parsed.query) if parsed.query else ''}"
    char_features = _find_suspicious_characters(normalized_url, path_and_query)
    matched_keywords = _find_suspicious_keywords(normalized_url.lower())
    high_risk_tld = _has_high_risk_tld(hostname, is_ip)

    features = {
        "original_url": raw_url.strip(),
        "scheme": parsed.scheme.lower(),
        "is_https": parsed.scheme.lower() == "https",
        "hostname": hostname,
        "port": port,
        "url_length": len(normalized_url),
        "hostname_length": len(hostname),
        "uses_ip_address": is_ip,
        "subdomain_count": _count_subdomains(hostname, is_ip),
        "is_url_shortener": hostname in config.URL_SHORTENERS,
        "suspicious_keywords": matched_keywords,
        "suspicious_keyword_count": len(matched_keywords),
        "high_risk_tld": high_risk_tld,
        "has_at_symbol": char_features["has_at_symbol"],
        "double_slash_in_path": char_features["double_slash_in_path"],
        "hyphen_count": char_features["hyphen_count"],
        "percent_encoding_count": char_features["percent_encoding_count"],
        "path_length": len(parsed.path),
        "query_length": len(parsed.query),
    }

    return {
        "is_valid": True,
        "error": None,
        "normalized_url": normalized_url,
        "features": features,
    }