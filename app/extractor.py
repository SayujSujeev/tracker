"""Indicator extraction with defang handling, hash-length priority, and deduplication."""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass
from urllib.parse import urlsplit, urlunsplit

from app.redact import EMAIL_RE

TLDS = {
    "com", "net", "org", "info", "biz", "xyz", "top", "site", "online", "io", "ai", "co",
    "uk", "ae", "sa", "kw", "qa", "bh", "om", "jo", "eg", "ma", "eu", "de", "fr", "nl",
    "ru", "cn", "app", "dev", "cloud", "gov", "mil", "bank", "shop", "store", "tech",
    "me", "tv", "cc", "us", "tr", "cy", "gr", "in", "pro", "mobi",
}
MULTI_TLDS = {
    "com.kw", "com.sa", "com.eg", "com.bh", "com.om", "com.qa", "com.jo", "co.uk",
    "com.au", "co.ae", "gov.ae", "gov.sa", "net.sa", "org.sa", "com.tr",
}
RESERVED_HOSTS = {
    "example.com", "example.org", "example.net", "example.edu", "localhost",
    "localhost.localdomain", "invalid", "test",
}
HASH_LENGTHS = {32: "md5", 40: "sha1", 64: "sha256", 128: "sha512"}

URL_RE = re.compile(r"https?://[^\s<>'\"\)\]]+", re.IGNORECASE)
IPV4_RE = re.compile(
    r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b"
)
IPV6_RE = re.compile(r"\b(?:[0-9a-f]{0,4}:){2,7}[0-9a-f]{0,4}\b", re.IGNORECASE)
DOMAIN_RE = re.compile(
    r"\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:[a-z]{2,24})\b",
    re.IGNORECASE,
)
CVE_RE = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.IGNORECASE)
HASH_RE = re.compile(r"\b[a-fA-F0-9]{32,128}\b")
YARA_RE = re.compile(r"(?im)^\s*rule\s+([A-Za-z_][A-Za-z0-9_]{0,80})\b")


@dataclass(frozen=True)
class Indicator:
    ioc_type: str
    value: str
    normalized: str


def refang(text: str) -> str:
    value = text or ""
    value = re.sub(r"hxxps", "https", value, flags=re.IGNORECASE)
    value = re.sub(r"hxxp", "http", value, flags=re.IGNORECASE)
    value = re.sub(r"\s*[\[\(\{]\s*\.\s*[\]\)\}]\s*", ".", value)
    value = value.replace("[.]", ".").replace("(.)", ".").replace("{.}", ".")
    value = re.sub(r"\[:\]", ":", value)
    return value


def is_global_ip(value: str) -> bool:
    try:
        return bool(ipaddress.ip_address(value).is_global)
    except ValueError:
        return False


def registrable(host: str) -> str:
    host = (host or "").lower().strip(".")
    if host.startswith("www."):
        host = host[4:]
    parts = host.split(".")
    if len(parts) >= 3 and ".".join(parts[-2:]) in MULTI_TLDS:
        return ".".join(parts[-3:])
    if len(parts) >= 2:
        return ".".join(parts[-2:])
    return host


def _accepted_domain(host: str) -> bool:
    host = host.lower().strip(".")
    if host.startswith("www."):
        host = host[4:]
    if not host or len(host) > 253 or ".." in host:
        return False
    parts = host.split(".")
    if any(len(part) == 0 or len(part) > 63 for part in parts):
        return False
    if parts[-1] not in TLDS:
        return False
    tail2 = ".".join(parts[-2:])
    if len(parts) >= 3 and tail2 in MULTI_TLDS:
        return True
    if parts[-1] in TLDS and not all(part.isdigit() for part in parts[:-1]):
        return True
    return False


def _hostname_denied(host: str, deny_hosts: set[str]) -> bool:
    host = host.lower().strip(".").removeprefix("www.")
    if host in RESERVED_HOSTS or registrable(host) in RESERVED_HOSTS:
        return True
    for denied in deny_hosts:
        denied = denied.lower().strip(".").removeprefix("www.")
        if not denied:
            continue
        if host == denied or host.endswith("." + denied) or denied.endswith("." + host):
            return True
    return False


def _mask(text: str, start: int, end: int) -> str:
    return text[:start] + (" " * (end - start)) + text[end:]


def _normalize_url(url: str) -> str:
    cleaned = url.rstrip(".,;:!?")
    parts = urlsplit(cleaned)
    host = (parts.hostname or "").lower()
    if not host:
        return cleaned.lower()
    netloc = host
    if parts.port:
        netloc = f"{host}:{parts.port}"
    path = parts.path or ""
    query = f"?{parts.query}" if parts.query else ""
    return urlunsplit((parts.scheme.lower(), netloc, path, parts.query, ""))


def _add(found: dict[tuple[str, str], Indicator], ioc_type: str, value: str, normalized: str) -> None:
    normalized = normalized.strip()
    value = value.strip()
    if not normalized or len(normalized) > 1000:
        return
    found[(ioc_type, normalized)] = Indicator(ioc_type, value[:1000], normalized)


def _name_in_text(text: str, name: str) -> bool:
    if not name:
        return False
    if len(name) < 5:
        pattern = (
            rf"\b{re.escape(name)}\b.{{0,40}}\bransomware\b"
            rf"|\bransomware\b.{{0,40}}\b{re.escape(name)}\b"
        )
        return re.search(pattern, text, flags=re.IGNORECASE | re.DOTALL) is not None
    return re.search(rf"(?<!\w){re.escape(name)}(?!\w)", text, flags=re.IGNORECASE) is not None


def extract_iocs(
    text: str,
    *,
    deny_hosts: set[str] | None = None,
    malware: list[str] | None = None,
    actors: list[str] | None = None,
) -> list[Indicator]:
    deny = {item.lower() for item in (deny_hosts or set())}
    raw = refang(text or "")
    found: dict[tuple[str, str], Indicator] = {}
    masked = raw

    for match in URL_RE.finditer(masked):
        value = match.group(0).rstrip(".,;:!?")
        parts = urlsplit(value)
        host = (parts.hostname or "").lower()
        if not host or _hostname_denied(host, deny) or not _accepted_domain(host):
            continue
        _add(found, "url", value, _normalize_url(value))
        domain = host.removeprefix("www.")
        if _accepted_domain(domain) and not _hostname_denied(domain, deny):
            _add(found, "domain", domain, domain.lower())
        masked = _mask(masked, match.start(), match.end())

    for match in EMAIL_RE.finditer(masked):
        email = match.group(0).lower()
        domain = match.group(2).lower()
        if _hostname_denied(domain, deny) or domain in RESERVED_HOSTS:
            continue
        _add(found, "email", email, email)
        if _accepted_domain(domain) and not _hostname_denied(domain, deny):
            _add(found, "domain", domain, domain)
        masked = _mask(masked, match.start(), match.end())

    for match in HASH_RE.finditer(masked):
        token = match.group(0).lower()
        ioc_type = HASH_LENGTHS.get(len(token))
        if not ioc_type:
            continue
        _add(found, ioc_type, token, token)
        masked = _mask(masked, match.start(), match.end())

    for match in CVE_RE.finditer(masked):
        cve = match.group(0).upper()
        _add(found, "cve", cve, cve)
        masked = _mask(masked, match.start(), match.end())

    for match in IPV4_RE.finditer(masked):
        value = match.group(0)
        try:
            ipaddress.IPv4Address(value)
        except ValueError:
            continue
        _add(found, "ipv4", value, value)
        masked = _mask(masked, match.start(), match.end())

    for match in IPV6_RE.finditer(masked):
        value = match.group(0)
        try:
            normalized = ipaddress.IPv6Address(value).compressed
        except ValueError:
            continue
        _add(found, "ipv6", value, normalized)
        masked = _mask(masked, match.start(), match.end())

    for match in DOMAIN_RE.finditer(masked):
        host = match.group(0).lower().strip(".").removeprefix("www.")
        if not _accepted_domain(host) or _hostname_denied(host, deny):
            continue
        _add(found, "domain", host, host)

    for match in YARA_RE.finditer(raw):
        name = match.group(1)
        _add(found, "yara", name, name.lower())

    for name in malware or []:
        if _name_in_text(raw, name):
            _add(found, "malware_family", name, name.lower())
    for name in actors or []:
        if _name_in_text(raw, name):
            _add(found, "threat_actor", name, name.lower())

    return list(found.values())
