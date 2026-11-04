"""Normalization rules shared by collection and export."""

from __future__ import annotations

from urllib.parse import urlsplit

from app.extractor import RESERVED_HOSTS, is_global_ip, registrable
from app.risk import band

EXPORT_TYPES = {"ipv4", "ipv6", "domain", "url", "email", "md5", "sha1", "sha256", "sha512"}
NETWORK_TYPES = {"ipv4", "ipv6", "domain", "url"}
HASH_TYPES = {"md5", "sha1", "sha256", "sha512"}


def host_of(ioc_type: str, normalized: str) -> str:
    if ioc_type == "url":
        return (urlsplit(normalized).hostname or "").lower()
    if ioc_type == "email" and "@" in normalized:
        return normalized.split("@", 1)[1].lower()
    if ioc_type == "domain":
        return normalized.lower()
    return ""


def is_exportable(ioc_type: str, normalized: str) -> bool:
    if ioc_type not in EXPORT_TYPES:
        return False
    if ioc_type in {"ipv4", "ipv6"}:
        return is_global_ip(normalized)
    host = host_of(ioc_type, normalized)
    if host and (host in RESERVED_HOSTS or registrable(host) in RESERVED_HOSTS):
        return False
    return True


def heuristic_severity(ioc_type: str, normalized: str) -> tuple[int, str]:
    if ioc_type in HASH_TYPES:
        score = 40
    elif ioc_type in {"ipv4", "ipv6"} and is_global_ip(normalized):
        score = 25
    elif ioc_type in {"domain", "url"}:
        score = 20
    elif ioc_type == "email":
        score = 15
    else:
        score = 5
    return score, band(score)
