"""Remove credential material and criminal-site links before anything is stored."""

from __future__ import annotations

import re

ONION_RE = re.compile(r"https?://[^\s]*\.onion[^\s]*", re.IGNORECASE)
EMAIL_RE = re.compile(r"\b([A-Za-z0-9._%+\-]{1,64})@([A-Za-z0-9.\-]+\.[A-Za-z]{2,24})\b")
CRED_PAIR_RE = re.compile(
    r"\b[A-Za-z0-9._%+\-]{1,64}@[A-Za-z0-9.\-]+\.[A-Za-z]{2,24}\s*[:|;]\s*\S{3,}"
)
USERPASS_RE = re.compile(r"(?im)^[^\s:]{1,64}:[^\s:]{4,}\s*$")
PASSWORD_FIELD_RE = re.compile(r"(?i)\b(password|passwd|secret)\b\s*[:=]\s*\S+")
FORBIDDEN_KEYS = {"password", "passwd", "secret", "cookie", "authorization", "set-cookie"}


def strip_onions(text: str) -> str:
    return ONION_RE.sub("[onion link removed]", text or "")


def redact(text: str) -> str:
    """Keep domains and counts. Drop passwords, combo lists, and onion URLs."""
    cleaned = strip_onions(text or "")
    cleaned = CRED_PAIR_RE.sub("[redacted credential]", cleaned)
    cleaned = USERPASS_RE.sub("[redacted credential]", cleaned)
    cleaned = PASSWORD_FIELD_RE.sub(r"\1=[redacted]", cleaned)
    cleaned = EMAIL_RE.sub(lambda match: "***@" + match.group(2).lower(), cleaned)
    return cleaned


def safe_url(url: str) -> str:
    """Allow only public http(s) references. Onion and non-http links are dropped."""
    value = (url or "").strip()
    if not value.lower().startswith(("http://", "https://")):
        return ""
    if ".onion" in value.lower():
        return ""
    return value[:1000]


def scrub_mapping(payload: dict) -> dict:
    clean = {}
    for key, value in payload.items():
        if str(key).lower() in FORBIDDEN_KEYS:
            continue
        if isinstance(value, str):
            clean[key] = redact(value)
        else:
            clean[key] = value
    return clean
