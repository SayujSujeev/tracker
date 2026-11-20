"""Defensive lookalike generation. This does not register domains or build phishing pages."""

from __future__ import annotations

import re
from dataclasses import dataclass

BAIT_WORDS = (
    "login",
    "secure",
    "security",
    "verify",
    "account",
    "password",
    "vpn",
    "sso",
    "update",
    "support",
    "gift-card",
    "giftcard",
    "wallet",
    "o365",
    "office365",
)
BAIT_TEMPLATES = (
    "{label}-login.com",
    "{label}-secure-login.com",
    "{label}-security-check.com",
    "{label}-vpn-login.com",
    "{label}-verify.com",
    "{label}-account.com",
    "{label}-sso.com",
    "{label}-update.com",
    "login-{label}.com",
    "secure-{label}.com",
    "{label}-rewards-login.com",
    "{label}-gift-card.com",
    "support-{label}.com",
)


@dataclass(frozen=True)
class Classification:
    classification: str
    confidence: float
    reason: str


def brand_label(name: str, domains: list[str]) -> str:
    for domain in domains:
        host = domain.lower().split("/")[0]
        label = host.split(".")[0]
        if label and label not in {"www", "shop", "store"}:
            return re.sub(r"[^a-z0-9]", "", label)
    compact = re.sub(r"[^a-z0-9]", "", (name or "").lower())
    return compact[:24]


def levenshtein(left: str, right: str) -> int:
    if left == right:
        return 0
    if not left:
        return len(right)
    if not right:
        return len(left)
    previous = list(range(len(right) + 1))
    for i, lch in enumerate(left, start=1):
        current = [i]
        for j, rch in enumerate(right, start=1):
            insert = current[j - 1] + 1
            delete = previous[j] + 1
            replace = previous[j - 1] + (lch != rch)
            current.append(min(insert, delete, replace))
        previous = current
    return previous[-1]


def _edits(label: str) -> list[str]:
    if len(label) < 4 or len(label) > 16:
        return []
    variants = set()
    alphabet = "abcdefghijklmnopqrstuvwxyz0123456789"
    for index in range(len(label)):
        variants.add(label[:index] + label[index + 1 :])
        if index < len(label) - 1:
            swapped = list(label)
            swapped[index], swapped[index + 1] = swapped[index + 1], swapped[index]
            variants.add("".join(swapped))
    for index, char in enumerate(label):
        if char == "o":
            variants.add(label[:index] + "0" + label[index + 1 :])
        if char == "l":
            variants.add(label[:index] + "1" + label[index + 1 :])
        if char == "m" and index > 0:
            variants.add(label[: index - 1] + "rn" + label[index + 1 :])
    variants.discard(label)
    variants.discard("")
    # Keep the generator bounded. Homoglyph and omission first, then a few substitutions.
    ordered = sorted(variants, key=lambda item: (abs(len(item) - len(label)), item))
    extra = []
    for index in range(min(len(label), 4)):
        extra.append(label[:index] + "l" + label[index + 1 :] if label[index] != "l" else label)
        extra.append(label[:index] + alphabet[index % len(alphabet)] + label[index:])
    return (ordered + extra)[:12]


def generate_candidates(name: str, domains: list[str], *, limit: int = 40) -> list[str]:
    label = brand_label(name, domains)
    if len(label) < 2:
        return []
    official = {item.lower().removeprefix("www.") for item in domains}
    candidates: list[str] = []
    seen = set(official)
    for template in BAIT_TEMPLATES:
        value = template.format(label=label)
        if value not in seen:
            seen.add(value)
            candidates.append(value)
    tlds = []
    for domain in domains:
        parts = domain.lower().split(".")
        if len(parts) >= 2:
            tlds.append("." + ".".join(parts[1:]))
    for tld in dict.fromkeys(tlds + [".net", ".org", ".info", ".shop", ".store", ".ae", ".sa", ".com.kw", ".com.sa", ".co.ae"]):
        value = label + tld
        if value not in seen:
            seen.add(value)
            candidates.append(value)
    for edited in _edits(label):
        value = f"{edited}.com"
        if value not in seen:
            seen.add(value)
            candidates.append(value)
    app_names = [f"{name} Rewards Login", f"{name} Secure Account"]
    # App titles are returned separately by the caller. Domain list stays domains.
    del app_names
    return candidates[:limit]


def app_watch_titles(name: str) -> list[str]:
    return [f"{name} Rewards Login", f"{name} Secure Account"]


def _contains_label(host: str, label: str) -> bool:
    if not label or len(label) < 2:
        return False
    compact = re.sub(r"[^a-z0-9]", "", host.lower())
    return label in compact


def _sld(host: str) -> str:
    parts = host.lower().strip(".").split(".")
    if not parts:
        return ""
    return re.sub(r"[^a-z0-9]", "", parts[0])


def classify_domain(
    domain: str,
    *,
    brand_name: str,
    official_domains: list[str],
    reputation: dict | None = None,
) -> Classification:
    host = domain.lower().strip().strip(".").removeprefix("www.")
    official = {item.lower().strip().removeprefix("www.") for item in official_domains}
    if host in official or any(host.endswith("." + item) for item in official):
        return Classification("legitimate", 1.0, "Matches a domain on the brand registry.")
    label = brand_label(brand_name, official_domains)
    bait = any(word in host for word in BAIT_WORDS)
    contains = _contains_label(host, label)
    distance = levenshtein(label, _sld(host)) if label else 99
    malicious = int((reputation or {}).get("malicious") or 0)
    if malicious >= 1 and (contains or bait or distance <= 1):
        confidence = min(0.99, 0.82 + min(malicious, 10) / 100)
        return Classification(
            "malicious",
            confidence,
            f"A reputation source reported {malicious} malicious detection(s) on a brand-like domain.",
        )
    if contains and bait:
        return Classification(
            "suspicious",
            0.78,
            "The brand label is combined with a credential-bait word. No reputation source has confirmed it.",
        )
    if label and distance == 1:
        return Classification(
            "suspicious",
            0.66,
            "The registered label is one character away from the brand label.",
        )
    if contains:
        return Classification(
            "suspicious",
            0.55,
            "The domain contains the brand label without a bait keyword or reputation hit.",
        )
    return Classification(
        "suspicious",
        0.4,
        "Generated as a lookalike candidate. Review before any enforcement action.",
    )
