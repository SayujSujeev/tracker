"""Brand mention confidence. Short or ambiguous names do not open an incident on their own."""

from __future__ import annotations

import re
from dataclasses import dataclass

from app.models import Brand
from app.redact import redact


@dataclass
class BrandHit:
    brand: Brand
    confidence: float
    snippet: str


def _snippet(text: str, index: int) -> str:
    start = max(0, index - 80)
    end = min(len(text), index + 120)
    return redact(text[start:end])[:240]


def match_brands(brands: list[Brand], text: str, *, threat: bool) -> list[BrandHit]:
    hits: list[BrandHit] = []
    body = text or ""
    lowered = body.lower()
    for brand in brands:
        if not brand.active:
            continue
        confidence = 0.0
        index = -1
        for domain in brand.official_domains or []:
            found = lowered.find(domain.lower())
            if found >= 0:
                confidence = 0.95
                index = found
                break
        if confidence == 0:
            for keyword in brand.keywords or []:
                flags = 0 if brand.case_sensitive else re.IGNORECASE
                match = re.search(rf"(?<!\w){re.escape(keyword)}(?!\w)", body, flags)
                if not match:
                    continue
                index = match.start()
                if len(keyword) >= 6 and not brand.case_sensitive:
                    confidence = 0.84
                elif len(keyword) >= 6:
                    confidence = 0.8
                else:
                    confidence = 0.45
                break
        if confidence == 0:
            continue
        if confidence < 0.7 and threat:
            confidence = 0.78
        hits.append(BrandHit(brand=brand, confidence=confidence, snippet=_snippet(body, max(index, 0))))
    hits.sort(key=lambda item: item.confidence, reverse=True)
    return hits
