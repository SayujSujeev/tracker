"""MENA, industry, and threat-language tagging."""

from __future__ import annotations

import re
from dataclasses import dataclass

MENA_COUNTRIES = [
    "UAE",
    "Saudi Arabia",
    "Kuwait",
    "Bahrain",
    "Qatar",
    "Oman",
    "Jordan",
    "Egypt",
    "Morocco",
]

ISO2_TO_NAME = {
    "AE": "UAE",
    "SA": "Saudi Arabia",
    "KW": "Kuwait",
    "BH": "Bahrain",
    "QA": "Qatar",
    "OM": "Oman",
    "JO": "Jordan",
    "EG": "Egypt",
    "MA": "Morocco",
}

COUNTRY_ALIASES: dict[str, list[str]] = {
    "UAE": ["uae", "u.a.e", "united arab emirates", "dubai", "abu dhabi", "sharjah"],
    "Saudi Arabia": ["saudi arabia", "saudi", "ksa", "riyadh", "jeddah", "dammam"],
    "Kuwait": ["kuwait", "kuwait city"],
    "Bahrain": ["bahrain", "manama"],
    "Qatar": ["qatar", "doha"],
    "Oman": ["oman", "muscat"],
    "Jordan": ["jordan", "amman"],
    "Egypt": ["egypt", "cairo"],
    "Morocco": ["morocco", "casablanca", "rabat"],
}

INDUSTRY_PATTERNS: dict[str, str] = {
    "retail": r"\bretail\b|\bpoint of sale\b|\be-?commerce\b|\bshopping\b",
    "hospitality": r"\bhospitality\b|\bhotels?\b|\blodging\b|\bresorts?\b",
    "food": r"\brestaurants?\b|\bcafes?\b|\bcoffee\b|\bfood service\b|\bdining\b",
    "pharmacy": r"\bpharmac(?:y|ies)\b|\bdrugstore\b",
    "fashion": r"\bfashion\b|\bapparel\b|\bfootwear\b",
    "leisure": r"\bentertainment\b|\bleisure\b|\bcinema\b",
    "health_beauty": r"\bbeauty\b|\bcosmetics?\b|\bhealth and beauty\b",
}

PRIORITY_INDUSTRIES = {
    "retail",
    "hospitality",
    "food",
    "pharmacy",
    "fashion",
    "leisure",
    "health_beauty",
}

INDUSTRY_ALIASES = {
    "hotels": "hospitality",
    "hotel": "hospitality",
    "restaurants": "food",
    "restaurant": "food",
    "pharmacy": "pharmacy",
    "fashion": "fashion",
    "entertainment": "leisure",
    "leisure": "leisure",
    "beauty": "health_beauty",
    "health": "health_beauty",
    "health_beauty": "health_beauty",
    "food": "food",
    "retail": "retail",
    "hospitality": "hospitality",
    "corporate": "corporate",
}

SECTOR_INDUSTRY = {
    "fashion": "fashion",
    "food": "food",
    "health_beauty": "health_beauty",
    "pharmacy": "pharmacy",
    "hospitality": "hospitality",
    "leisure": "leisure",
    "retail": "retail",
    "corporate": "corporate",
}


@dataclass
class TextProfile:
    countries: list[str]
    industries: list[str]
    is_mena: bool
    priority: bool
    ransomware: bool
    phishing: bool
    leak: bool
    exploited: bool
    malware: list[str]
    actors: list[str]

    @property
    def threat(self) -> bool:
        return bool(
            self.ransomware or self.phishing or self.leak or self.exploited or self.malware or self.actors
        )


def pack(values: list[str]) -> str:
    clean = [item for item in values if item]
    if not clean:
        return ""
    return "|" + "|".join(dict.fromkeys(clean)) + "|"


def unpack(value: str | None) -> list[str]:
    if not value:
        return []
    return [part for part in value.split("|") if part]


def canonical_country(value: str | None) -> str | None:
    if not value:
        return None
    text = value.strip()
    upper = text.upper()
    if upper in ISO2_TO_NAME:
        return ISO2_TO_NAME[upper]
    folded = text.casefold()
    for name, aliases in COUNTRY_ALIASES.items():
        if folded == name.casefold() or folded in aliases:
            return name
    return None


def canonical_industry(value: str | None) -> str | None:
    if not value:
        return None
    key = value.strip().casefold().replace("-", "_").replace(" ", "_")
    if key in INDUSTRY_ALIASES:
        return INDUSTRY_ALIASES[key]
    if key.replace("_", " ") in INDUSTRY_ALIASES:
        return INDUSTRY_ALIASES[key.replace("_", " ")]
    return None


def _names_present(text: str, names: list[str]) -> list[str]:
    found = []
    for name in sorted(set(names), key=len, reverse=True):
        if len(name) < 5:
            pattern = (
                rf"\b{re.escape(name)}\b.{{0,40}}\bransomware\b"
                rf"|\bransomware\b.{{0,40}}\b{re.escape(name)}\b"
            )
            matched = re.search(pattern, text, flags=re.IGNORECASE | re.DOTALL)
        else:
            matched = re.search(rf"(?<!\w){re.escape(name)}(?!\w)", text, flags=re.IGNORECASE)
        if matched:
            found.append(name)
    return found


def analyze(text: str, *, malware: list[str] | None = None, actors: list[str] | None = None) -> TextProfile:
    body = text or ""
    countries = []
    for name, aliases in COUNTRY_ALIASES.items():
        for alias in aliases:
            if re.search(rf"(?<!\w){re.escape(alias)}(?!\w)", body, flags=re.IGNORECASE):
                countries.append(name)
                break
    industries = []
    for industry, pattern in INDUSTRY_PATTERNS.items():
        if re.search(pattern, body, flags=re.IGNORECASE):
            industries.append(industry)
    return TextProfile(
        countries=countries,
        industries=industries,
        is_mena=any(country in MENA_COUNTRIES for country in countries),
        priority=any(industry in PRIORITY_INDUSTRIES for industry in industries),
        ransomware=bool(re.search(r"\bransomware\b|\bdata encrypted\b", body, re.IGNORECASE)),
        phishing=bool(re.search(r"\bphish(?:ing)?\b|\btyposquat\b|\bfake login\b", body, re.IGNORECASE)),
        leak=bool(re.search(r"\bdata leak\b|\bbreach\b|\bcredential\b|\bdump\b", body, re.IGNORECASE)),
        exploited=bool(re.search(r"\bexploit(?:ed|ation)?\b|\bzero[- ]day\b|\bactively exploited\b", body, re.IGNORECASE)),
        malware=_names_present(body, malware or []),
        actors=_names_present(body, actors or []),
    )


def cve_industries(text: str) -> list[str]:
    return analyze(text).industries
