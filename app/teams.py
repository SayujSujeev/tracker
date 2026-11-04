"""Daily Microsoft Teams summary. Without a webhook the brief is saved locally."""

from __future__ import annotations

import json
import logging
from datetime import timedelta
from pathlib import Path

from sqlalchemy.orm import Session

from app.config import settings
from app.queries import SearchFilters, dashboard, list_cves, list_darkweb, list_phishing
from app.timeutil import iso, utcnow

logger = logging.getLogger(__name__)


def _llm_brief(facts: str) -> str | None:
    if not facts:
        return None
    from app.chatbot import _post_chat

    prompt = (
        "Write a six-sentence executive threat brief for Alshaya Group. "
        "Use only the facts below. Do not invent victims, counts, or vulnerabilities. "
        "State that ransomware leak-site claims are unverified.\n"
        + facts[:6000]
    )
    try:
        if settings.azure_openai_endpoint and settings.azure_openai_key and settings.azure_openai_deployment:
            url = (
                f"{settings.azure_openai_endpoint.rstrip('/')}/openai/deployments/"
                f"{settings.azure_openai_deployment}/chat/completions?api-version={settings.azure_openai_api_version}"
            )
            payload = _post_chat(url, {"api-key": settings.azure_openai_key}, prompt, None)
        elif settings.openai_api_key:
            payload = _post_chat(
                "https://api.openai.com/v1/chat/completions",
                {"Authorization": f"Bearer {settings.openai_api_key}"},
                prompt,
                settings.openai_model,
            )
        else:
            return None
        return payload["choices"][0]["message"]["content"].strip()
    except Exception:
        logger.info("Executive language-model summary was not used")
        return None


def build_daily_summary(db: Session) -> dict:
    since = utcnow() - timedelta(days=1)
    filters = SearchFilters(date_from=since, page_size=10)
    board = dashboard(db, SearchFilters())
    cves = list_cves(db, SearchFilters(page_size=5), critical_only=True)["items"]
    darkweb = list_darkweb(db, filters)["items"]
    phishing = [
        item
        for item in list_phishing(db, filters)["items"]
        if item["classification"] in {"suspicious", "malicious"} and item["kind"] == "domain"
    ]
    brands = [item["name"] for item in board["brand_risk"][:5]]
    actors = [item["name"] for item in board["threat_actors"][:5]]
    facts = (
        f"Last 24 hours. Dark-web alerts in window: {len(darkweb)}. "
        f"Critical CVE records tracked: {board['critical_cves']}. "
        f"Highest brand scores: {', '.join(brands) or 'none'}. "
        f"Actors in incidents: {', '.join(actors) or 'none'}. "
        f"New phishing watches: {len(phishing)}."
    )
    narrative = _llm_brief(facts) or (
        f"In the last day the platform recorded {len(darkweb)} dark-web alert(s) and is tracking "
        f"{board['critical_cves']} critical CVE record(s). Highest current brand scores: "
        f"{', '.join(brands) or 'none'}. Actor names on open incidents: {', '.join(actors) or 'none'}. "
        f"{len(phishing)} new phishing-domain watch(es) were added. "
        "Ransomware entries are unverified claims, and credential alerts do not contain passwords."
    )
    return {
        "generated_at": iso(utcnow()),
        "window_start": iso(since),
        "threat_summary": facts,
        "critical_cves": [
            {"cve": item["cve_id"], "cvss": item["cvss"], "kev": item["kev"], "level": item["risk_level"]} for item in cves
        ],
        "dark_web_mentions": [
            {"title": item["title"], "country": item["country"], "brand": item["brand_names"], "verified": item["verified"]}
            for item in darkweb
        ],
        "affected_brands": brands,
        "threat_actors": actors,
        "top_iocs": [],
        "new_phishing_domains": [item["value"] for item in phishing],
        "risk_levels": [{"brand": item["name"], "level": item["risk_level"], "score": item["risk_score"]} for item in board["brand_risk"][:8]],
        "executive_summary": narrative,
    }


def _card(summary: dict) -> dict:
    lines = [
        summary["executive_summary"],
        "",
        "Critical CVEs: " + ", ".join(item["cve"] for item in summary["critical_cves"][:5]),
        "Brands: " + ", ".join(summary["affected_brands"]),
        "Actors: " + ", ".join(summary["threat_actors"]),
        "Phishing: " + ", ".join(summary["new_phishing_domains"][:8]),
    ]
    return {
        "@type": "MessageCard",
        "@context": "https://schema.org/extensions",
        "summary": "Alshaya daily threat brief",
        "themeColor": "C6A15B",
        "title": "Alshaya Threat Intelligence - daily brief",
        "text": "\n\n".join(lines)[:7000],
    }


def send_teams_summary(db: Session) -> dict:
    summary = build_daily_summary(db)
    path = Path(settings.data_dir) / "exports"
    path.mkdir(parents=True, exist_ok=True)
    target = path / "teams-latest.json"
    target.write_text(json.dumps(summary, indent=2), encoding="utf-8")
    if not settings.teams_webhook_url:
        return {"status": "saved", "reason": "TEAMS_WEBHOOK_URL is not set", "path": str(target)}
    import httpx

    response = httpx.post(settings.teams_webhook_url, json=_card(summary), timeout=30)
    response.raise_for_status()
    return {"status": "sent", "path": str(target), "http_status": response.status_code}
