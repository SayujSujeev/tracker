"""Natural-language questions run as structured queries. The model does not invent rows."""

from __future__ import annotations

import logging
import re

from sqlalchemy.orm import Session

from app.config import settings
from app.exporters import sentinel_rows
from app.queries import (
    SearchFilters,
    find_brand,
    list_actors,
    list_articles,
    list_cves,
    list_darkweb,
    list_iocs,
    list_phishing,
    brand_dict,
)
from app.models import Article, Brand, BrandMention, DarkWebMention, RiskAssessment
from app.tagging import canonical_country, canonical_industry
from app.timeutil import iso, start_of_month, start_of_today, utcnow
from datetime import timedelta

from sqlalchemy import select

logger = logging.getLogger(__name__)

HELP = (
    "Ask for brand threats over a time window, dark-web mentions, ransomware claims by country, "
    "phishing domains, brands mentioned this month, a Sentinel watchlist, critical CVEs by industry, "
    "actors by industry, credential-exposure alerts, a brand risk score, IOCs for a CVE or actor, "
    "CVEs affecting an application, which applications an article affects, or an Excel export."
)


def _remember(db: Session, email: str, question: str, result: dict) -> dict:
    if not email:
        return result
    from app.models import ChatTurn

    db.add(ChatTurn(user_email=email[:320], role="user", content=question[:4000], citations=[]))
    db.add(ChatTurn(user_email=email[:320], role="assistant", content=str(result.get("answer") or "")[:4000], citations=result.get("citations") or []))
    return result


def _result(intent: str, answer: str, records: list[dict] | None = None, columns: list[str] | None = None, download: str | None = None, excel_base64: str | None = None, filename: str | None = None) -> dict:
    payload = {
        "intent": intent,
        "answer": answer,
        "records": records or [],
        "columns": columns or (list(records[0].keys()) if records else []),
        "download": download,
    }
    if excel_base64:
        payload["excel_base64"] = excel_base64
        payload["filename"] = filename or "analyst_report.xlsx"
    return payload


def _brand_or_error(db: Session, name: str) -> tuple[object | None, dict | None]:
    brand = find_brand(db, name)
    if brand:
        return brand, None
    return None, _result("unknown", f"No monitored brand matches '{name.strip()}'. Add it under Brands if it should be tracked.")


def answer_question(db: Session, question: str, *, user_email: str = "", role: str = "analyst") -> dict:
    text = (question or "").strip()
    if not text:
        return _result("help", HELP)
    urls = re.findall(r"https?://[^\s<>'\"]+", text)
    if urls and re.search(r"(?i)\b(ioc|iocs|report|excel|indicator)", text):
        return _remember(db, user_email, text, _article_urls(db, urls, text))
    if len(text) > 500 and not urls and re.search(r"(?i)\b(ioc|report|cve-)", text):
        return _article_urls(db, [], text)
    from app.catalog import external_llm_allowed
    from app.llmchat import answer_with_tools, configured

    if configured() and external_llm_allowed(db):
        try:
            guided = answer_with_tools(db, text, user_email=user_email or "analyst", role=role)
        except Exception:
            logger.exception("Language model failed. Using the rule engine.")
            guided = None
        if guided:
            return _remember(db, user_email, text, guided)
    routed = _rules(db, text)
    if routed:
        return _remember(db, user_email, text, routed)
    slots = _llm_slots(text)
    if slots and slots.get("intent") and slots.get("intent") != "unknown":
        rebuilt = _from_slots(text, slots)
        routed = _rules(db, rebuilt)
        if routed:
            return routed
    if re.search(r"(?i)\b(ioc|cve|application|excel)\b", text):
        return _result(
            "clarify",
            "I need a clearer target. Ask for IOCs for a CVE, malware, or actor; CVEs affecting an application; "
            "which applications are affected by an article URL or CVE; or export the last 7 days as Excel.",
        )
    return _result("unknown", HELP)


def _rules(db: Session, text: str) -> dict | None:
    patterns = [
        (r"(?i)risk score for (?P<brand>.+?)\s*\??$", _risk),
        (r"(?i)threats against (?P<brand>.+?) in the last (?P<days>\d+) days", _threats),
        (r"(?i)dark web mentions of (?P<brand>.+?)\s*\??$", _darkweb),
        (r"(?i)ransomware victims in (?P<country>.+?)\s*\??$", _victims),
        (r"(?i)phishing domains related to (?P<brand>.+?)\s*\??$", _phishing),
        (r"(?i)brands mentioned this month", _brands_month),
        (r"(?i)sentinel watchlist", _sentinel),
        (r"(?i)critical cves affecting (?P<industry>.+?)\s*\??$", _cves),
        (r"(?i)threat actors targeting (?P<industry>.+?)\s*\??$", _actors),
        (r"(?i)leaked credentials", _credentials),
        (r"(?i)export last 7 days", _export_week),
        (r"(?i)iocs for (?P<subject>.+?)\s*\??$", _iocs_subject),
        (r"(?i)which of our applications are affected by (?P<subject>.+?)\s*\??$", _apps_affected),
        (r"(?i)(?<!critical )cves affecting (?P<application>.+?)\s*\??$", _app_cves),
        (r"(?i)iocs related to (?P<brand>.+?)\s*\??$", _iocs_brand),
        (r"(?i)iocs from (?P<country>.+?)\s*\??$", _iocs_country),
        (r"(?i)^(help|what can i ask)\??$", lambda db, match, raw: _result("help", HELP)),
    ]
    for pattern, handler in patterns:
        match = re.search(pattern, text)
        if match:
            return handler(db, match, text)
    return None


def _threats(db: Session, match, raw: str) -> dict:
    brand, error = _brand_or_error(db, match.group("brand"))
    if error:
        return error
    days = int(match.group("days"))
    since = utcnow() - timedelta(days=days)
    articles = list_articles(db, SearchFilters(brand=brand.name, date_from=since, page_size=50))
    incidents = list_darkweb(db, SearchFilters(brand=brand.name, date_from=since, page_size=50))
    records = [
        {"kind": "article", "when": item["published_at"], "title": item["title"], "severity": item["risk_level"], "source": item["source"]}
        for item in articles["items"]
    ]
    records += [
        {"kind": item["mention_type"], "when": item["discovered_at"], "title": item["title"], "severity": "unverified", "source": item["source_name"]}
        for item in incidents["items"]
    ]
    answer = (
        f"{len(records)} threat record(s) mention {brand.name} in the last {days} days. "
        "Dark-web rows are unverified exposure alerts."
    )
    if not records:
        answer = f"No stored threats mention {brand.name} in the last {days} days."
    return _result("brand_threats", answer, records, ["kind", "when", "title", "severity", "source"])


def _darkweb(db: Session, match, raw: str) -> dict:
    brand, error = _brand_or_error(db, match.group("brand"))
    if error:
        return error
    page = list_darkweb(db, SearchFilters(brand=brand.name, page_size=50))
    records = [
        {
            "when": item["discovered_at"],
            "type": item["mention_type"],
            "title": item["title"],
            "country": item["country"],
            "actor": item["actor_name"],
            "verified": item["verified"],
        }
        for item in page["items"]
    ]
    answer = f"{page['total']} dark-web alert(s) for {brand.name}. These are not confirmed breaches, and no passwords are stored."
    return _result("darkweb", answer, records)


def _victims(db: Session, match, raw: str) -> dict:
    country = canonical_country(match.group("country")) or match.group("country").strip()
    page = list_darkweb(db, SearchFilters(country=country, page_size=50))
    records = [item for item in page["items"] if item["mention_type"] == "ransomware_claim"]
    if canonical_country(match.group("country")) is None:
        records = [item for item in records if item["country"].casefold() == country.casefold()]
    answer = (
        f"{len(records)} ransomware claim(s) are tagged {country}. "
        "Each row is an unverified attacker claim from a public disclosure feed. The leak site was not accessed."
    )
    return _result(
        "ransomware_country",
        answer,
        [
            {"victim": item["victim"], "actor": item["actor_name"], "country": item["country"], "when": item["discovered_at"], "industry": item["industry"]}
            for item in records
        ],
    )


def _phishing(db: Session, match, raw: str) -> dict:
    brand, error = _brand_or_error(db, match.group("brand"))
    if error:
        return error
    page = list_phishing(db, SearchFilters(brand=brand.name, page_size=50))
    records = [item for item in page["items"] if item["kind"] == "domain" and item["classification"] != "legitimate"]
    return _result(
        "phishing",
        f"{len(records)} non-legitimate domain watch(es) for {brand.name}. Confirm reputation before blocking.",
        [
            {"domain": item["value"], "classification": item["classification"], "confidence": item["confidence"], "reason": item["reason"]}
            for item in records
        ],
    )


def _brands_month(db: Session, match, raw: str) -> dict:
    since = start_of_month()
    stmt = (
        select(Brand.name, BrandMention.confidence, BrandMention.created_at)
        .join(Brand, Brand.id == BrandMention.brand_id)
        .join(Article, Article.id == BrandMention.article_id)
        .where(BrandMention.created_at >= since)
        .order_by(BrandMention.created_at.desc())
    )
    if not settings.demo_enabled:
        stmt = stmt.where(Article.demo.is_(False))
    rows = db.execute(stmt).all()
    seen = {}
    for name, confidence, created_at in rows:
        seen.setdefault(name, {"brand": name, "mentions": 0, "max_confidence": 0, "last_seen": iso(created_at)})
        seen[name]["mentions"] += 1
        seen[name]["max_confidence"] = max(seen[name]["max_confidence"], confidence)
    dark_stmt = select(DarkWebMention).where(DarkWebMention.discovered_at >= since)
    if not settings.demo_enabled:
        dark_stmt = dark_stmt.where(DarkWebMention.demo.is_(False))
    for mention in db.scalars(dark_stmt).all():
        for name in mention.brand_names or []:
            seen.setdefault(name, {"brand": name, "mentions": 0, "max_confidence": 0.9, "last_seen": iso(mention.discovered_at)})
            seen[name]["mentions"] += 1
    records = list(seen.values())
    return _result(
        "brands_mentioned",
        f"{len(records)} monitored brand(s) have article mentions since {iso(since)}.",
        records,
    )


def _sentinel(db: Session, match, raw: str) -> dict:
    rows = sentinel_rows(db, since=start_of_today())
    answer = (
        f"{len(rows)} indicator(s) from today are eligible for a Sentinel watchlist. "
        "Sample and non-routable indicators are left out. Review the file before import."
    )
    return _result(
        "sentinel",
        answer,
        rows[:50],
        ["SearchKey", "IOCType", "IOCValue", "ThreatActor", "Source", "DateAdded"],
        "/api/v1/exports/sentinel?since=today",
    )


def _cves(db: Session, match, raw: str) -> dict:
    industry = canonical_industry(match.group("industry")) or match.group("industry").strip()
    page = list_cves(db, SearchFilters(industry=industry, page_size=25), critical_only=True)
    answer = (
        f"{page['total']} critical or KEV CVE record(s) are linked to {industry}. "
        "A link can mean the vulnerability was discussed in industry-tagged reporting, not that the product is unique to that industry. "
        "Mitigation is limited to vendor patching guidance."
    )
    records = [
        {"cve": item["cve_id"], "cvss": item["cvss"], "kev": item["kev"], "ransomware": item["ransomware_use"], "level": item["risk_level"]}
        for item in page["items"]
    ]
    return _result("cves", answer, records)


def _actors(db: Session, match, raw: str) -> dict:
    industry = canonical_industry(match.group("industry")) or match.group("industry").strip()
    page = list_actors(db, SearchFilters(industry=industry, page_size=25))
    records = [
        {"actor": item["name"], "sophistication": item["sophistication"], "industries": ", ".join(item["industries"]), "motivations": item["motivations"]}
        for item in page["items"]
    ]
    return _result("actors", f"{page['total']} tracked actor(s) list {industry} among targeted industries.", records)


def _credentials(db: Session, match, raw: str) -> dict:
    page = list_darkweb(db, SearchFilters(page_size=100))
    records = [
        {
            "brand": ", ".join(item["brand_names"]),
            "email_domain": item["email_domain"],
            "exposure_count": item["exposure_count"],
            "type": item["mention_type"],
            "when": item["discovered_at"],
            "source": item["source_name"],
        }
        for item in page["items"]
        if item["mention_type"] in {"credential_exposure", "access_sale"}
    ]
    return _result(
        "credentials",
        f"{len(records)} credential-exposure alert(s). Mailbox names and passwords are not stored. Counts refer to the corporate domain only.",
        records,
    )


def _risk(db: Session, match, raw: str) -> dict:
    brand, error = _brand_or_error(db, match.group("brand"))
    if error:
        return error
    risk = db.scalar(
        select(RiskAssessment).where(RiskAssessment.subject_type == "brand", RiskAssessment.subject_key == brand.slug)
    )
    payload = brand_dict(brand, risk)
    factors = payload["explanation"] or []
    records = [{"factor": item.get("name"), "points": item.get("points"), "detail": item.get("detail")} for item in factors]
    answer = (
        f"{brand.name} is {payload['risk_level']} at {payload['risk_score']}/100. "
        "The score is the sum of the factor points, capped at 100."
    )
    return _result("risk", answer, records, ["factor", "points", "detail"])


def _iocs_brand(db: Session, match, raw: str) -> dict:
    brand, error = _brand_or_error(db, match.group("brand"))
    if error:
        return error
    page = list_iocs(db, SearchFilters(brand=brand.name, page_size=50))
    records = [
        {"type": item["ioc_type"], "value": item["value"], "first_seen": item["first_seen"], "last_seen": item["last_seen"], "level": item["risk_level"]}
        for item in page["items"]
    ]
    return _result("iocs_brand", f"{page['total']} indicator(s) are linked to articles mentioning {brand.name}.", records)


def _iocs_country(db: Session, match, raw: str) -> dict:
    country = canonical_country(match.group("country")) or match.group("country").strip()
    page = list_iocs(db, SearchFilters(country=country, page_size=50))
    records = [
        {"type": item["ioc_type"], "value": item["value"], "countries": ", ".join(item["countries"]), "last_seen": item["last_seen"]}
        for item in page["items"]
    ]
    return _result("iocs_country", f"{page['total']} indicator(s) are tagged {country}.", records)


def _article_urls(db: Session, urls: list[str], text: str) -> dict:
    from app.article_report import reports_from_urls
    from app.redact import redact

    pasted = text if not urls and len(text) > 500 else ""
    result = reports_from_urls(db, urls, pasted=pasted)
    if "report" not in result:
        return _result("clarify", redact(result["answer"]))
    report = result["report"]
    return _result(
        "article_report",
        redact(result["answer"]),
        [{"articles": report["articles"], "iocs": report["ioc_count"], "cves": report["cve_count"]}],
        excel_base64=report["excel_base64"],
        filename=report["filename"],
    )


def _iocs_subject(db: Session, match, raw: str) -> dict:
    subject = match.group("subject").strip(" ?.")
    page = list_iocs(db, SearchFilters(q=subject, page_size=50))
    records = [
        {"type": item["ioc_type"], "value": item["value"], "last_seen": item["last_seen"], "level": item["risk_level"]}
        for item in page["items"]
    ]
    return _result("iocs_subject", f"{page['total']} stored indicator(s) match {subject}. Passwords are not included.", records)


def _app_cves(db: Session, match, raw: str) -> dict:
    from app.inventory import find_application
    from app.models import ApplicationCve

    name = match.group("application").strip(" ?.")
    app = find_application(db, name)
    if app is None:
        return _result("clarify", f"No application matches '{name}'. Import the inventory or use the monitored product name.")
    rows = db.scalars(select(ApplicationCve).where(ApplicationCve.application_id == app.id).order_by(ApplicationCve.cvss.desc())).all()
    records = [
        {"cve": row.cve_id, "cvss": row.cvss, "kev": row.is_kev, "confidence": row.confidence, "match": row.match_type, "version_unverified": row.version_unverified}
        for row in rows[:50]
    ]
    return _result(
        "application_cves",
        f"{len(records)} CVE match(es) for {app.name} on {app.total_endpoints} endpoints. Versions are unverified.",
        records,
    )


def _apps_affected(db: Session, match, raw: str) -> dict:
    from app.models import Application, ApplicationCve

    subject = match.group("subject").strip(" ?.")
    cve_ids = re.findall(r"CVE-\d{4}-\d{4,7}", subject, flags=re.I)
    apps = []
    if cve_ids:
        apps = db.scalars(
            select(Application)
            .join(ApplicationCve, ApplicationCve.application_id == Application.id)
            .where(ApplicationCve.cve_id.in_([item.upper() for item in cve_ids]))
        ).all()
    else:
        from app.inventory import word_hit

        apps = [app for app in db.scalars(select(Application).where(Application.tier == "monitored")).all() if word_hit(subject, app.name)]
    records = [{"application": app.name, "vendor": app.vendor, "endpoints": app.total_endpoints, "tier": app.tier, "risk": app.risk_score} for app in apps]
    if not records:
        return _result("applications_affected", f"No monitored application is linked to {subject}.", [])
    return _result("applications_affected", f"{len(records)} monitored application(s) overlap {subject}.", records)


def _export_week(db: Session, match, raw: str) -> dict:
    import base64

    from app.exporters import excel_report

    payload = excel_report(db, since=utcnow() - timedelta(days=7))
    return _result(
        "excel_export",
        "Excel workbook for the last 7 days is ready. Ransomware rows remain unverified claims.",
        [],
        download="/api/v1/exports/excel?since=7d",
        excel_base64=base64.b64encode(payload).decode("ascii"),
        filename="last_7_days.xlsx",
    )


def _from_slots(original: str, slots: dict) -> str:
    intent = slots.get("intent")
    brand = slots.get("brand") or ""
    country = slots.get("country") or ""
    industry = slots.get("industry") or ""
    days = slots.get("days") or 30
    templates = {
        "brand_threats": f"threats against {brand} in the last {days} days",
        "darkweb": f"dark web mentions of {brand}",
        "ransomware_country": f"ransomware victims in {country}",
        "phishing": f"phishing domains related to {brand}",
        "brands_mentioned": "brands mentioned this month",
        "sentinel": "sentinel watchlist",
        "cves": f"critical cves affecting {industry}",
        "actors": f"threat actors targeting {industry}",
        "credentials": "leaked credentials",
        "risk": f"risk score for {brand}",
        "iocs_brand": f"iocs related to {brand}",
        "iocs_country": f"iocs from {country}",
    }
    return templates.get(intent, original)


def _llm_slots(question: str) -> dict | None:
    if not (settings.azure_openai_key and settings.azure_openai_endpoint and settings.azure_openai_deployment) and not settings.openai_api_key:
        return None
    prompt = (
        "Convert the analyst question into JSON with keys intent, brand, country, industry, days. "
        "intent must be one of brand_threats, darkweb, ransomware_country, phishing, brands_mentioned, "
        "sentinel, cves, actors, credentials, risk, iocs_brand, iocs_country, unknown. "
        "Do not answer the question. Return JSON only.\nQuestion: "
        + question[:500]
    )
    try:
        if settings.azure_openai_endpoint and settings.azure_openai_key and settings.azure_openai_deployment:
            url = (
                f"{settings.azure_openai_endpoint.rstrip('/')}/openai/deployments/"
                f"{settings.azure_openai_deployment}/chat/completions?api-version={settings.azure_openai_api_version}"
            )
            payload = _post_chat(url, {"api-key": settings.azure_openai_key}, prompt, None)
        else:
            payload = _post_chat(
                "https://api.openai.com/v1/chat/completions",
                {"Authorization": f"Bearer {settings.openai_api_key}"},
                prompt,
                settings.openai_model,
            )
        content = payload["choices"][0]["message"]["content"]
        import json

        return json.loads(content)
    except Exception:
        logger.info("Language-model slot extraction was not used")
        return None


def _post_chat(url: str, headers: dict, prompt: str, model: str | None) -> dict:
    import httpx

    body = {
        "messages": [
            {"role": "system", "content": "You extract JSON slots for a threat-intelligence search. Never invent incidents."},
            {"role": "user", "content": prompt},
        ],
        "temperature": 0,
    }
    if model:
        body["model"] = model
    with httpx.Client(timeout=40) as client:
        response = client.post(url, headers=headers, json=body)
        response.raise_for_status()
        return response.json()
