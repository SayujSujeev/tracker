"""Idempotent reference data, first administrator, and optional sample intelligence."""

from __future__ import annotations

import logging
from datetime import timedelta
from pathlib import Path

from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.collectors.brands import slugify
from app.config import settings
from app.collectors.sources import ensure_sources
from app.models import (
    ActorTechnique,
    ApiKey,
    Brand,
    CVE,
    DarkWebMention,
    Feed,
    Impersonation,
    ThreatActor,
    User,
)
from app.pipeline import ingest_article
from app.reference import ACTORS, FEEDS, brands as brand_rows
from app.risk import score_cve
from app.scoring import refresh_brand_risks
from app.security import generate_api_key, hash_api_key, hash_password
from app.timeutil import utcnow
from app.typosquat import classify_domain

logger = logging.getLogger(__name__)

SEED_CVES = [
    {
        "cve_id": "CVE-2024-21762",
        "title": "Fortinet FortiOS out-of-bounds write",
        "description": "Fortinet published an advisory for a critical FortiOS vulnerability that CISA later listed in the Known Exploited Vulnerabilities catalog. VPN appliances are widely used, including by retail and hospitality networks.",
        "cvss": 9.8,
        "severity": "CRITICAL",
        "vendors": ["fortinet"],
        "products": ["fortios"],
        "kev": True,
        "ransomware_use": True,
        "exploited": True,
    },
    {
        "cve_id": "CVE-2024-3400",
        "title": "Palo Alto Networks PAN-OS command injection",
        "description": "A critical PAN-OS vulnerability added to the CISA KEV catalog. Apply the vendor's fixed maintenance release.",
        "cvss": 10.0,
        "severity": "CRITICAL",
        "vendors": ["palo alto networks"],
        "products": ["pan-os"],
        "kev": True,
        "ransomware_use": False,
        "exploited": True,
    },
    {
        "cve_id": "CVE-2023-4966",
        "title": "Citrix NetScaler information disclosure",
        "description": "Citrix Bleed, tracked as CVE-2023-4966, is listed in the CISA KEV catalog. Session tokens stolen through the flaw were used in follow-on intrusion reporting.",
        "cvss": 9.4,
        "severity": "CRITICAL",
        "vendors": ["citrix"],
        "products": ["netscaler"],
        "kev": True,
        "ransomware_use": True,
        "exploited": True,
    },
    {
        "cve_id": "CVE-2024-21887",
        "title": "Ivanti Connect Secure command injection",
        "description": "An Ivanti Connect Secure vulnerability listed in the CISA KEV catalog, with known use in ransomware campaigns.",
        "cvss": 9.1,
        "severity": "CRITICAL",
        "vendors": ["ivanti"],
        "products": ["connect secure"],
        "kev": True,
        "ransomware_use": True,
        "exploited": True,
    },
]


def _write_secret(name: str, value: str) -> Path:
    path = Path(settings.data_dir) / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(value + "\nThis secret was created once. Store it in a password manager and delete this file.\n", encoding="utf-8")
    logger.warning("Wrote a one-time secret to %s", path)
    return path


def seed_reference(db: Session) -> None:
    for item in FEEDS:
        if db.scalar(select(Feed).where(Feed.name == item["name"])):
            continue
        db.add(Feed(**item))
    for item in brand_rows():
        if db.scalar(select(Brand).where(Brand.name == item["name"])):
            continue
        db.add(
            Brand(
                name=item["name"],
                slug=slugify(item["name"]),
                sector=item["sector"],
                official_domains=item["official_domains"],
                keywords=item["keywords"],
                email_domains=item["email_domains"],
                case_sensitive=item["case_sensitive"],
                active=True,
                discovered=False,
                notes="Starter registry entry. Confirm the official domain before blocking lookalikes.",
            )
        )
    for item in ACTORS:
        actor = db.scalar(select(ThreatActor).where(ThreatActor.name == item["name"]))
        if actor is None:
            actor = ThreatActor(
                name=item["name"],
                aliases=item["aliases"],
                sophistication=item["sophistication"],
                description=item["description"],
                motivations=item["motivations"],
                countries=item["countries"],
                industries=item["industries"],
                malware=item["malware"],
            )
            db.add(actor)
            db.flush()
        for technique_id, tactic, name in item["techniques"]:
            exists = db.scalar(
                select(ActorTechnique).where(
                    ActorTechnique.actor_id == actor.id,
                    ActorTechnique.technique_id == technique_id,
                )
            )
            if exists is None:
                db.add(ActorTechnique(actor_id=actor.id, technique_id=technique_id, tactic=tactic, name=name))
    for item in SEED_CVES:
        if db.scalar(select(CVE).where(CVE.cve_id == item["cve_id"])):
            continue
        result = score_cve(
            cvss=item["cvss"],
            kev=item["kev"],
            ransomware=item["ransomware_use"],
            exploited=item["exploited"],
        )
        db.add(
            CVE(
                **item,
                watched=True,
                industries=["retail", "hospitality"] if "Fortinet" in item["title"] or "fortinet" in item["description"].lower() else [],
                published=utcnow() - timedelta(days=120),
                last_modified=utcnow() - timedelta(days=1),
                fetched_at=utcnow(),
                kev_date_added=(utcnow() - timedelta(days=2)) if item["kev"] else None,
                cvss_version="3.1",
                references=[f"https://nvd.nist.gov/vuln/detail/{item['cve_id']}"],
                mitigation="Apply the vendor's fixed version and follow the official advisory. This record does not contain exploit instructions.",
                source="public-catalog-seed",
                risk_score=result.score,
                risk_level=result.level,
                explanation=result.as_dict()["factors"],
            )
        )


def ensure_admin(db: Session) -> None:
    if db.scalar(select(User).limit(1)):
        return
    password = settings.admin_password
    if len(password) < 12:
        if settings.is_production:
            raise RuntimeError("Set ADMIN_PASSWORD to at least 12 characters before the first production start")
        from secrets import token_urlsafe

        password = token_urlsafe(18)
        _write_secret("initial_admin_password.txt", password)
    db.add(
        User(
            email=settings.admin_email.lower(),
            full_name=settings.admin_name,
            password_hash=hash_password(password),
            role="admin",
            is_active=True,
        )
    )


def ensure_api_key(db: Session) -> None:
    if db.scalar(select(ApiKey).limit(1)):
        return
    raw = generate_api_key()
    db.add(
        ApiKey(
            name="initial-analyst",
            prefix=raw[:12],
            key_hash=hash_api_key(raw),
            role="analyst",
            is_active=True,
        )
    )
    _write_secret("initial_api_key.txt", raw)


def seed_demo(db: Session) -> None:
    if db.scalar(select(DarkWebMention).where(DarkWebMention.demo.is_(True))):
        return
    now = utcnow()
    samples = [
        {
            "title": "Credential-bait domains spoof Starbucks loyalty login across GCC",
            "url": "https://demo.invalid/tip/starbucks-phish",
            "published_at": now - timedelta(days=2),
            "summary": "Sample report: phishing pages used a Starbucks lookalike domain and targeted UAE customers. Indicator starbucks-login.com.",
            "content": "Analysts saw Starbucks phishing pages aimed at UAE loyalty members. The lookalike host starbucks-login.com was flagged for review.",
        },
        {
            "title": "Hospitality edge appliances tracked for CVE-2024-21762",
            "url": "https://demo.invalid/tip/hospitality-cve",
            "published_at": now - timedelta(days=4),
            "summary": "Sample report linking CVE-2024-21762 to VPN appliances used by hospitality and restaurant networks in Kuwait.",
            "content": "Hospitality and restaurant operators in Kuwait were advised to patch Fortinet SSL VPN appliances for CVE-2024-21762. The vulnerability is listed as exploited and has known ransomware use. No exploit steps are included.",
        },
        {
            "title": "H&M brand impersonation domain registered",
            "url": "https://demo.invalid/tip/hm-phish",
            "published_at": now - timedelta(days=5),
            "summary": "Sample phishing watch for H&M using hm-secure-login.com.",
            "content": "A phishing kit theme copied H&M branding. The domain hm-secure-login.com was classified as suspicious. Customers in Saudi Arabia were the reported audience.",
        },
        {
            "title": "Older Starbucks mention outside the 30 day window",
            "url": "https://demo.invalid/tip/starbucks-old",
            "published_at": now - timedelta(days=45),
            "summary": "Historical sample mentioning Starbucks in a closed phishing case.",
            "content": "This older Starbucks phishing case is retained so date filters can be tested. It should not appear in a 30 day question.",
        },
    ]
    for item in samples:
        ingest_article(
            db,
            source="Sample data",
            feed_name="Sample data",
            author="TIP sample",
            title=item["title"],
            url=item["url"],
            published_at=item["published_at"],
            content=item["content"],
            summary=item["summary"],
            demo=True,
        )
    boots = db.scalar(select(Brand).where(Brand.name == "Boots"))
    starbucks = db.scalar(select(Brand).where(Brand.name == "Starbucks"))
    db.add(
        DarkWebMention(
            external_id="demo-boots-exposure",
            source_type="ingest",
            source_name="Sample data",
            title="Sample mailbox-exposure alert for the Boots corporate domain",
            url="",
            excerpt="A sample feed entry referenced mailbox exposure for the Boots corporate domain. No passwords, mailbox names, or dump contents are stored.",
            victim="",
            country="UAE",
            industry="pharmacy",
            actor_name="",
            mention_type="credential_exposure",
            exposure_count=1200,
            email_domain="boots.com",
            brand_id=boots.id if boots else None,
            brand_names=["Boots"],
            discovered_at=now - timedelta(days=1),
            verified=False,
            demo=True,
        )
    )
    db.add(
        DarkWebMention(
            external_id="demo-uae-ransom",
            source_type="ransomware_claim",
            source_name="Sample data",
            title="Unverified claim: Demo Retail LLC",
            url="https://www.ransomware.live/",
            excerpt="Fictional sample claim used to exercise the UAE retail filter. This is not a real victim.",
            victim="Demo Retail LLC",
            country="UAE",
            industry="retail",
            actor_name="LockBit",
            mention_type="ransomware_claim",
            brand_id=None,
            brand_names=[],
            discovered_at=now - timedelta(days=3),
            verified=False,
            demo=True,
        )
    )
    db.add(
        DarkWebMention(
            external_id="demo-alshaya-access",
            source_type="ingest",
            source_name="Sample data",
            title="Sample access-sale title mentioning Alshaya VPN",
            url="",
            excerpt="Sample ingest: a listing title mentioned corporate VPN access for a monitored brand. Account counts are stored. Credentials are not.",
            victim="",
            country="Kuwait",
            industry="corporate",
            actor_name="",
            mention_type="access_sale",
            exposure_count=25,
            email_domain="alshaya.com",
            brand_id=db.scalar(select(Brand.id).where(Brand.name == "Alshaya")),
            brand_names=["Alshaya"],
            discovered_at=now - timedelta(days=2),
            verified=False,
            demo=True,
        )
    )
    db.flush()
    from app.pipeline import record_darkweb_incident

    for external in ("demo-boots-exposure", "demo-alshaya-access"):
        mention = db.scalar(select(DarkWebMention).where(DarkWebMention.external_id == external))
        brand = db.get(Brand, mention.brand_id) if mention and mention.brand_id else None
        if mention and brand:
            record_darkweb_incident(db, mention, brand, severity="high")
    ransom = db.scalar(select(DarkWebMention).where(DarkWebMention.external_id == "demo-uae-ransom"))
    if ransom and starbucks:
        # The fictional victim is not a brand. Leave it as a country claim only.
        del starbucks
    watches = [
        ("starbucks-login.com", "Starbucks"),
        ("boots-security-check.com", "Boots"),
        ("hm-secure-login.com", "H&M"),
        ("alshaya-vpn-login.com", "Alshaya"),
    ]
    for domain, name in watches:
        brand = db.scalar(select(Brand).where(Brand.name == name))
        if brand is None or db.scalar(select(Impersonation).where(Impersonation.value == domain)):
            continue
        result = classify_domain(domain, brand_name=brand.name, official_domains=brand.official_domains or [])
        db.add(
            Impersonation(
                kind="domain",
                value=domain,
                brand_id=brand.id,
                classification=result.classification,
                confidence=result.confidence,
                reason=result.reason + " Sample detection for the walkthrough.",
                resolves=None,
                first_seen=now - timedelta(days=2),
                last_seen=now - timedelta(days=1),
                source="sample",
                demo=True,
            )
        )
    db.flush()


def bootstrap(db: Session) -> None:
    problems = settings.problems()
    if problems and settings.is_production:
        raise RuntimeError("; ".join(problems))
    for problem in problems:
        logger.warning("%s", problem)
    seed_reference(db)
    ensure_sources(db)
    from app.catalog import ensure_catalog

    ensure_catalog(db)
    ensure_admin(db)
    ensure_api_key(db)
    try:
        db.flush()
    except IntegrityError:
        db.rollback()
        return
    if settings.demo_enabled:
        seed_demo(db)
    refresh_brand_risks(db)
