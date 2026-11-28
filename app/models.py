"""Relational schema for intelligence, identity, and operations."""

from __future__ import annotations

from datetime import datetime

from sqlalchemy import Boolean, DateTime, Float, ForeignKey, Integer, String, Text, UniqueConstraint, false, true
from sqlalchemy.orm import Mapped, mapped_column
from sqlalchemy.types import JSON

from app.database import Base
from app.timeutil import utcnow


def _now() -> datetime:
    return utcnow()


class User(Base):
    __tablename__ = "users"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    email: Mapped[str] = mapped_column(String(320), unique=True, index=True)
    full_name: Mapped[str] = mapped_column(String(200), default="")
    password_hash: Mapped[str] = mapped_column(String(500))
    role: Mapped[str] = mapped_column(String(32), default="viewer", index=True)
    is_active: Mapped[bool] = mapped_column(Boolean, default=True, server_default=true())
    created_at: Mapped[datetime] = mapped_column(DateTime, default=_now)


class ApiKey(Base):
    __tablename__ = "api_keys"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    name: Mapped[str] = mapped_column(String(120))
    prefix: Mapped[str] = mapped_column(String(16), index=True)
    key_hash: Mapped[str] = mapped_column(String(64), unique=True)
    role: Mapped[str] = mapped_column(String(32), default="analyst")
    is_active: Mapped[bool] = mapped_column(Boolean, default=True, server_default=true())
    created_at: Mapped[datetime] = mapped_column(DateTime, default=_now)
    last_used_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)


class AuditLog(Base):
    __tablename__ = "audit_logs"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    actor: Mapped[str] = mapped_column(String(320), index=True)
    action: Mapped[str] = mapped_column(String(80), index=True)
    resource: Mapped[str] = mapped_column(String(200), default="")
    detail: Mapped[str] = mapped_column(Text, default="")
    ip: Mapped[str] = mapped_column(String(64), default="")
    created_at: Mapped[datetime] = mapped_column(DateTime, default=_now, index=True)


class Feed(Base):
    __tablename__ = "feeds"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    name: Mapped[str] = mapped_column(String(200), unique=True)
    url: Mapped[str] = mapped_column(Text, default="")
    category: Mapped[str] = mapped_column(String(40), default="news", index=True)
    enabled: Mapped[bool] = mapped_column(Boolean, default=True, server_default=true())
    notes: Mapped[str] = mapped_column(Text, default="")
    last_polled_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    last_status: Mapped[str] = mapped_column(String(32), default="never")
    last_error: Mapped[str] = mapped_column(Text, default="")
    last_seen_entry: Mapped[str] = mapped_column(String(1000), default="")
    items_ingested: Mapped[int] = mapped_column(Integer, default=0)
    last_new_count: Mapped[int] = mapped_column(Integer, default=0)


class Brand(Base):
    __tablename__ = "brands"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    name: Mapped[str] = mapped_column(String(160), unique=True)
    slug: Mapped[str] = mapped_column(String(160), unique=True, index=True)
    sector: Mapped[str] = mapped_column(String(40), default="retail", index=True)
    official_domains: Mapped[list] = mapped_column(JSON, default=list)
    keywords: Mapped[list] = mapped_column(JSON, default=list)
    email_domains: Mapped[list] = mapped_column(JSON, default=list)
    case_sensitive: Mapped[bool] = mapped_column(Boolean, default=False, server_default=false())
    active: Mapped[bool] = mapped_column(Boolean, default=True, server_default=true())
    discovered: Mapped[bool] = mapped_column(Boolean, default=False, server_default=false())
    notes: Mapped[str] = mapped_column(Text, default="")
    created_at: Mapped[datetime] = mapped_column(DateTime, default=_now)


class ThreatActor(Base):
    __tablename__ = "threat_actors"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    name: Mapped[str] = mapped_column(String(160), unique=True, index=True)
    aliases: Mapped[list] = mapped_column(JSON, default=list)
    sophistication: Mapped[int] = mapped_column(Integer, default=3)
    description: Mapped[str] = mapped_column(Text, default="")
    motivations: Mapped[str] = mapped_column(String(200), default="")
    countries: Mapped[list] = mapped_column(JSON, default=list)
    industries: Mapped[list] = mapped_column(JSON, default=list)
    malware: Mapped[list] = mapped_column(JSON, default=list)
    last_seen: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=_now)


class ActorTechnique(Base):
    __tablename__ = "actor_techniques"
    __table_args__ = (UniqueConstraint("actor_id", "technique_id", name="uq_actor_technique"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    actor_id: Mapped[int] = mapped_column(ForeignKey("threat_actors.id", ondelete="CASCADE"), index=True)
    technique_id: Mapped[str] = mapped_column(String(16), index=True)
    tactic: Mapped[str] = mapped_column(String(80), default="")
    name: Mapped[str] = mapped_column(String(160), default="")


class Article(Base):
    __tablename__ = "articles"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    source: Mapped[str] = mapped_column(String(200), default="", index=True)
    feed_name: Mapped[str] = mapped_column(String(200), default="")
    author: Mapped[str] = mapped_column(String(200), default="")
    title: Mapped[str] = mapped_column(Text, default="")
    url: Mapped[str] = mapped_column(String(1000), unique=True)
    published_at: Mapped[datetime] = mapped_column(DateTime, default=_now, index=True)
    collected_at: Mapped[datetime] = mapped_column(DateTime, default=_now, index=True)
    fetched_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True, index=True)
    date_missing: Mapped[bool] = mapped_column(Boolean, default=False, server_default=false())
    guid: Mapped[str] = mapped_column(String(500), default="")
    url_hash: Mapped[str] = mapped_column(String(64), default="", index=True)
    content: Mapped[str] = mapped_column(Text, default="")
    summary: Mapped[str] = mapped_column(Text, default="")
    content_hash: Mapped[str] = mapped_column(String(64), default="")
    countries_text: Mapped[str] = mapped_column(String(500), default="")
    industries_text: Mapped[str] = mapped_column(String(300), default="")
    is_mena: Mapped[bool] = mapped_column(Boolean, default=False, server_default=false(), index=True)
    priority_sector: Mapped[bool] = mapped_column(Boolean, default=False, server_default=false())
    risk_score: Mapped[int] = mapped_column(Integer, default=0)
    risk_level: Mapped[str] = mapped_column(String(20), default="informational", index=True)
    explanation: Mapped[list] = mapped_column(JSON, default=list)
    demo: Mapped[bool] = mapped_column(Boolean, default=False, server_default=false(), index=True)


class BrandMention(Base):
    __tablename__ = "brand_mentions"
    __table_args__ = (UniqueConstraint("article_id", "brand_id", name="uq_article_brand"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    article_id: Mapped[int] = mapped_column(ForeignKey("articles.id", ondelete="CASCADE"), index=True)
    brand_id: Mapped[int] = mapped_column(ForeignKey("brands.id", ondelete="CASCADE"), index=True)
    confidence: Mapped[float] = mapped_column(Float, default=0)
    snippet: Mapped[str] = mapped_column(Text, default="")
    created_at: Mapped[datetime] = mapped_column(DateTime, default=_now, index=True)


class ArticleActor(Base):
    __tablename__ = "article_actors"
    __table_args__ = (UniqueConstraint("article_id", "actor_id", name="uq_article_actor"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    article_id: Mapped[int] = mapped_column(ForeignKey("articles.id", ondelete="CASCADE"), index=True)
    actor_id: Mapped[int] = mapped_column(ForeignKey("threat_actors.id", ondelete="CASCADE"), index=True)


class CveMention(Base):
    __tablename__ = "cve_mentions"
    __table_args__ = (UniqueConstraint("article_id", "cve_id", name="uq_article_cve"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    article_id: Mapped[int] = mapped_column(ForeignKey("articles.id", ondelete="CASCADE"), index=True)
    cve_id: Mapped[str] = mapped_column(String(24), index=True)


class IOC(Base):
    __tablename__ = "iocs"
    __table_args__ = (UniqueConstraint("ioc_type", "normalized", name="uq_ioc_type_value"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    ioc_type: Mapped[str] = mapped_column(String(32), index=True)
    value: Mapped[str] = mapped_column(String(1000))
    normalized: Mapped[str] = mapped_column(String(1000), index=True)
    first_seen: Mapped[datetime] = mapped_column(DateTime, default=_now, index=True)
    last_seen: Mapped[datetime] = mapped_column(DateTime, default=_now, index=True)
    severity: Mapped[int] = mapped_column(Integer, default=0)
    risk_level: Mapped[str] = mapped_column(String(20), default="informational")
    malware_family: Mapped[str] = mapped_column(String(120), default="")
    actor_name: Mapped[str] = mapped_column(String(160), default="")
    countries_text: Mapped[str] = mapped_column(String(500), default="")
    exportable: Mapped[bool] = mapped_column(Boolean, default=False, server_default=false())
    demo: Mapped[bool] = mapped_column(Boolean, default=False, server_default=false(), index=True)
    tags: Mapped[list] = mapped_column(JSON, default=list)


class IOCSighting(Base):
    __tablename__ = "ioc_sightings"
    __table_args__ = (UniqueConstraint("ioc_id", "article_id", "source", name="uq_sighting"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    ioc_id: Mapped[int] = mapped_column(ForeignKey("iocs.id", ondelete="CASCADE"), index=True)
    article_id: Mapped[int | None] = mapped_column(ForeignKey("articles.id", ondelete="CASCADE"), nullable=True)
    source: Mapped[str] = mapped_column(String(200), default="")
    seen_at: Mapped[datetime] = mapped_column(DateTime, default=_now, index=True)
    context: Mapped[str] = mapped_column(Text, default="")
    country: Mapped[str] = mapped_column(String(80), default="")


class Enrichment(Base):
    __tablename__ = "enrichments"
    __table_args__ = (UniqueConstraint("ioc_id", "provider", name="uq_enrichment_provider"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    ioc_id: Mapped[int] = mapped_column(ForeignKey("iocs.id", ondelete="CASCADE"), index=True)
    provider: Mapped[str] = mapped_column(String(40), index=True)
    payload: Mapped[dict] = mapped_column(JSON, default=dict)
    fetched_at: Mapped[datetime] = mapped_column(DateTime, default=_now)
    expires_at: Mapped[datetime] = mapped_column(DateTime, index=True)


class CVE(Base):
    __tablename__ = "cves"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    cve_id: Mapped[str] = mapped_column(String(24), unique=True, index=True)
    title: Mapped[str] = mapped_column(Text, default="")
    description: Mapped[str] = mapped_column(Text, default="")
    cvss: Mapped[float] = mapped_column(Float, default=0, index=True)
    severity: Mapped[str] = mapped_column(String(20), default="")
    vendors: Mapped[list] = mapped_column(JSON, default=list)
    products: Mapped[list] = mapped_column(JSON, default=list)
    industries: Mapped[list] = mapped_column(JSON, default=list)
    kev: Mapped[bool] = mapped_column(Boolean, default=False, server_default=false(), index=True)
    ransomware_use: Mapped[bool] = mapped_column(Boolean, default=False, server_default=false())
    exploited: Mapped[bool] = mapped_column(Boolean, default=False, server_default=false())
    watched: Mapped[bool] = mapped_column(Boolean, default=False, server_default=false(), index=True)
    published: Mapped[datetime | None] = mapped_column(DateTime, nullable=True, index=True)
    last_modified: Mapped[datetime | None] = mapped_column(DateTime, nullable=True, index=True)
    fetched_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    kev_date_added: Mapped[datetime | None] = mapped_column(DateTime, nullable=True, index=True)
    epss: Mapped[float | None] = mapped_column(Float, nullable=True)
    epss_percentile: Mapped[float | None] = mapped_column(Float, nullable=True)
    cvss_version: Mapped[str] = mapped_column(String(16), default="")
    references: Mapped[list] = mapped_column(JSON, default=list)
    mitigation: Mapped[str] = mapped_column(Text, default="")
    source: Mapped[str] = mapped_column(String(80), default="")
    risk_score: Mapped[int] = mapped_column(Integer, default=0)
    risk_level: Mapped[str] = mapped_column(String(20), default="informational")
    explanation: Mapped[list] = mapped_column(JSON, default=list)


class DarkWebMention(Base):
    __tablename__ = "darkweb_mentions"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    external_id: Mapped[str] = mapped_column(String(64), unique=True, index=True)
    source_type: Mapped[str] = mapped_column(String(40), index=True)
    source_name: Mapped[str] = mapped_column(String(200), default="")
    title: Mapped[str] = mapped_column(Text, default="")
    url: Mapped[str] = mapped_column(String(1000), default="")
    excerpt: Mapped[str] = mapped_column(Text, default="")
    victim: Mapped[str] = mapped_column(String(300), default="")
    country: Mapped[str] = mapped_column(String(80), default="", index=True)
    industry: Mapped[str] = mapped_column(String(80), default="", index=True)
    actor_name: Mapped[str] = mapped_column(String(160), default="")
    mention_type: Mapped[str] = mapped_column(String(40), index=True)
    exposure_count: Mapped[int | None] = mapped_column(Integer, nullable=True)
    email_domain: Mapped[str] = mapped_column(String(200), default="")
    brand_id: Mapped[int | None] = mapped_column(ForeignKey("brands.id", ondelete="SET NULL"), nullable=True)
    brand_names: Mapped[list] = mapped_column(JSON, default=list)
    discovered_at: Mapped[datetime] = mapped_column(DateTime, default=_now, index=True)
    verified: Mapped[bool] = mapped_column(Boolean, default=False, server_default=false())
    demo: Mapped[bool] = mapped_column(Boolean, default=False, server_default=false(), index=True)


class Impersonation(Base):
    __tablename__ = "impersonations"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    kind: Mapped[str] = mapped_column(String(32), index=True)
    value: Mapped[str] = mapped_column(String(300), unique=True, index=True)
    brand_id: Mapped[int | None] = mapped_column(ForeignKey("brands.id", ondelete="SET NULL"), nullable=True, index=True)
    classification: Mapped[str] = mapped_column(String(20), default="suspicious", index=True)
    confidence: Mapped[float] = mapped_column(Float, default=0)
    reason: Mapped[str] = mapped_column(Text, default="")
    resolves: Mapped[bool | None] = mapped_column(Boolean, nullable=True)
    country: Mapped[str] = mapped_column(String(80), default="", index=True)
    first_seen: Mapped[datetime] = mapped_column(DateTime, default=_now)
    last_seen: Mapped[datetime] = mapped_column(DateTime, default=_now, index=True)
    source: Mapped[str] = mapped_column(String(80), default="typosquat-scan")
    demo: Mapped[bool] = mapped_column(Boolean, default=False, server_default=false())


class Incident(Base):
    __tablename__ = "incidents"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    dedup_key: Mapped[str] = mapped_column(String(200), unique=True)
    title: Mapped[str] = mapped_column(Text, default="")
    summary: Mapped[str] = mapped_column(Text, default="")
    severity: Mapped[str] = mapped_column(String(20), default="medium", index=True)
    status: Mapped[str] = mapped_column(String(20), default="open", index=True)
    brand_id: Mapped[int | None] = mapped_column(ForeignKey("brands.id", ondelete="SET NULL"), nullable=True, index=True)
    article_id: Mapped[int | None] = mapped_column(ForeignKey("articles.id", ondelete="SET NULL"), nullable=True)
    actor_name: Mapped[str] = mapped_column(String(160), default="")
    country: Mapped[str] = mapped_column(String(80), default="", index=True)
    industry: Mapped[str] = mapped_column(String(80), default="", index=True)
    opened_at: Mapped[datetime] = mapped_column(DateTime, default=_now, index=True)
    demo: Mapped[bool] = mapped_column(Boolean, default=False, server_default=false())


class RiskAssessment(Base):
    __tablename__ = "risk_assessments"
    __table_args__ = (UniqueConstraint("subject_type", "subject_key", name="uq_risk_subject"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    subject_type: Mapped[str] = mapped_column(String(32), index=True)
    subject_key: Mapped[str] = mapped_column(String(200), index=True)
    score: Mapped[int] = mapped_column(Integer, default=0)
    level: Mapped[str] = mapped_column(String(20), default="informational")
    explanation: Mapped[list] = mapped_column(JSON, default=list)
    calculated_at: Mapped[datetime] = mapped_column(DateTime, default=_now)


class JobRun(Base):
    __tablename__ = "job_runs"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    name: Mapped[str] = mapped_column(String(80), index=True)
    started_at: Mapped[datetime] = mapped_column(DateTime, default=_now)
    finished_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    status: Mapped[str] = mapped_column(String(20), default="running", index=True)
    detail: Mapped[str] = mapped_column(Text, default="")
    items_fetched: Mapped[int] = mapped_column(Integer, default=0)
    items_new: Mapped[int] = mapped_column(Integer, default=0)
    items_updated: Mapped[int] = mapped_column(Integer, default=0)
    duration_seconds: Mapped[float] = mapped_column(Float, default=0)
    error_text: Mapped[str] = mapped_column(Text, default="")


class ProviderHealth(Base):
    __tablename__ = "provider_health"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    provider: Mapped[str] = mapped_column(String(40), unique=True, index=True)
    configured: Mapped[bool] = mapped_column(Boolean, default=False, server_default=false())
    status: Mapped[str] = mapped_column(String(32), default="not_configured")
    detail: Mapped[str] = mapped_column(Text, default="")
    http_status: Mapped[int | None] = mapped_column(Integer, nullable=True)
    last_success_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    last_error_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    last_checked_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)


class CollectionCursor(Base):
    __tablename__ = "collection_cursors"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    name: Mapped[str] = mapped_column(String(80), unique=True, index=True)
    value: Mapped[str] = mapped_column(Text, default="")
    updated_at: Mapped[datetime] = mapped_column(DateTime, default=_now)


class IntelSource(Base):
    __tablename__ = "intel_sources"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    name: Mapped[str] = mapped_column(String(160), unique=True)
    kind: Mapped[str] = mapped_column(String(32), default="clearnet", index=True)
    url: Mapped[str] = mapped_column(Text, default="")
    enabled: Mapped[bool] = mapped_column(Boolean, default=False, server_default=false())
    notes: Mapped[str] = mapped_column(Text, default="")
    last_status: Mapped[str] = mapped_column(String(32), default="never")
    last_error: Mapped[str] = mapped_column(Text, default="")
    last_success_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    items_stored: Mapped[int] = mapped_column(Integer, default=0)


class Application(Base):
    __tablename__ = "applications"
    __table_args__ = (UniqueConstraint("normalized_name", "normalized_vendor", name="uq_application_identity"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    name: Mapped[str] = mapped_column(String(300), index=True)
    normalized_name: Mapped[str] = mapped_column(String(300), index=True)
    vendor: Mapped[str] = mapped_column(String(300), default="unknown", index=True)
    normalized_vendor: Mapped[str] = mapped_column(String(300), default="unknown", index=True)
    category: Mapped[str] = mapped_column(String(40), default="other", index=True)
    criticality: Mapped[int] = mapped_column(Integer, default=1)
    total_endpoints: Mapped[int] = mapped_column(Integer, default=0, index=True)
    max_versions: Mapped[int] = mapped_column(Integer, default=0)
    tier: Mapped[str] = mapped_column(String(32), default="low_priority", index=True)
    monitored: Mapped[bool] = mapped_column(Boolean, default=False, server_default=false(), index=True)
    muted: Mapped[bool] = mapped_column(Boolean, default=False, server_default=false())
    tier_locked: Mapped[bool] = mapped_column(Boolean, default=False, server_default=false())
    cpe_vendor: Mapped[str] = mapped_column(String(200), default="")
    cpe_product: Mapped[str] = mapped_column(String(200), default="")
    active: Mapped[bool] = mapped_column(Boolean, default=True, server_default=true())
    notes: Mapped[str] = mapped_column(Text, default="")
    risk_score: Mapped[int] = mapped_column(Integer, default=0, index=True)
    risk_level: Mapped[str] = mapped_column(String(20), default="informational")
    explanation: Mapped[list] = mapped_column(JSON, default=list)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=_now)
    updated_at: Mapped[datetime] = mapped_column(DateTime, default=_now)


class ApplicationAlias(Base):
    __tablename__ = "application_aliases"
    __table_args__ = (UniqueConstraint("application_id", "alias", name="uq_application_alias"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    application_id: Mapped[int] = mapped_column(ForeignKey("applications.id", ondelete="CASCADE"), index=True)
    alias: Mapped[str] = mapped_column(String(300), index=True)


class ApplicationRaw(Base):
    __tablename__ = "application_raw_rows"
    __table_args__ = (UniqueConstraint("application_id", "raw_name", "raw_vendor", name="uq_application_raw"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    application_id: Mapped[int] = mapped_column(ForeignKey("applications.id", ondelete="CASCADE"), index=True)
    raw_name: Mapped[str] = mapped_column(String(400), default="")
    raw_vendor: Mapped[str] = mapped_column(String(400), default="")
    versions: Mapped[int] = mapped_column(Integer, default=0)
    endpoints: Mapped[int] = mapped_column(Integer, default=0)


class ApplicationCve(Base):
    __tablename__ = "application_cves"
    __table_args__ = (UniqueConstraint("application_id", "cve_id", name="uq_application_cve"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    application_id: Mapped[int] = mapped_column(ForeignKey("applications.id", ondelete="CASCADE"), index=True)
    cve_id: Mapped[str] = mapped_column(String(24), index=True)
    match_type: Mapped[str] = mapped_column(String(20), default="keyword")
    confidence: Mapped[int] = mapped_column(Integer, default=0, index=True)
    cvss: Mapped[float] = mapped_column(Float, default=0)
    is_kev: Mapped[bool] = mapped_column(Boolean, default=False, server_default=false())
    version_unverified: Mapped[bool] = mapped_column(Boolean, default=True, server_default=true())
    affected: Mapped[str] = mapped_column(String(20), default="unknown")
    range_text: Mapped[str] = mapped_column(Text, default="")
    fixed_in: Mapped[str] = mapped_column(String(120), default="")
    explanation: Mapped[str] = mapped_column(Text, default="")
    confidence_band: Mapped[str] = mapped_column(String(16), default="low")
    first_seen: Mapped[datetime] = mapped_column(DateTime, default=_now, index=True)


class ApplicationArticle(Base):
    __tablename__ = "application_articles"
    __table_args__ = (UniqueConstraint("application_id", "article_id", name="uq_application_article"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    application_id: Mapped[int] = mapped_column(ForeignKey("applications.id", ondelete="CASCADE"), index=True)
    article_id: Mapped[int] = mapped_column(ForeignKey("articles.id", ondelete="CASCADE"), index=True)


class ApplicationIoc(Base):
    __tablename__ = "application_iocs"
    __table_args__ = (UniqueConstraint("application_id", "ioc_id", name="uq_application_ioc"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    application_id: Mapped[int] = mapped_column(ForeignKey("applications.id", ondelete="CASCADE"), index=True)
    ioc_id: Mapped[int] = mapped_column(ForeignKey("iocs.id", ondelete="CASCADE"), index=True)
    cve_id: Mapped[str] = mapped_column(String(24), default="")


class ApplicationVersion(Base):
    __tablename__ = "application_versions"
    __table_args__ = (UniqueConstraint("application_id", "version", name="uq_application_version"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    application_id: Mapped[int] = mapped_column(ForeignKey("applications.id", ondelete="CASCADE"), index=True)
    version: Mapped[str] = mapped_column(String(120))
    endpoints: Mapped[int | None] = mapped_column(Integer, nullable=True)
    source: Mapped[str] = mapped_column(String(32), default="manual")


class ApplicationCpe(Base):
    __tablename__ = "application_cpes"
    __table_args__ = (UniqueConstraint("application_id", "vendor", "product", name="uq_application_cpe"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    application_id: Mapped[int] = mapped_column(ForeignKey("applications.id", ondelete="CASCADE"), index=True)
    vendor: Mapped[str] = mapped_column(String(200), default="")
    product: Mapped[str] = mapped_column(String(200), default="")
    cpe_name: Mapped[str] = mapped_column(String(400), default="")
    confidence: Mapped[int] = mapped_column(Integer, default=0)


class CveConfigNode(Base):
    __tablename__ = "cve_config_nodes"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    cve_id: Mapped[str] = mapped_column(String(24), index=True)
    node_index: Mapped[int] = mapped_column(Integer, default=0)
    operator: Mapped[str] = mapped_column(String(8), default="OR")
    vulnerable: Mapped[bool] = mapped_column(Boolean, default=True, server_default=true())
    criteria: Mapped[str] = mapped_column(String(400), default="")
    vendor: Mapped[str] = mapped_column(String(200), default="", index=True)
    product: Mapped[str] = mapped_column(String(200), default="", index=True)
    exact_version: Mapped[str] = mapped_column(String(80), default="")
    version_start_including: Mapped[str] = mapped_column(String(80), default="")
    version_start_excluding: Mapped[str] = mapped_column(String(80), default="")
    version_end_including: Mapped[str] = mapped_column(String(80), default="")
    version_end_excluding: Mapped[str] = mapped_column(String(80), default="")


class AlertRule(Base):
    __tablename__ = "alert_rules"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    name: Mapped[str] = mapped_column(String(160), unique=True)
    kind: Mapped[str] = mapped_column(String(40), index=True)
    enabled: Mapped[bool] = mapped_column(Boolean, default=True, server_default=true())
    threshold: Mapped[float] = mapped_column(Float, default=0)
    notes: Mapped[str] = mapped_column(Text, default="")


class Alert(Base):
    __tablename__ = "alerts"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    dedup_key: Mapped[str] = mapped_column(String(200), unique=True, index=True)
    kind: Mapped[str] = mapped_column(String(40), index=True)
    title: Mapped[str] = mapped_column(Text, default="")
    detail: Mapped[str] = mapped_column(Text, default="")
    severity: Mapped[str] = mapped_column(String(20), default="medium", index=True)
    status: Mapped[str] = mapped_column(String(20), default="new", index=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=_now, index=True)
    payload: Mapped[dict] = mapped_column(JSON, default=dict)


class ChatTurn(Base):
    __tablename__ = "chat_turns"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    user_email: Mapped[str] = mapped_column(String(320), index=True)
    role: Mapped[str] = mapped_column(String(16), default="user")
    content: Mapped[str] = mapped_column(Text, default="")
    citations: Mapped[list] = mapped_column(JSON, default=list)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=_now, index=True)


class PlatformSetting(Base):
    __tablename__ = "platform_settings"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    key: Mapped[str] = mapped_column(String(80), unique=True)
    value: Mapped[str] = mapped_column(Text, default="")


class ImportReport(Base):
    __tablename__ = "import_reports"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=_now, index=True)
    rows_read: Mapped[int] = mapped_column(Integer, default=0)
    merged: Mapped[int] = mapped_column(Integer, default=0)
    report: Mapped[dict] = mapped_column(JSON, default=dict)
