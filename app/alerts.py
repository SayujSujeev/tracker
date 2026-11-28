"""De-duplicated operational alerts. Delivery is Teams, optional SMTP, and the alert center."""

from __future__ import annotations

import logging
import smtplib
from email.message import EmailMessage

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.config import settings
from app.models import Alert, AlertRule, Application, ApplicationCve, CVE, DarkWebMention, Impersonation, JobRun
from app.timeutil import iso, utcnow
from app.upsert import upsert

logger = logging.getLogger(__name__)


def _rule(db: Session, kind: str) -> AlertRule | None:
    return db.scalar(select(AlertRule).where(AlertRule.kind == kind, AlertRule.enabled.is_(True)))


def _open_alert(db: Session, *, kind: str, key: str, title: str, detail: str, severity: str) -> None:
    upsert(
        db,
        Alert,
        keys={"dedup_key": key[:200]},
        values={
            "kind": kind,
            "title": title[:500],
            "detail": detail[:2000],
            "severity": severity,
            "status": "new",
            "payload": {"at": iso(utcnow())},
        },
        preserve=("status",),
    )


def evaluate_alerts(db: Session) -> dict:
    created = 0
    if _rule(db, "kev_match"):
        rows = db.execute(
            select(Application, ApplicationCve)
            .join(ApplicationCve, ApplicationCve.application_id == Application.id)
            .where(ApplicationCve.is_kev.is_(True), Application.active.is_(True), Application.tier == "monitored")
        ).all()
        for app, link in rows:
            before = db.scalar(select(Alert.id).where(Alert.dedup_key == f"kev:{app.id}:{link.cve_id}"))
            _open_alert(
                db,
                kind="kev_match",
                key=f"kev:{app.id}:{link.cve_id}",
                title=f"{link.cve_id} is in CISA KEV and matches {app.name}",
                detail="Confirm the installed version and apply the vendor advisory.",
                severity="high",
            )
            created += before is None
    cve_rule = _rule(db, "cve_threshold")
    if cve_rule:
        threshold = cve_rule.threshold or settings.alert_cvss_threshold
        rows = db.execute(
            select(Application, CVE)
            .join(ApplicationCve, ApplicationCve.application_id == Application.id)
            .join(CVE, CVE.cve_id == ApplicationCve.cve_id)
            .where(Application.active.is_(True), Application.tier == "monitored", CVE.cvss >= threshold, CVE.severity.notin_(["", "N/A"]))
        ).all()
        for app, cve in rows:
            epss = cve.epss or 0
            if cve.cvss < threshold and epss < settings.alert_epss_threshold:
                continue
            before = db.scalar(select(Alert.id).where(Alert.dedup_key == f"cve:{app.id}:{cve.cve_id}"))
            _open_alert(
                db,
                kind="cve_threshold",
                key=f"cve:{app.id}:{cve.cve_id}",
                title=f"{cve.cve_id} on {app.name} is CVSS {cve.cvss}",
                detail=f"Severity {cve.severity}. EPSS {epss or 'n/a'}.",
                severity="high" if cve.cvss >= 9 else "medium",
            )
            created += before is None
    if _rule(db, "ransomware_claim"):
        claims = db.scalars(select(DarkWebMention).where(DarkWebMention.mention_type == "ransomware_claim").limit(200)).all()
        for claim in claims:
            if not (claim.brand_id or claim.country):
                continue
            before = db.scalar(select(Alert.id).where(Alert.dedup_key == f"claim:{claim.external_id}"))
            _open_alert(
                db,
                kind="ransomware_claim",
                key=f"claim:{claim.external_id}",
                title=f"Unverified claim: {claim.victim or claim.title}"[:180],
                detail=f"{claim.country} {claim.industry} via {claim.source_name}. Claims are not confirmed incidents.",
                severity="medium",
            )
            created += before is None
    look = _rule(db, "lookalike")
    if look:
        floor = look.threshold or settings.alert_lookalike_confidence
        domains = db.scalars(
            select(Impersonation).where(Impersonation.kind == "domain", Impersonation.confidence >= floor, Impersonation.classification != "legitimate")
        ).all()
        for row in domains:
            before = db.scalar(select(Alert.id).where(Alert.dedup_key == f"look:{row.value}"))
            _open_alert(
                db,
                kind="lookalike",
                key=f"look:{row.value}",
                title=f"Lookalike {row.value}",
                detail=row.reason[:500],
                severity="medium",
            )
            created += before is None
    if _rule(db, "collection_stale"):
        from app.ops_status import collection_freshness

        health = collection_freshness(db)
        if health["stale"]:
            _open_alert(
                db,
                kind="collection_stale",
                key="collection-stale",
                title="Collection is stale",
                detail=health["message"],
                severity="medium",
            )
    return {"opened": created}


def deliver_alert(title: str, detail: str) -> dict:
    outcome = {"teams": "not_configured", "email": "not_configured"}
    if settings.teams_webhook_url:
        import httpx

        try:
            response = httpx.post(
                settings.teams_webhook_url,
                json={"text": f"{title}\n{detail}"[:4000]},
                timeout=20,
            )
            outcome["teams"] = f"http {response.status_code}"
        except Exception as exc:
            logger.info("Teams alert was not delivered: %s", exc)
            outcome["teams"] = "error"
    if settings.smtp_host and settings.smtp_from:
        message = EmailMessage()
        message["Subject"] = title[:200]
        message["From"] = settings.smtp_from
        message["To"] = settings.smtp_from
        message.set_content(detail[:4000])
        try:
            with smtplib.SMTP(settings.smtp_host, settings.smtp_port, timeout=20) as client:
                client.starttls()
                if settings.smtp_user:
                    client.login(settings.smtp_user, settings.smtp_password)
                client.send_message(message)
            outcome["email"] = "sent"
        except Exception as exc:
            logger.info("SMTP alert was not delivered: %s", exc)
            outcome["email"] = "error"
    return outcome


def send_daily_digest(db: Session) -> dict:
    count = db.scalar(select(func.count()).select_from(Alert).where(Alert.status == "new")) or 0
    return deliver_alert("Alshaya TIP daily alert digest", f"{count} alert(s) are still new. Review them in the alert center.")


def send_test_alert() -> dict:
    return deliver_alert("Alshaya TIP test alert", "This is a test. No customer data is included.")
