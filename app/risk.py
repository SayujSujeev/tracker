"""Explainable 0-100 risk scores. The points in each factor are the points that are summed."""

from __future__ import annotations

from dataclasses import dataclass, asdict


@dataclass
class Factor:
    name: str
    points: int
    detail: str


@dataclass
class ScoreResult:
    score: int
    level: str
    factors: list[Factor]

    def as_dict(self) -> dict:
        return {
            "score": self.score,
            "level": self.level,
            "summary": self.summary(),
            "factors": [asdict(factor) for factor in self.factors],
        }

    def summary(self) -> str:
        header = (
            f"{self.level.title()} risk ({self.score}/100). "
            "Bands: informational 0-9, low 10-29, medium 30-54, high 55-79, critical 80-100."
        )
        lines = [f"{factor.name}: {factor.points}. {factor.detail}" for factor in self.factors]
        return header + " " + " ".join(lines)


def band(score: int) -> str:
    if score >= 80:
        return "critical"
    if score >= 55:
        return "high"
    if score >= 30:
        return "medium"
    if score >= 10:
        return "low"
    return "informational"


def finalize(factors: list[Factor]) -> ScoreResult:
    score = max(0, min(100, sum(factor.points for factor in factors)))
    return ScoreResult(score=score, level=band(score), factors=factors)


def score_brand(
    *,
    darkweb_mentions: int,
    malicious_domains: int,
    suspicious_domains: int,
    incidents: int,
    critical_iocs: int,
    max_actor_sophistication: int,
) -> ScoreResult:
    impersonation = min(25, malicious_domains * 12 + suspicious_domains * 5)
    darkweb = min(20, darkweb_mentions * 8)
    incident_points = min(20, incidents * 7)
    ioc_points = min(15, critical_iocs * 5)
    actor_points = min(20, max(0, max_actor_sophistication) * 4)
    return finalize(
        [
            Factor(
                "Impersonation domains",
                impersonation,
                f"{malicious_domains} malicious x 12 and {suspicious_domains} suspicious x 5, capped at 25",
            ),
            Factor(
                "Dark web mentions in 30 days",
                darkweb,
                f"{darkweb_mentions} mention(s) x 8, capped at 20. Counts are exposure alerts, not confirmed breaches",
            ),
            Factor(
                "Open incidents in 30 days",
                incident_points,
                f"{incidents} incident(s) x 7, capped at 20",
            ),
            Factor(
                "High-severity related indicators",
                ioc_points,
                f"{critical_iocs} indicator(s) scored high or critical x 5, capped at 15",
            ),
            Factor(
                "Linked actor sophistication",
                actor_points,
                f"Highest sophistication {max_actor_sophistication} x 4, capped at 20. Zero means no linked actor",
            ),
        ]
    )


def score_cve(*, cvss: float, kev: bool, ransomware: bool, exploited: bool) -> ScoreResult:
    if cvss >= 9:
        cvss_points = 45
        cvss_detail = f"CVSS {cvss:.1f} is at least 9.0"
    elif cvss >= 8:
        cvss_points = 35
        cvss_detail = f"CVSS {cvss:.1f} is at least 8.0"
    elif cvss >= 7:
        cvss_points = 25
        cvss_detail = f"CVSS {cvss:.1f} is at least 7.0"
    elif cvss > 0:
        cvss_points = int(cvss * 2)
        cvss_detail = f"CVSS {cvss:.1f} contributes twice the score, rounded down"
    else:
        cvss_points = 0
        cvss_detail = "No CVSS score is stored yet"
    kev_points = 25 if kev else 0
    ransom_points = 15 if ransomware else 0
    # KEV already means active exploitation, so the separate exploited flag is not added again.
    exploit_points = 0 if kev else (15 if exploited else 0)
    return finalize(
        [
            Factor("CVSS", cvss_points, cvss_detail),
            Factor("CISA KEV listing", kev_points, "Listed" if kev else "Not listed"),
            Factor(
                "Known ransomware use",
                ransom_points,
                "CISA or vendor reporting marks ransomware use" if ransomware else "No ransomware flag",
            ),
            Factor(
                "Exploitation report outside KEV",
                exploit_points,
                "Not added when the CVE is already in KEV" if kev else ("Reported" if exploited else "Not reported"),
            ),
        ]
    )


def score_article(
    *,
    ransomware: bool,
    leak: bool,
    phishing: bool,
    exploited: bool,
    mena: bool,
    priority_sector: bool,
    actor_sophistication: int,
    critical_ioc: bool,
) -> ScoreResult:
    return finalize(
        [
            Factor("Ransomware language", 20 if ransomware else 0, "Keyword match in the collected text"),
            Factor("Leak or credential language", 15 if leak else 0, "Keyword match in the collected text"),
            Factor("Phishing language", 12 if phishing else 0, "Keyword match in the collected text"),
            Factor("Exploitation language", 15 if exploited else 0, "Keyword match in the collected text"),
            Factor("MENA relevance", 10 if mena else 0, "A monitored country or city was tagged"),
            Factor("Priority industry", 8 if priority_sector else 0, "Retail, hospitality, food, pharmacy, fashion, beauty, or leisure"),
            Factor(
                "Actor sophistication",
                min(20, max(0, actor_sophistication) * 4),
                f"Highest linked sophistication {actor_sophistication}",
            ),
            Factor("High-severity indicator present", 10 if critical_ioc else 0, "A hash or routable address was extracted"),
        ]
    )
